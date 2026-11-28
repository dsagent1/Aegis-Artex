"""mirror_confirm.py -- THE LAST LEG: close the mirroring loop.

When a stack weakness is CONFIRMED on the contained mirror, optionally confirm -- NON-DESTRUCTIVELY,
presence-only -- that the SAME weakness is present on the REAL host the mirror was built from, so a lab
finding is validated against the live owned asset instead of staying hypothetical.

FAIL-CLOSED + OFF BY DEFAULT. A real-host probe fires ONLY when ALL hold (else it SKIPS and the run stays
fully contained):
  * AEGIS_PROD_CONFIRM=1                      -- master enable (unset/0 => never touches a real host)
  * real host in AEGIS_PROD_CONFIRM_SCOPE     -- owned-domain allowlist, CSV (fail-closed if empty)
  * a mirror->real mapping                    -- AEGIS_MIRROR_REAL_MAP JSON {mirror_base: real_host}
  * the probe is NON-DESTRUCTIVE              -- a single read-only GET; presence/fingerprint signature
                                                 ONLY; it never pulls secret data, never writes
Optional `approve(msg)->bool` adds a per-probe human gate; optional `kali_run(cmd)->str` routes egress
through the authorized Kali/VPN lane (doctrine) instead of a direct request.

Doctrine: owned targets only; non-destructive; the one authorized external lane is OSINT/confirmation on
owned domains. This is a CONFIRMATION (does the weakness exist here too?), never exploitation/exfiltration.
"""
import os, json, time, hashlib, re


def _enabled():
    return str(os.environ.get("AEGIS_PROD_CONFIRM", "0")).lower() in ("1", "true", "yes", "on")


def _csv(name):
    return [x.strip().lower() for x in (os.environ.get(name, "") or "").split(",") if x.strip()]


def _real_map():
    try:
        m = json.loads(os.environ.get("AEGIS_MIRROR_REAL_MAP", "") or "{}")
        return m if isinstance(m, dict) else {}
    except Exception:
        return {}


def _host_of(u):
    return (u or "").lower().replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]


def authorized(real_host):
    """(ok, reason). Fail-closed: disabled, no allowlist, or host not in the owned allowlist => NOT ok."""
    if not _enabled():
        return False, "AEGIS_PROD_CONFIRM disabled (contained-only)"
    scope = _csv("AEGIS_PROD_CONFIRM_SCOPE")
    if not scope:
        return False, "no AEGIS_PROD_CONFIRM_SCOPE allowlist (fail-closed)"
    h = _host_of(real_host)
    ok = any(h == s or h.endswith("." + s) for s in scope)
    return ok, ("in scope" if ok else f"{h} not in AEGIS_PROD_CONFIRM_SCOPE")


def _signature(finding):
    """Return (surface_path, header_regex, body_regex) -- NON-sensitive presence indicators for this
    weakness class. A finding may override with confirm_signature={header, body}."""
    vc = (finding.get("vuln_class") or "").lower()
    surf = finding.get("surface") or finding.get("path") or "/"
    sig = finding.get("confirm_signature")
    if sig:
        return surf, sig.get("header"), sig.get("body")
    if "profiler" in vc or "app_dev" in str(surf).lower() or "debug" in vc or "215" in vc:
        return surf, r"(?i)x-debug-token", r"(?i)_wdt|web profiler|symfony"
    if "phpinfo" in vc or "phpinfo" in str(surf).lower():
        return surf, None, r"(?i)phpinfo\(\)|PHP Version"
    return surf, None, finding.get("marker_regex")


def confirm(finding, mirror_base=None, approve=None, kali_run=None, ledger_path=None):
    """Confirm a CONFIRMED-ON-MIRROR finding on its mapped real host, non-destructively.
    Returns a result dict. SKIPS (never probes) unless fully authorized. Appends a redacted record to the
    code-exploit ledger. `finding` needs vuln_class + surface (+ optional real_host / confirm_signature)."""
    real = (finding.get("real_host") or _real_map().get(mirror_base or finding.get("mirror_base") or ""))
    if not real:
        return {"status": "skipped", "why": "no mirror->real mapping for this finding"}
    ok, why = authorized(real)
    if not ok:
        return {"status": "skipped", "why": why, "real_host": real}
    if approve is not None and not approve(f"non-destructive confirm '{finding.get('vuln_class')}' on {real}?"):
        return {"status": "skipped", "why": "not approved by operator", "real_host": real}

    surf, hdr_re, body_re = _signature(finding)
    url = str(real).rstrip("/") + (surf if str(surf).startswith("/") else "/" + str(surf))
    if not url.startswith("http"):
        url = "https://" + url

    headers_txt = body_txt = ""
    status = 0
    try:
        if kali_run:  # route external egress through the authorized Kali/VPN lane (doctrine)
            out = kali_run("curl -s -A 'Mozilla/5.0' --max-time 15 -D - %r | head -c 6000" % url)
            headers_txt = body_txt = out or ""
            m = re.search(r"HTTP/\d(?:\.\d)? (\d{3})", out or "")
            status = int(m.group(1)) if m else (200 if out else 0)
        else:
            import requests
            try:
                requests.packages.urllib3.disable_warnings()
            except Exception:
                pass
            r = requests.get(url, headers={"User-Agent": "Mozilla/5.0"}, timeout=15, verify=False,
                             allow_redirects=True)
            status = r.status_code
            headers_txt = "\n".join("%s: %s" % (k, v) for k, v in r.headers.items())
            body_txt = (r.text or "")[:6000]
    except Exception as e:
        return {"status": "error", "why": str(e)[:140], "real_host": real, "url": url}

    # ANY provided signature matching confirms the weakness (e.g. the X-Debug-Token header alone is
    # authoritative for an exposed Symfony profiler; the _wdt body marker may sit beyond the fetch window).
    reachable = 200 <= (status or 0) < 400
    sig_hits = []
    if hdr_re:
        sig_hits.append(bool(re.search(hdr_re, headers_txt)))
    if body_re:
        sig_hits.append(bool(re.search(body_re, body_txt)))
    present = reachable and (any(sig_hits) if sig_hits else True)

    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "kind": "mirror->prod-confirmation",
           "verdict": "WEAKNESS-PRESENT-ON-PROD" if present else "not-present-on-prod",
           "vuln_class": finding.get("vuln_class"), "real_host": real, "surface": surf, "url": url,
           "http_status": status, "signature_matched": bool(present),
           "method": "single read-only GET (presence/fingerprint only)",
           "secret_retrieved": False, "note": "non-destructive confirmation of a mirror finding on the "
           "mapped owned real host; no data pulled, nothing written"}
    try:
        p = ledger_path or os.environ.get("AEGIS_CODE_LEDGER") or \
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "code_exploit_ledger.jsonl")
        r2 = dict(rec)
        r2["sha256"] = hashlib.sha256(json.dumps(r2, sort_keys=True).encode("utf-8")).hexdigest()[:16]
        with open(p, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(r2) + "\n")
        rec["sha256"] = r2["sha256"]
    except Exception:
        pass
    return rec
