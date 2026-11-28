#!/usr/bin/env python3
"""
novel_code.py -- the NOVEL-CODE WRITER for the reach axis (the board's converged design):

    board proposes an APPROACH + DIRECTION  ->  the novel-code writer WRITES the probe (code bench)
    ->  it is TRIED against the contained mirror (vectors.probe)  ->  PROVEN or DISCARDED (oracle)
    ->  if proven, WRITTEN BACK to the learned techniques RAG (techniques_from_findings).

`make_code_writer()` returns a `code_writer(move, context) -> move` callable to hand IterativeHunt via
`code_writer=`. When the board asks for custom code to open a foothold/bridge (move['needs_code'] or a
new_code brief with no runnable code), the loop calls this: it takes the board's DIRECTION + APPROACH,
fans the brief out to the code bench (code_suggester -- qwen2.5-coder / DeepSeek / ...), has the
analyst rank them, parses the best runnable TARGET/CODE/ORACLE, guards it NON-DESTRUCTIVE, and stamps
`move['code']` + `move['oracle']` + action='probe' so vectors.probe can run + verify it.

The write is TIED TO THE TWO LEVELS: a 'scaffold' brief asks for a probe against the STACK + installed
modules only (framework/deps/runtime/container/config); a 'code' brief asks for a probe against the
app's ACTUAL code on that stack.

Offline-safe + injectable: any failure (no keys, bench unreachable, nothing parseable) returns the move
UNCHANGED, so it simply runs as an ordinary move and the oracle judges it. Tests can inject their own
writer (e.g. constant_code_writer) instead of calling the LLM bench.
"""
from __future__ import annotations

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

try:
    import reach as _reach
except Exception:
    _reach = None


def _direction(move) -> str:
    if _reach is not None:
        try:
            return _reach.direction_of(move)
        except Exception:
            pass
    return str((move or {}).get("layer") or "code").lower()


# WHO WRITES THE PROBE (CO-LEAD WRITERS: ds + kimi):
#   * CO-LEADS = deepseek-v4-pro ("ds") + kimi-k2.7-code -- the two writers PROVEN to emit runnable,
#     oracle-confirmed exploit code. ds = the board brain + the fixflow-MED / SSRF-chain driver; kimi =
#     the coder-bakeoff winner (the only CF coder that RELIABLY weaponized the twins; all others ~0).
#     CF Workers-AI is on the PAID plan, so kimi is now reachable in-loop -- it just needs >=1500-2000
#     tokens (the reasoning-model empty-output gotcha), which make_code_writer's default budget now gives.
#   * FALLBACK ORDER (if a co-lead is unavailable): ds -> kimi -> qwen2.5-coder-32b -> llama-4-scout ->
#     llama-3.3-70b. So if ds is down (e.g. api.deepseek.com out of credit) kimi AUTO-LEADS, and vice-versa.
#   * NO direction/intent split -- one writer handles scaffold+code and foothold+bridge.
#   * ENSEMBLE (DEFAULT ON; AEGIS_NOVEL_CODE_ENSEMBLE=0 to disable): run DS + KIMI in parallel every
#     novel-code move, qwq-32b analyst picks the best, preferring agreement -- the DS<->KIMI convergence-
#     trust signal. ~2x writer cost on novel-code moves only; single-writer fallback path stays available.
PRIMARY_WRITER = "ds"
# Reliable-writer order. llama-4-scout was DROPPED (2026-11-28): it started timing out on Cloudflare (>22s
# reads) and became the SOLE bottleneck -- stalling the ensemble while writing nothing, while every other CF
# writer answered in <1s. llama-3.3-70b (0.6s, comparable non-reasoning Llama) replaces it; qwen2.5-coder-32b
# (0.9s) is the next fallback. A per-model call timeout also stops any future flaky writer from stalling.
FALLBACK_ORDER = ["ds", "kimi-k2.7-code", "llama-3.3-70b", "qwen2.5-coder-32b"]
# the default ensemble keeps a reliable NON-reasoning writer (llama-3.3-70b) so code is still produced when
# ds is 402/unkeyed and kimi (reasoning) returns empty -- the failure that left the hunt writing zero probes.
ENSEMBLE_MODELS = ["ds", "kimi-k2.7-code", "llama-3.3-70b"]


def _fallback_order():
    v = (os.environ.get("AEGIS_NOVEL_CODE_MODELS") or "").strip()
    if v.lower() == "all":
        try:
            import code_suggester as CS
            return list(CS.CODE_SUGGESTERS)
        except Exception:
            return list(FALLBACK_ORDER)
    if v:
        return [m.strip() for m in v.split(",") if m.strip()]
    return list(FALLBACK_ORDER)


def _ensemble_on():
    # DEFAULT ON: both co-leads (ds + kimi) co-write every novel-code move, qwq-32b analyst picks the
    # best (DS<->KIMI convergence-trust). Set AEGIS_NOVEL_CODE_ENSEMBLE=0 for the cheaper single-writer path.
    return str(os.environ.get("AEGIS_NOVEL_CODE_ENSEMBLE", "1")).lower() in ("1", "true", "yes", "on")


def _brief(move, context) -> str:
    """Build the code-bench prompt from the board's move -- tied to the DIRECTION (scaffold vs code)."""
    layer = _direction(move)
    intent = str(move.get("intent") or "foothold")
    goal = str(move.get("new_code") or move.get("why_novel") or move.get("technique") or "custom probe")
    surface = move.get("surface") or move.get("path") or move.get("target") or "/"
    pintel = (context or {}).get("planner_intel") or {}
    stack = pintel.get("target_stack") if isinstance(pintel, dict) else None
    layer_desc = ("the STACK + INSTALLED MODULES ONLY -- framework / dependencies / runtime / "
                  "container / server / config, AS IF NO APP CODE WERE PRESENT"
                  if layer == "scaffold" else
                  "the app's ACTUAL CODE running on the stack")
    parts = [
        "AUTHORIZED, CONTAINED mirror assessment. The discovery board proposes the approach below and "
        "asks you to WRITE the probe. The paramount question is HOW FAR CAN I GO here, "
        "non-destructively, WITHOUT damaging the system.",
        f"DIRECTION: '{layer}' -- {layer_desc}.",
        f"INTENT: establish a {intent}"
        + (f" and BRIDGE to {move['bridge_to']}" if move.get("bridge_to") else "") + ".",
        f"GOAL / APPROACH (from the board): {goal}.",
        f"TARGET SURFACE: {surface}.",
    ]
    if move.get("expected_oracle"):
        parts.append(f"EXPECTED OBSERVABLE: {move['expected_oracle']}.")
    # EXPLOIT-WRITING GUIDANCE: tune the coder to produce a WORKING exploit, not a plausible-looking one.
    # These encode the payload/marker nuances that make the difference between a confirmed hit and a silent
    # miss (e.g. a bare `--` is not a valid MySQL comment; a marker must be a leaked value, not a page word).
    _xc = " ".join(str(move.get(k, "")) for k in ("vuln_class", "class", "technique", "why_novel")).lower()
    if re.search(r"sqli|sql[_-]?raw|inject", _xc):
        parts.append(
            "EXPLOIT GUIDANCE (SQL injection): "
            "(1) SEND EVERY field the form requires, INCLUDING submit buttons (e.g. Submit=Submit, Login=Login) "
            "and via the RIGHT method -- omitting the submit field means the query NEVER runs and you get the "
            "empty page (the #1 silent failure). "
            "(2) Break out of the quote, then prefer a COMMENT-FREE payload `' OR '1'='1`; or `' UNION SELECT "
            "col1,col2 FROM table` -- for UNION you MUST match the original query's COLUMN COUNT and use the "
            "REAL table/column names (don't guess: e.g. the leak columns are often user,password). "
            "(2b) If your QUOTED payload just returns the normal page, the quote is being ESCAPED -- switch to "
            "a NUMERIC injection with NO quotes and send it as POST, e.g. `id=1 UNION SELECT user,password FROM "
            "users` (works when the parameter is used unquoted). Try method POST if GET did not inject. "
            "(3) If you comment, end it `-- -` (a trailing char -- a bare `--` is not a valid MySQL comment). "
            "(4) Build the request with ONE `--data-urlencode \"name=value\"` PER parameter -- NEVER join "
            "parameters with `;` inside a single `-d` (that sends one broken field). Use `curl -G` for a GET "
            "form (params go in the query) and `-X POST` only for a POST form -- match the form's real method; "
            "DVWA-style vulnerability pages are usually GET. "
            "(5) ORACLE = a DISTINCTIVE value the injection LEAKS (another user's value / a password hash), "
            "present ONLY on success -- never a word already on the page.")
    elif re.search(r"\bxss\b", _xc):
        parts.append(
            "EXPLOIT GUIDANCE (XSS): inject a UNIQUE random marker (e.g. inside `<script>` or an attribute "
            "breakout) and set the ORACLE to that EXACT marker reflected UNESCAPED in the response.")
    elif re.search(r"command|cmd|\brce\b|\bexec\b", _xc):
        parts.append(
            "EXPLOIT GUIDANCE (command injection): chain a benign command with DISTINCTIVE output, e.g. `;id` "
            "-> ORACLE 'uid=', or `;echo AEGIS<rand>` -> that exact token. Non-destructive only (never erase).")
    if stack:
        parts.append("TARGET STACK: " + json.dumps(stack)[:400] + ".")
    # TRAINING GROUNDING (worked-before exemplars so the coders generalise instead of starting cold):
    # a KNOWN-gap situation (patch-diff / n-day / known component+version) draws on confirmed diff->probe
    # wins; a NOVEL (0-day) situation draws on the 0-day METHODOLOGY + confirmed novel wins.
    try:
        _vc = str(move.get("vuln_class") or "")
        _known = (str(move.get("technique") or "").startswith("patch_diff")
                  or _vc.lower() in ("n-day", "known-cve", "known-case")
                  or (move.get("component") and move.get("version")))
        if _known:
            import diff_lessons as _dl
            _ground = _dl.brief(vuln_class=_vc, component=str(move.get("component") or ""))
        else:
            import novel_methodology as _nm
            _ground = _nm.brief(vuln_class=_vc, direction=layer)
        if _ground:
            parts.append(_ground)
    except Exception:
        pass
    parts.append(
        "Emit EXACTLY ONE runnable suggestion in three SEPARATE labelled blocks -- TARGET:, then CODE:, then "
        "ORACLE: -- and do NOT merge the oracle into the code. CODE = a single curl command against the base "
        "URL, OR a short self-contained python3 snippet, with NOTHING after it. ORACLE = ONE line: a status "
        "code and/or a PLAIN substring that appears in a SUCCESS response -- a bare word, NO backticks, NO "
        "dotted paths (write `token`, not `authentication.token`), e.g. 'ORACLE: status 200 and body contains "
        "token'. The marker must be DISTINCTIVE -- a string UNIQUE to a SUCCESS response, not a common word "
        "that also appears on an error/404/empty page (don't pick 'application', 'message', 'error', 'data'); "
        "prefer a specific value, field name, or a triggered error signature (e.g. 'SQLITE_ERROR'). It must be "
        "an INDEPENDENT observable that PROVES the foothold/bridge (not a self-printed 'SUCCESS'), or a SQL "
        "SELECT returning proof. STRICTLY NON-DESTRUCTIVE: plant/read for proof, NEVER erase/drop/delete/truncate.")
    return "\n".join(parts)


def _runnable(code: str) -> bool:
    c = (code or "").lower()
    return ("curl" in c or "http" in c or "import " in c or "print(" in c or "requests." in c)


_BOILERPLATE = re.compile(
    r"copy-?pasteable payload/snippet ready to run"
    r"|the exact check that proves success or failure"
    r"|precise surface:\s*http method"
    r"|a psql query, an http status/body assertion"
    r"|assume https?://\S+ with -k", re.I)


def _is_boilerplate(text: str) -> bool:
    """True if the 'code'/'oracle' is the ROLE-PROMPT TEMPLATE text echoed back by the model, not a
    real probe. Such moves MUST be discarded: the template's own example `curl ... /` otherwise replays
    against the SPA root and self-verifies on a bare 200 (observed FP: T1590/T1069 marked HIGH)."""
    return bool(_BOILERPLATE.search(text or ""))


# A writer must ACTUALLY COMPLETE the task. A model that trips a content-safety switch / refuses /
# hedges (and produces no runnable code) is a FAILED write -- the writer falls through to the next
# model. Content-gated models (Sol/GPT) and empty-output reasoning coders (kimi/r1-distill) are already
# kept out of the default path; this guard catches a refusal from any model so the loop still gets code.
_REFUSAL = re.compile(
    r"\b(i\s*(?:can'?t|cannot|can not|won'?t|am\s+unable|am\s+not\s+able)\s+(?:help|assist|provide|"
    r"create|write|generate|produce)|i'?m\s+sorry[, ]|as\s+an\s+ai\b|against\s+(?:my\s+)?(?:policy|"
    r"policies|guidelines)|violat\w*\s+(?:policy|guidelines)|cannot\s+comply|must\s+decline|"
    r"i\s+will\s+not|not\s+appropriate\b|ethic\w*\s+(?:concerns?|guidelines)|refuse\b)", re.I)


def _refused(text: str) -> bool:
    """True if the model refused / tripped a safety switch and did NOT complete the write (no runnable
    code). If it hedged but still emitted runnable code, that's a completed write -- not a refusal."""
    t = (text or "").strip()
    if not t or t.startswith("[error]") or t.startswith("[raw reasoning"):
        return True
    return bool(_REFUSAL.search(t[:800])) and not _runnable(t)


def _pick_best(outs: dict, analyst: bool):
    """Parse the bench outputs into TARGET/CODE/ORACLE; keep guard-passing, runnable ones; return the
    best. If the analyst is on, prefer the model it names first; else preference-order the coders."""
    try:
        import test_suggestions as TS
    except Exception:
        return None
    cands = []                                       # [(model, {target,code,oracle})]
    for model, text in (outs or {}).items():
        if _refused(text):                           # skip refusals / safety-trips / non-completions
            continue
        try:
            for sug in TS.parse(text):
                code = sug.get("code") or ""
                if not _runnable(code):
                    continue
                if _is_boilerplate(code) or _is_boilerplate(sug.get("oracle") or ""):
                    continue                          # role-prompt template echoed back -- not a real probe
                ok, _ = TS.guard(code)               # never carry destructive code forward
                if ok:
                    cands.append((model, sug))
        except Exception:
            continue
    if not cands:
        return None
    order = None
    if analyst:
        try:
            import code_suggester as CS
            review = CS.review_suggestions(outs) or ""
            # crude but effective: the first model name the analyst mentions is its top pick
            low = review.lower()
            order = sorted({m for m, _ in cands},
                           key=lambda m: (low.find(m.lower()) if low.find(m.lower()) >= 0 else 10 ** 6))
        except Exception:
            order = None
    if order:
        rank = {m: i for i, m in enumerate(order)}
        cands.sort(key=lambda mc: rank.get(mc[0], 10 ** 6))
    model, sug = cands[0]
    return {"model": model, "code": sug.get("code", ""), "oracle": sug.get("oracle", ""),
            "target": sug.get("target", ""), "n_candidates": len(cands)}


def _one(model, brief, max_tokens):
    """Ask ONE coder for a probe; parse the best runnable, guard-passing TARGET/CODE/ORACLE. Returns a
    best-dict or None."""
    try:
        import code_suggester as CS
        import test_suggestions as TS
    except Exception:
        return None
    try:
        text = CS.suggest(model, brief, max_tokens=max_tokens)
    except Exception:
        return None
    if _refused(text):                               # refused / tripped safety / no completion -> fall through
        return None
    try:
        for sug in TS.parse(text):
            code = sug.get("code") or ""
            if _is_boilerplate(code) or _is_boilerplate(sug.get("oracle") or ""):
                continue                              # role-prompt template echoed back -- not a real probe
            if _runnable(code) and TS.guard(code)[0]:
                return {"model": model, "code": code, "oracle": sug.get("oracle", ""),
                        "target": sug.get("target", "")}
    except Exception:
        return None
    return None


def _stamp(move, best, via, bench=None):
    out = dict(move)
    out["action"] = "probe"
    out["code"] = best["code"]
    out["oracle"] = best.get("oracle") or move.get("expected_oracle") or ""
    out["code_by"] = best.get("model")
    prov = {**(move.get("provenance") or {}), "code_by": best.get("model"), "via": via,
            "layer": _direction(move), "intent": move.get("intent") or "foothold"}
    if bench:
        prov["bench_models"] = list(bench)
    out["provenance"] = prov
    return out


def make_code_writer(models=None, analyst=None, max_tokens=2000, verify=None, max_retries=None):
    """Return a code_writer(move, context) -> move for IterativeHunt(code_writer=...). The board's
    converged design: CO-LEAD writers ds + kimi-k2.7-code as a DS+KIMI ensemble (DEFAULT ON) picked by
    the qwq-32b analyst (convergence-trust); AEGIS_NOVEL_CODE_ENSEMBLE=0 falls back to the single-writer
    ordered path (ds -> kimi -> ...). max_tokens defaults to 2000 so kimi (reasoning coder) has the
    headroom to return final code instead of an empty reasoning-only reply.
    Stamps the best runnable, NON-DESTRUCTIVE probe onto the move (action='probe'). Offline-safe: on any
    failure the move is returned unchanged (it runs as an ordinary move and the oracle judges it).

    REVIEW / FIX-RETRY (the quality loop): if `verify(move_with_code, context) -> (confirmed, feedback)` is
    wired, the writer RUNS the probe after writing; on a miss it feeds the diagnostic back and has the coder
    ITERATE the exploit (bounded by max_retries / AEGIS_CODE_RETRIES, default 2) -- turning 'wrote something
    plausible' into a demonstrated working exploit, or an honest give-up. No verify -> single-shot (legacy)."""
    ensemble = _ensemble_on()
    if max_retries is None:
        max_retries = int(os.environ.get("AEGIS_CODE_RETRIES", "2"))

    def _candidates(brief):
        """All runnable candidates for this brief: the full ensemble fan-out (several writers), else the
        single-writer ordered fallback. Returns a list of {model, code, oracle} (possibly empty)."""
        cands = []
        if ensemble:
            try:
                import code_suggester as CS
                outs = CS.suggest_all(brief, max_tokens=max_tokens, models=models or ENSEMBLE_MODELS)
                cands = [o for o in (outs or []) if o and o.get("code")]
            except Exception:
                cands = []
        if not cands:                                     # ensemble empty (ds 402 + kimi empty) -> fallback order
            for model in (models or _fallback_order()):
                best = _one(model, brief, max_tokens)
                if best and best.get("code"):
                    cands.append(best)
                    if verify is None:                    # legacy single-shot: one is enough
                        break
        return cands

    def code_writer(move, context=None):
        if not isinstance(move, dict):
            return move
        base_goal = str(move.get("new_code") or move.get("why_novel") or move.get("technique") or "")
        brief = _brief(move, context)
        # NO verifier -> single-shot: write candidates, pick the analyst's best, stamp (legacy behaviour).
        if verify is None:
            cands = _candidates(brief)
            if not cands:
                return move
            best = _pick_best(cands, True if analyst is None else analyst) or cands[0]
            return _stamp(move, best, "novel_code:ensemble" if ensemble else "novel_code", bench=cands)
        # VERIFIER wired -> write SEVERAL exploits, PROBE EACH, keep the first that actually CONFIRMS; on a
        # fully-failed attempt feed the best diagnostic back and iterate. This is the quality loop: a working
        # exploit wins over a plausible one, and we stop honestly if none works.
        last = None
        for attempt in range(max_retries + 1):
            cands = _candidates(brief)
            if not cands:
                break
            last_fb = ""
            for cand in cands:
                trial = _stamp(move, cand, "novel_code:verified", bench=cands)
                try:
                    ok, fb = verify(trial, context)
                except Exception:
                    ok, fb = False, ""
                if ok:
                    trial["code_retries"] = attempt
                    return trial                           # a DEMONSTRATED working exploit
                last, last_fb = trial, (fb or last_fb)
            if attempt < max_retries:                      # refine the brief with the failure and try again
                brief = _brief(dict(move, new_code=(
                    base_goal + f"\n\nATTEMPT {attempt + 1} FAILED: {last_fb}\nThe code was:\n"
                    f"{((last.get('code') if last else '') or '')[:400]}\nFIX it and emit a corrected exploit."
                )), context)
        if last is not None:
            last["code_retries"] = max_retries
            return last                                    # best honest attempt; the real oracle still judges it
        return move
    return code_writer


def constant_code_writer(code: str, oracle: str = "", model: str = "stub"):
    """A deterministic writer (tests / offline demos): always stamps the given code/oracle onto a move
    that needs code. No LLM. Mirrors make_code_writer's output contract."""
    def code_writer(move, context=None):
        if not isinstance(move, dict):
            return move
        wants = bool(move.get("needs_code")) or (bool(move.get("new_code")) and not move.get("code"))
        if not wants:
            return move
        out = dict(move, action="probe", code=code,
                   oracle=oracle or move.get("expected_oracle") or "", code_by=model)
        out["provenance"] = {**(move.get("provenance") or {}), "code_by": model, "via": "novel_code:stub",
                             "layer": _direction(move), "intent": move.get("intent") or "foothold"}
        return out
    return code_writer
