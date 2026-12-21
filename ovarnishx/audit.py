

from __future__ import annotations
from .deps import Any, Dict, List, Path, Set, Tuple, time
from .checks_misc import audit_install, summarize
from .constants import __version__
from .discovery import build_install
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .installation import Install
from .paths import Ctx
from .rules import finding
from .ui import C, stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION & SCORING
# ═══════════════════════════════════════════════════════════════

def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))

def audit_inst(inst: Install) -> Dict[str, Any]:
    t0 = time.time()
    ff: List[Dict[str, Any]] = list(inst.errors) + list(inst.vcl.errors)
    summary: Dict[str, Any] = {}
    role = "Varnish Cache"
    ff.extend(audit_install(inst))
    try:
        summary = summarize(inst)
        role = summary.get("role", role)
    except Exception as e:
        ff.append(finding("OVX-191", file=inst.label, evidence=type(e).__name__ + ": " + str(e)))
    nfiles = len(inst.vcl.files) + sum(len(v) for k, v in inst.files.items() if k != "vcl")
    ff.append(finding("OVX-190", file=inst.label,
                      evidence=role + ", " + str(len(inst.vcl.files)) + " VCL file(s), " +
                      str(len(inst.cmdlines)) + " varnishd command line(s), " + str(len(inst.hitch)) +
                      " hitch.conf, " + str(nfiles) + " file(s) total"))
    ff = sort_findings(dedupe(ff))
    return {
        "target": inst.label, "path": inst.label, "kind": "varnish", "role": role, "summary": summary,
        "findings": ff, "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }

def audit_targets(targets: Dict[str, List[Path]], ctx: Ctx, group: bool = True) -> Dict[str, Any]:
    """targets: {"varnish": [files / directories], "label": optional}. One report per installation."""
    reports: List[Dict[str, Any]] = []
    paths = targets.get("varnish", [])
    if paths:
        label = (str(ctx.root) if ctx.root else (ctx.display(paths[0]) if len(paths) == 1 else
                 ctx.display(paths[0]) + " (+" + str(len(paths) - 1) + ")"))
        inst = build_install(paths, ctx, label, system_view=bool(targets.get("system")))
        reports.append(audit_inst(inst))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OVarnishX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

# ═══════════════════════════════════════════════════════════════
def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
