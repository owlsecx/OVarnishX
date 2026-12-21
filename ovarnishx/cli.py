

from __future__ import annotations
from .deps import Dict, List, Optional, Path, argparse, csv, io, json, os, sys
from .audit import audit_targets, filter_min, worst_severity
from .config import CONFIG
from .constants import __version__, __website__
from .discovery import discover
from .export import EXPORTERS, _md_esc
from .finding_model import SEVERITIES, sev_at_least
from .paths import Ctx
from .render import render_result
from .rules import RULES
from .templates import explain_rule, run_demo, template_text

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OVarnishX -c /etc/varnish/default.vcl                     audit a VCL (+ includes)
  OVarnishX -c default.vcl -c /etc/default/varnish          VCL + DAEMON_OPTS together
  OVarnishX --root /mnt/image                               discover & audit an offline tree
  OVarnishX --scan                                          discover configs on this host
  OVarnishX --root /mnt/img --sarif -o ovarnishx.sarif --min-severity medium --fail-on high
  OVarnishX -c default.vcl --varnish-version 6.0.13         assert the version for the EOL check
  OVarnishX --list-rules --format md
  OVarnishX --explain OVX-050
  OVarnishX --template vcl > default-hardened.vcl
  OVarnishX --demo                                          self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["title"], r["cwe"], r["mitre"], r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["category"].ljust(9) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)

def _resolve_input(ctx: Ctx, c: str) -> Optional[Path]:
    p = ctx.real(c) if (ctx.root and c.startswith("/") and
                        not Path(c).expanduser().exists()) else Path(c).expanduser()
    return p if (p.is_file() or p.is_dir()) else None

def cli_main(argv: Optional[List[str]] = None) -> int:
    global _NO_COLOR
    parser = argparse.ArgumentParser(
        prog="OVarnishX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OVarnishX — offline, read-only Varnish Cache configuration auditor")
    parser.add_argument("-c", "--config", metavar="FILE/DIR", action="append",
                        help="VCL, /etc/default/varnish, varnish.service, hitch.conf or a directory (repeatable)")
    parser.add_argument("-r", "--root", metavar="DIR",
                        help="offline filesystem root; discover configs & resolve absolute paths inside it")
    parser.add_argument("--scan", action="store_true", help="discover configs on this host (or under --root)")
    parser.add_argument("--varnish-version", metavar="X.Y", help="Varnish version for the EOL check (else auto-detected)")
    parser.add_argument("--not-behind-lb", action="store_true", help="do not report -a on all interfaces")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip file / directory permission checks")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OVX-050)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all", "vcl", "daemon", "hitch"],
                        help="print a hardened configuration template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OVarnishX {__version__} — Professional Edition ({__website__})")
    parser.add_argument("paths", nargs="*", metavar="PATH", help="config files / directories")
    args = parser.parse_args(argv)

    if args.no_color:
        _NO_COLOR = True
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    if args.not_behind_lb:
        CONFIG["behind_lb"] = False
    fmt = ("json" if args.json else "sarif" if args.sarif else "md" if args.md else
           "csv" if args.csv else (args.format or "txt"))

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root, args.varnish_version)
    targets: Dict[str, List[Path]] = {"varnish": []}
    for c in (args.config or []) + (args.paths or []):
        p = _resolve_input(ctx, c)
        if p is None:
            print(f"[ERROR] not found: {c}", file=sys.stderr)
            return 1
        targets["varnish"].append(p)
    if args.root or args.scan:
        base = ctx.root if ctx.root else Path("/")
        found = discover(base)
        known = {os.path.abspath(p) for p in targets["varnish"]}
        for p in found:
            if os.path.abspath(p) not in known:
                targets["varnish"].append(p)
        targets["system"] = [base]
        if not found:
            print(f"[!] no Varnish configuration discovered under {base}", file=sys.stderr)
    if not targets["varnish"]:
        if args.root or args.scan:
            return 0
        parser.print_help()
        return 0

    result = audit_targets(targets, ctx)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
