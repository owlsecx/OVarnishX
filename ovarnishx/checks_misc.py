

from __future__ import annotations
from .deps import Any, Dict, List, Path, Set, Tuple, os, re, stat
from .checks_cmdline import check_listen, check_mgmt, check_runtime
from .checks_vcl import check_backends, check_cache, check_errors, check_esi, check_headers, check_poison, check_purge, check_secrets_in_vcl, check_vcl_syntax
from .installation import F, Install
from .knowledge import _MIN_SUPPORTED_FEATURE, _SUPPORTED_LTS, _WEAK_CIPHER_RE
from .paths import _perms_on, file_mode, in_world_dir, is_world_readable, is_world_writable, mode_str
from .rules import finding
from .vcl_lexer import is_loopback, split_hostport

# ═══════════════════════════════════════════════════════════════
# CHECKS — logging, hitch, files, version
# ═══════════════════════════════════════════════════════════════

def check_logging(inst: Install) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not inst.system_view:
        return ff
    anchor = (inst.files.get("unit") or inst.files.get("env") or [Path("varnish")])[0]
    if not inst.ncsa_cmds and not inst.files.get("ncsa_unit") and not inst.files.get("ncsa_env"):
        ff.append(F("OVX-120", "no varnishncsa unit / default file found", inst.disp(anchor)))
    elif not inst.ncsa_enabled and inst.ctx.root is not None:
        u = (inst.files.get("ncsa_unit") or inst.files.get("ncsa_env") or [anchor])[0]
        ff.append(F("OVX-121", "varnishncsa not enabled (no *.wants link)", inst.disp(u)))
    elif inst.ncsa_enabled:
        ff.append(F("OVX-184", "varnishncsa enabled", inst.disp((inst.files.get("ncsa_unit") or [anchor])[0])))
    for c in inst.ncsa_cmds + inst.vlog_cmds:
        fmt = " ".join(c.get("-F"))
        for ffile in c.get("-f"):
            try:
                fmt += " " + inst.ctx.real(ffile).read_text(encoding="utf-8", errors="replace")[:4000]
            except OSError:
                pass
        if re.search(r"%\{(?:authorization|cookie|proxy-authorization|x-api-key)\}i|%\{set-cookie\}o", fmt, re.I):
            ff.append(F("OVX-122", "-F " + re.sub(r"\s+", " ", fmt)[:140], c.source, c.line))
        for w in c.get("-w"):
            rp = inst.ctx.real(w)
            if in_world_dir(w):
                ff.append(F("OVX-123", "-w " + w + " (world-writable directory)", c.source, c.line))
            elif _perms_on() and ((rp.exists() and (is_world_readable(rp) or is_world_writable(rp))) or
                                  (rp.parent.exists() and is_world_writable(rp.parent))):
                ff.append(F("OVX-123", "-w " + w + " mode " + (mode_str(rp) if rp.exists() else "dir " + mode_str(rp.parent)),
                            c.source, c.line))
    return ff

def _has_key(p: Path) -> bool:
    try:
        return "PRIVATE KEY" in p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return True

def check_hitch(inst: Install) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for p, h in inst.hitch:
        disp = inst.disp(p)
        g = h["globals"]
        scopes = [g] + h["frontends"]
        protos_seen = False
        for sc in scopes:
            if "tls-protos" in sc:
                protos_seen = True
                v, ln = sc["tls-protos"]
                bad = [x for x in re.split(r"[\s,]+", v) if x.upper() in ("SSLV3", "TLSV1.0", "TLSV1", "TLSV1.1")]
                ff.append(F("OVX-130" if bad else "OVX-183", "tls-protos = " + v, disp, ln))
            for legacy in ("ssl", "tls"):
                if legacy in sc and sc[legacy][0].lower() in ("on", "true", "yes"):
                    protos_seen = True
                    ff.append(F("OVX-130", legacy + " = on (legacy flag enables SSLv3/TLSv1.0+)", disp, sc[legacy][1]))
            if "ciphers" in sc:
                v, ln = sc["ciphers"]
                weak = [c for c in re.split(r"[:\s,]+", v) if c and not c.startswith("!") and _WEAK_CIPHER_RE.match(c.lstrip("+-"))]
                if weak:
                    ff.append(F("OVX-131", "ciphers: " + ":".join(weak[:6]), disp, ln))
        if not protos_seen:
            ff.append(F("OVX-140", "no tls-protos in " + disp, disp))
        u = g.get("user", ("", 0))
        if not u[0] or u[0] in ("root", "0"):
            ff.append(F("OVX-134", "user = " + (u[0] or "(unset)"), disp, u[1]))
        pv = g.get("prefer-server-ciphers")
        if pv and pv[0].lower() in ("off", "false", "no"):
            ff.append(F("OVX-135", "prefer-server-ciphers = " + pv[0], disp, pv[1]))
        be = g.get("backend")
        if be and not be[0].startswith("/") and not is_loopback(split_hostport(be[0])[0]):
            ff.append(F("OVX-136", "backend = " + be[0], disp, be[1]))
        wp = [g.get(k) for k in ("write-proxy-v2", "write-proxy-v1", "write-proxy", "proxy-proxy")]
        if not any(x and x[0].lower() in ("on", "true", "yes") for x in wp):
            ff.append(F("OVX-137", "write-proxy-v2 not enabled", disp))
        if _perms_on() and is_world_readable(p) and _has_key(p):
            ff.append(F("OVX-132", disp + " (inline key) mode " + mode_str(p), disp))
        for v, ln in h["pems"]:
            rp = inst.ctx.real(v, base=p.parent)
            if not rp.is_file():
                ff.append(F("OVX-133", "pem-file = " + v, disp, ln))
                continue
            if _perms_on() and is_world_readable(rp) and _has_key(rp):
                ff.append(F("OVX-132", inst.disp(rp) + " mode " + mode_str(rp), disp, ln))
    return ff

def check_files(inst: Install) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not _perms_on():
        return ff
    allp: List[Path] = [p for p, _d, _r, _c in inst.vcl.files]
    for k in ("env", "unit", "dropin", "hitch", "ncsa_unit", "ncsa_env"):
        allp += inst.files.get(k, [])
    dirs: Set[str] = set()
    seen: Set[str] = set()
    for p in allp:
        a = os.path.abspath(p)
        if a in seen:
            continue
        seen.add(a)
        if is_world_writable(p):
            ff.append(F("OVX-150", inst.disp(p) + " mode " + mode_str(p), inst.disp(p)))
        dirs.add(os.path.dirname(a))
    for d in sorted(dirs):
        dp = Path(d)
        if dp.name.startswith("varnish") or any(dp == q.parent for q, _d, _r, _c in inst.vcl.files):
            if is_world_writable(dp) and not (file_mode(dp) or 0) & stat.S_ISVTX:
                ff.append(F("OVX-151", inst.disp(dp) + " mode " + mode_str(dp), inst.disp(dp)))
    return ff

def _ver_tuple(v: str) -> Tuple[int, int]:
    m = re.match(r"(\d+)\.(\d+)", v or "")
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)

def check_version(inst: Install) -> List[Dict[str, Any]]:
    if not inst.version:
        return []
    t = _ver_tuple(inst.version)
    if t == (0, 0):
        return []
    supported = t in _SUPPORTED_LTS or t >= _MIN_SUPPORTED_FEATURE
    if supported:
        return []
    return [F("OVX-160", "Varnish " + inst.version + " (source: " + (inst.version_src or "?") + ")",
              inst.version_src or "")]

def summarize(inst: Install) -> Dict[str, Any]:
    vs = inst.vcl
    c0 = inst.cmdlines[0] if inst.cmdlines else None
    s: Dict[str, Any] = {"role": "Varnish Cache" + (" + Hitch" if inst.hitch else "")}
    s["vcl_files"] = len(vs.files)
    s["vcl_version"] = ",".join(sorted({v for v, _d, _l in vs.versions if v})) or "-"
    s["backends"] = len(vs.of_kind("backend"))
    s["acls"] = ",".join(b.name for b in vs.of_kind("acl")) or "none"
    s["subs"] = ",".join(sorted({b.name for b in vs.of_kind("sub")}))[:80] or "-"
    if c0:
        s["listen (-a)"] = " ".join(c0.get("-a")) or "default :80"
        s["admin (-T)"] = " ".join(c0.get("-T")) or "default localhost"
        s["secret (-S)"] = " ".join(c0.get("-S")) or "none"
        s["jail (-j)"] = " ".join(c0.get("-j")) or "unix (default)"
        s["storage (-s)"] = " ".join(c0.get("-s")) or "default"
        s["params (-p)"] = str(len(c0.get("-p")))
    s["varnishncsa"] = "enabled" if inst.ncsa_enabled else ("configured" if inst.ncsa_cmds else "unknown")
    if inst.hitch:
        s["hitch"] = ",".join(inst.disp(p) for p, _h in inst.hitch)
    s["vmods"] = ",".join(sorted(set(vs.imports))) or "-"
    s["version"] = inst.version or "unknown"
    return s

def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OVX-191", title="Internal check error", file=display, severity="info",
                          evidence=type(e).__name__ + ": " + str(e)))

def audit_install(inst: Install) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    vs = inst.vcl
    for fn in (check_mgmt, check_listen, check_runtime, check_logging, check_hitch, check_files, check_version):
        _safe_run(ff, lambda fn=fn: fn(inst), inst.label)
    if vs.files:
        for fn2 in (check_purge, check_cache, check_poison, check_headers, check_secrets_in_vcl,
                    check_errors, check_backends, check_vcl_syntax):
            _safe_run(ff, lambda fn2=fn2: fn2(vs), inst.label)
        _safe_run(ff, lambda: check_esi(vs, inst), inst.label)
    elif inst.cmdlines:
        ff.append(F("OVX-196", "daemon config without VCL", inst.cmdlines[0].source, inst.cmdlines[0].line))
    return ff
