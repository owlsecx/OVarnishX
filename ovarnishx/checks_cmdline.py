

from __future__ import annotations
from .deps import Any, Dict, List, Path, Set, Tuple, os, re
from .config import CONFIG
from .installation import F, Install
from .knowledge import _TRIVIAL_SECRETS
from .paths import _perms_on, in_world_dir, is_group_readable, is_group_writable, is_world_readable, is_world_writable, mode_str
from .vcl_lexer import ip_kind, is_loopback, size_bytes, split_hostport, vcl_duration

# ═══════════════════════════════════════════════════════════════
# CHECKS — varnishd command line
# ═══════════════════════════════════════════════════════════════

_T_RULE: Dict[str, str] = {"wildcard": "OVX-001", "public": "OVX-002", "private": "OVX-003",
                            "hostname": "OVX-003", "linklocal": "OVX-003"}

def check_mgmt(inst: Install) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for c in inst.cmdlines:
        ts = [t for t in c.get("-T") if t.lower() != "none"]
        ss = c.get("-S")
        good_t = bool(ts)
        for t in ts:
            rid = _T_RULE.get(ip_kind(split_hostport(t)[0]), "")
            if rid:
                ff.append(F(rid, "-T " + t, c.source, c.line)); good_t = False
        if any(s.lower() == "none" for s in ss):
            ff.append(F("OVX-005", "-S none", c.source, c.line)); good_t = False
        elif ts and not ss:
            ff.append(F("OVX-004", "-T " + ts[0] + " without -S", c.source, c.line)); good_t = False
        for m in c.get("-M"):
            if not is_loopback(split_hostport(m)[0]):
                ff.append(F("OVX-011", "-M " + m, c.source, c.line))
        if good_t and ss:
            ff.append(F("OVX-180", "-T " + ts[0] + " -S " + ss[0], c.source, c.line))
    # secret files: those named by -S plus any /etc/varnish/secret in scope
    seen: Set[str] = set()
    paths: List[Tuple[Path, str, int]] = []
    for s, src, ln in inst.secret_paths():
        if s.lower() == "none" or not s:
            continue
        rp = inst.ctx.real(s)
        if not rp.exists():
            ff.append(F("OVX-009", "-S " + s, src, ln))
            continue
        paths.append((rp, src, ln))
    for p in inst.files.get("secret", []):
        paths.append((p, inst.disp(p), 0))
    for rp, src, ln in paths:
        k = os.path.abspath(rp)
        if k in seen:
            continue
        seen.add(k)
        d = inst.disp(rp)
        if _perms_on():
            if is_world_writable(rp) or is_group_writable(rp):
                ff.append(F("OVX-007", d + " mode " + mode_str(rp), d))
            if is_world_readable(rp):
                ff.append(F("OVX-006", d + " mode " + mode_str(rp), d))
            elif is_group_readable(rp):
                ff.append(F("OVX-008", d + " mode " + mode_str(rp), d))
        try:
            body = rp.read_bytes()[:4096].strip()
        except OSError:
            continue
        if len(body) < 16 or body.decode("latin-1").lower() in _TRIVIAL_SECRETS:
            ff.append(F("OVX-010", d + " (" + str(len(body)) + " bytes, content masked)", d))
    return ff

def _listen_parts(v: str) -> Tuple[str, str, List[str]]:
    """-a value → (name, address, options)."""
    parts = [x.strip() for x in v.split(",")]
    addr = parts[0]
    name = ""
    if "=" in addr and not addr.startswith("["):
        name, _, addr = addr.partition("=")
    return name, addr, parts[1:]

def check_listen(inst: Install) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for c in inst.cmdlines:
        al = c.get("-a")
        if not al and not c.has("-d") and c.opts:
            ff.append(F("OVX-021", "no -a in: " + c.text[:120], c.source, c.line))
        for v in al:
            _n, addr, opts = _listen_parts(v)
            optl = [o.lower() for o in opts]
            proxy = "proxy" in optl
            if addr.startswith("/") or addr.startswith("@"):
                mode = next((o.split("=", 1)[1] for o in optl if o.startswith("mode=")), "")
                if mode and re.fullmatch(r"[0-7]{3,4}", mode) and int(mode, 8) & 0o006:
                    ff.append(F("OVX-023", "-a " + v, c.source, c.line))
                continue
            h, _p = split_hostport(addr)
            k = ip_kind(h)
            if proxy and k in ("wildcard", "public"):
                ff.append(F("OVX-022", "-a " + v, c.source, c.line))
            elif k == "wildcard" and CONFIG.get("behind_lb", True):
                ff.append(F("OVX-020", "-a " + v, c.source, c.line))
    return ff

def check_runtime(inst: Install) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for c in inst.cmdlines:
        src, ln = c.source, c.line
        for j in c.get("-j"):
            jl = j.lower()
            if jl.strip() == "none":
                ff.append(F("OVX-030", "-j " + j, src, ln))
            elif re.search(r"(?:^|,)(?:user|workuser)=root\b", jl):
                ff.append(F("OVX-031", "-j " + j, src, ln))
        for u in c.get("-u"):
            if u.strip() in ("root", "0"):
                ff.append(F("OVX-031", "-u " + u, src, ln))
        pm = c.params()
        feats = (pm.get("feature", "") + "," + pm.get("vcc_feature", "")).lower()
        if pm.get("vcc_allow_inline_c", "").lower() in ("on", "true", "1") or "+allow_inline_c" in feats:
            ff.append(F("OVX-032", "-p vcc_allow_inline_c / vcc_feature=+allow_inline_c", src, ln))
        if pm.get("vcc_unsafe_path", "").lower() in ("on", "true", "1") or "+unsafe_path" in feats:
            ff.append(F("OVX-033", "-p vcc_unsafe_path=on", src, ln))
        tpm = pm.get("thread_pool_max", "")
        if tpm:
            n = re.sub(r"\D", "", tpm)
            pools = int(re.sub(r"\D", "", pm.get("thread_pools", "2")) or 2)
            if tpm.lower() in ("unlimited", "inf", "-1", "0") or (n and int(n) > int(CONFIG.get("max_thread_pool", 5000))):
                ff.append(F("OVX-034", "thread_pool_max=" + tpm + " × thread_pools=" + str(pools), src, ln))
        ti = vcl_duration(pm.get("timeout_idle", "")) if pm.get("timeout_idle") else None
        st = vcl_duration(pm.get("send_timeout", "")) if pm.get("send_timeout") else None
        if (ti is not None and ti > float(CONFIG.get("max_timeout_idle_s", 30))) or (st is not None and st > 1800):
            ff.append(F("OVX-035", "timeout_idle=" + pm.get("timeout_idle", "default") + " send_timeout=" +
                        pm.get("send_timeout", "default"), src, ln))
        for k in ("http_req_size", "http_req_hdr_len", "http_resp_size", "http_resp_hdr_len", "workspace_client"):
            if k in pm:
                b = size_bytes(pm[k])
                if b is not None and b >= 1024 * 1024:
                    ff.append(F("OVX-036", k + "=" + pm[k], src, ln))
        if "+esi_disable_xml_check" in feats:
            ff.append(F("OVX-037", "feature=+esi_disable_xml_check", src, ln))
        if "+esi_ignore_https" in feats:
            ff.append(F("OVX-038", "feature=+esi_ignore_https", src, ln))
        for s in c.get("-s"):
            parts = [x.strip() for x in s.split(",")]
            name_kind = parts[0].split("=", 1)[-1].lower()
            rest = parts[1:]
            if name_kind in ("malloc", "default", "umem") and not rest:
                ff.append(F("OVX-039", "-s " + s, src, ln))
            if name_kind in ("file", "mse", "persistent"):
                if rest and in_world_dir(rest[0]):
                    ff.append(F("OVX-040", "-s " + s, src, ln))
                if len(rest) < 2:
                    ff.append(F("OVX-039", "-s " + s + " (no size)", src, ln))
        for n_ in c.get("-n"):
            if in_world_dir(n_):
                ff.append(F("OVX-040", "-n " + n_, src, ln))
        if c.has("-b") and not c.has("-f"):
            ff.append(F("OVX-041", "-b " + (c.get("-b") or [""])[0], src, ln))
    if inst.files.get("unit") and inst.unit_text:
        hard = [d for d in ("NoNewPrivileges", "ProtectSystem", "ProtectHome", "PrivateTmp", "ProtectKernelModules")
                if re.search(r"^\s*" + d + r"\s*=\s*(?:yes|true|on|full|strict|1)", inst.unit_text, re.M | re.I)]
        if not hard:
            u = inst.files["unit"][0]
            ff.append(F("OVX-042", "no NoNewPrivileges/ProtectSystem/PrivateTmp in varnish unit", inst.disp(u)))
    return ff
