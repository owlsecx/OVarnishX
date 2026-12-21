

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Set, Tuple, ipaddress, re
from .config import CONFIG
from .installation import BF, F, Install, _protected
from .knowledge import _CLIENT_IP_HDRS, _CRED_WORDS, _FWD_HOST_HDRS, _METADATA_HOSTS, _UGC_PATHS
from .paths import _perms_on, is_world_readable, mode_str
from .vcl_lexer import enclosing_blocks, human_secs, ip_kind, match_brace, top_level, vcl_duration
from .vcl_model import Block, VclSet

# ═══════════════════════════════════════════════════════════════
# CHECKS — VCL
# ═══════════════════════════════════════════════════════════════

def _acl_entries(b: Block) -> List[Tuple[bool, str, Optional[int], int]]:
    out = []
    for m in re.finditer(r"(!?)\s*\"([^\"]+)\"\s*(?:/\s*(\d+))?\s*;", b.body):
        out.append((m.group(1) == "!", m.group(2).strip(), int(m.group(3)) if m.group(3) else None, m.start(2) - 1))
    return out

def _acl_names_used_for(vs: VclSet) -> Set[str]:
    names: Set[str] = set()
    for b, m in vs.find(r"(?:client|remote)\.ip\s*!?~\s*(\w+)"):
        names.add(m.group(1))
    return names

def check_purge(vs: VclSet) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    used = _acl_names_used_for(vs)
    for b in vs.of_kind("acl"):
        relevant = b.name in used or re.search(r"purge|ban|invalidat|admin|refresh|trusted|internal", b.name, re.I)
        for neg, val, mask, pos in _acl_entries(b):
            if neg:
                continue
            v = val.strip()
            ev = "acl " + b.name + ' { "' + v + '"' + ("/" + str(mask) if mask is not None else "") + "; }"
            if v in ("*", "0.0.0.0", "::", "0/0", "0.0.0.0/0", "::/0") and (mask in (None, 0) or v in ("*", "0.0.0.0/0", "::/0")):
                if v in ("0.0.0.0", "::") and mask is None:
                    continue
                ff.append(BF("OVX-052", b, pos, ev, severity=None if relevant else "high"))
                continue
            try:
                net = ipaddress.ip_network(v + ("/" + str(mask) if mask is not None else ""), strict=False)
            except ValueError:
                if v.lower() not in ("localhost",) and not re.fullmatch(r"[\d./:a-fA-F]+", v):
                    ff.append(BF("OVX-055", b, pos, ev))
                continue
            if net.prefixlen == 0:
                ff.append(BF("OVX-052", b, pos, ev))
            elif net.version == 4 and relevant and (net.prefixlen <= 8 or (not net.is_private and net.prefixlen <= 16)):
                ff.append(BF("OVX-053", b, pos, ev))
            elif net.version == 6 and relevant and net.prefixlen <= 32:
                ff.append(BF("OVX-053", b, pos, ev))
    protected_any = False
    unprot = False
    for b, m in vs.find(r"req\.method\s*==\s*\"(PURGE|BAN|REFRESH|XKEY|PURGEALL|FULLBAN)\"", ["vcl_recv"]):
        acl, tok = _protected(b, m.start())
        meth = m.group(1).upper()
        if acl:
            protected_any = True
        elif tok:
            ff.append(BF("OVX-056", b, m.start()))
        else:
            ff.append(BF("OVX-050" if meth == "PURGE" else "OVX-051", b, m.start()))
            unprot = True
    # return(purge) reachable without a method test at all
    if not vs.find(r"req\.method\s*==\s*\"PURGE\"", ["vcl_recv"]):
        for b, m in vs.find(r"return\s*\(\s*purge\s*\)", ["vcl_recv"]):
            acl, tok = _protected(b, m.start())
            if not acl and not tok:
                ff.append(BF("OVX-050", b, m.start())); unprot = True
    for b, m in vs.find(r"\bban\s*\(([^;]*)\)\s*;"):
        arg = m.group(1)
        if re.search(r"req\.(?:url|http\.)", arg, re.I):
            acl, _tok = _protected(b, m.start())
            if not acl:
                ff.append(BF("OVX-054", b, m.start()))
    if protected_any and not unprot:
        b0 = vs.subs("vcl_recv")[0]
        ff.append(F("OVX-181", "client.ip ACL guards invalidation", b0.file, b0.line))
    return ff

def _ttl_sets(b: Block, text: str, base: int = 0) -> List[Tuple[float, int, str]]:
    out = []
    for m in re.finditer(r"set\s+beresp\.ttl\s*=\s*([\w.]+)\s*;", text, re.I):
        d = vcl_duration(m.group(1))
        if d is not None:
            out.append((d, base + m.start(), m.group(0)))
    return out

def check_cache(vs: VclSet) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    recv_all = vs.sub_text("vcl_recv")
    for b in vs.subs("vcl_recv"):
        tl = top_level(b.body)
        mh = re.search(r"return\s*\(\s*hash\s*\)", tl, re.I)
        if mh:
            pos = b.body.lower().rfind("return")
            if not re.search(r"req\.http\.authorization", recv_all, re.I):
                ff.append(BF("OVX-060", b, pos))
            if not re.search(r"req\.http\.cookie", recv_all, re.I):
                ff.append(BF("OVX-061", b, pos))
        mp = re.search(r"return\s*\(\s*pipe\s*\)", tl, re.I)
        if mp:
            ff.append(BF("OVX-068", b, b.body.lower().rfind("pipe")))
        for m in re.finditer(r"if\s*\(([^{]*?\breq\.http\.(?:authorization|cookie)\b[^{]*)\)\s*\{", b.body, re.I):
            cond = m.group(1)
            if re.search(r"!\s*req\.http\.(?:authorization|cookie)\b|!~|==\s*\"\"", cond, re.I):
                continue
            cb = match_brace(b.body, m.end() - 1)
            blk = b.body[m.end():cb if cb > 0 else len(b.body)]
            if re.search(r"return\s*\(\s*(?:hash|lookup)\s*\)", blk, re.I) and not re.search(r"return\s*\(\s*pass", blk, re.I):
                ff.append(BF("OVX-062", b, m.start()))
    if re.search(r"return\s*\(\s*pipe\s*\)", recv_all, re.I):
        pipe = vs.sub_text("vcl_pipe")
        if not re.search(r"bereq\.http\.connection\s*=\s*\"close\"", pipe, re.I):
            b0 = vs.subs("vcl_recv")[0]
            ff.append(F("OVX-069", "vcl_pipe has no set bereq.http.connection = \"close\"",
                        (vs.subs("vcl_pipe") or [b0])[0].file, (vs.subs("vcl_pipe") or [b0])[0].line))
    ber_all = vs.sub_text("vcl_backend_response")
    for b in vs.subs("vcl_backend_response"):
        body = b.body
        # TTL inside a Set-Cookie branch
        for m in re.finditer(r"if\s*\(([^{]*beresp\.http\.set-cookie[^{]*)\)\s*\{", body, re.I):
            if re.search(r"!\s*beresp\.http\.set-cookie|!~", m.group(1), re.I):
                continue
            cb = match_brace(body, m.end() - 1)
            blk = body[m.end():cb if cb > 0 else len(body)]
            if re.search(r"uncacheable\s*=\s*true|return\s*\(\s*pass", blk, re.I):
                continue
            for d, pos, txt in _ttl_sets(b, blk, m.end()):
                if d > 0:
                    ff.append(BF("OVX-064", b, pos, "Set-Cookie branch: " + txt + " (" + human_secs(d) + ")"))
        tl = top_level(body)
        delivers = bool(re.search(r"return\s*\(\s*deliver\s*\)", tl, re.I))
        ttls = _ttl_sets(b, body)
        if ttls and delivers:
            d, pos, txt = max(ttls)
            if not re.search(r"set-cookie", ber_all, re.I):
                ff.append(BF("OVX-063", b, pos, txt + " (" + human_secs(d) + ") + unconditional return(deliver)"))
            if not re.search(r"cache-control|surrogate-control", ber_all, re.I):
                ff.append(BF("OVX-065", b, pos, txt + " without Cache-Control check"))
        elif ttls and not re.search(r"cache-control|surrogate-control|set-cookie", ber_all, re.I):
            d, pos, txt = max(ttls)
            if d >= float(CONFIG.get("max_ttl_hours", 24)) * 3600:
                ff.append(BF("OVX-065", b, pos, txt + " (" + human_secs(d) + ") without Cache-Control check"))
        m = re.search(r"unset\s+beresp\.http\.set-cookie\s*;", tl, re.I)
        if m:
            pos = body.lower().find("unset beresp.http.set-cookie")
            ff.append(BF("OVX-066", b, max(0, pos)))
        for m in re.finditer(r"set\s+beresp\.(grace|keep)\s*=\s*([\w.]+)\s*;", body, re.I):
            d = vcl_duration(m.group(2))
            if d is not None and d >= 7 * 86400:
                ff.append(BF("OVX-067", b, m.start(), m.group(0) + " (" + human_secs(d) + ")"))
    return ff

def check_poison(vs: VclSet) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    hash_all = vs.sub_text("vcl_hash")
    custom_lookup = False
    for b in vs.subs("vcl_hash"):
        if re.search(r"return\s*\(\s*lookup\s*\)", top_level(b.body), re.I):
            custom_lookup = True
            if not re.search(r"hash_data\s*\(\s*(?:req\.http\.host|server\.ip|req\.http\.x-host-normalized|bereq\.http\.host)",
                             hash_all, re.I):
                ff.append(BF("OVX-070", b, b.body.lower().rfind("return")))
    rx = r"hash_data\s*\(\s*req\.http\." + _FWD_HOST_HDRS + r"\b"
    for b, m in vs.find(rx):
        ff.append(BF("OVX-071", b, m.start()))
    for b, m in vs.find(r"set\s+req\.http\.host\s*=\s*req\.http\." + _FWD_HOST_HDRS + r"\b"):
        ff.append(BF("OVX-072", b, m.start()))
    recv = vs.sub_text("vcl_recv")
    if vs.has_sub("vcl_recv") and not re.search(r"req\.http\.x-forwarded-host", recv, re.I) and not \
            re.search(r"req\.http\.x-original-url", recv, re.I):
        b0 = vs.subs("vcl_recv")[0]
        ff.append(F("OVX-073", "vcl_recv never unsets X-Forwarded-Host / X-Original-URL", b0.file, b0.line))
    for b, m in vs.find(r"hash_data\s*\(\s*req\.http\.cookie\s*\)"):
        ff.append(BF("OVX-074", b, m.start()))
    for b, m in vs.find(r"hash_data\s*\(\s*req\.http\.user-agent\s*\)|set\s+beresp\.http\.vary\s*=\s*\"[^\"]*(?:user-agent|\*)"):
        ff.append(BF("OVX-075", b, m.start()))
    if not ff or not any(f["rule"] in ("OVX-070", "OVX-071") for f in ff):
        if not custom_lookup or re.search(r"hash_data\s*\(\s*req\.http\.host", hash_all, re.I):
            src = (vs.subs("vcl_hash") or vs.subs("vcl_recv") or [None])[0]
            if src is not None:
                ff.append(F("OVX-182", "builtin vcl_hash" if not custom_lookup else "hash_data(req.http.host)",
                            src.file, src.line))
    return ff

def check_headers(vs: VclSet) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for b, m in vs.find(r"std\.ip\s*\(\s*(?:regsub\s*\(\s*)?req\.http\." + _CLIENT_IP_HDRS + r"\b"):
        ff.append(BF("OVX-080", b, m.start()))
    for b, m in vs.find(r"req\.http\." + _CLIENT_IP_HDRS + r"\s*~\s*\"\^?(?:127|10|192|172)"):
        ff.append(BF("OVX-080", b, m.start()))
    recv = vs.sub_text("vcl_recv")
    if vs.has_sub("vcl_recv") and not re.search(r"(?:set|unset)\s+req\.http\.x-forwarded-for", recv, re.I):
        b0 = vs.subs("vcl_recv")[0]
        ff.append(F("OVX-081", "no set/unset req.http.X-Forwarded-For in vcl_recv", b0.file, b0.line))
    for b, m in vs.find(r"std\.(?:log|syslog)\s*\(([^;]*" + _CRED_WORDS + r"[^;]*)\)\s*;"):
        arg = m.group(1)
        if re.search(r"(?:req|bereq|resp|beresp)\.http\." + _CRED_WORDS + r"|" + _CRED_WORDS + r"\s*=?\s*\"\s*\+", arg, re.I) \
                or re.search(r"req\.url", arg, re.I) and re.search(r"password|token|secret", arg, re.I):
            ff.append(BF("OVX-082", b, m.start()))
    dl = vs.sub_text("vcl_deliver")
    if not (re.search(r"unset\s+resp\.http\.x-varnish", dl, re.I) and re.search(r"unset\s+resp\.http\.via", dl, re.I)):
        src = (vs.subs("vcl_deliver") or vs.subs("vcl_recv") or [None])[0]
        if src is not None:
            missing = [h for h in ("X-Varnish", "Via", "Server", "X-Powered-By")
                       if not re.search(r"unset\s+resp\.http\." + h, dl, re.I)]
            ff.append(F("OVX-083", "not unset in vcl_deliver: " + ", ".join(missing), src.file, src.line))
    for b, m in vs.find(r"set\s+resp\.http\.([\w-]+)\s*=\s*([^;]*)", ["vcl_deliver", "vcl_synth"]):
        name, val = m.group(1).lower(), m.group(2)
        if re.search(r"obj\.hits|server\.hostname|server\.identity|beresp\.backend|req\.backend_hint|bereq\.backend|"
                     r"backend\.name|local\.ip|server\.ip", val, re.I) or name in ("x-backend", "x-cache-hits", "x-served-by"):
            acl, _t = _protected(b, m.start())
            if not acl:
                ff.append(BF("OVX-084", b, m.start()))
    for b, m in vs.find(r"set\s+bereq\.http\.authorization\s*=\s*\"[^\"]+\""):
        ff.append(BF("OVX-085", b, m.start()))
    return ff

def check_secrets_in_vcl(vs: VclSet) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    rx = re.compile(r"\"(?:Basic|Bearer)\s+[A-Za-z0-9+/=._~-]{6,}\"|req\.http\.[\w-]*(?:token|secret|key|pass|signature)[\w-]*\s*"
                    r"(?:==|!=)\s*\"[^\"]{6,}\"|set\s+bereq\.http\.[\w-]*(?:authorization|token|secret|key)[\w-]*\s*=\s*\"[^\"]{6,}\"",
                    re.I)
    for p, disp, raw, clean in vs.files:
        for m in rx.finditer(clean):
            ln = clean.count("\n", 0, m.start()) + 1
            line_txt = clean.splitlines()[ln - 1] if clean.splitlines() else m.group(0)
            ff.append(F("OVX-012", line_txt, disp, ln))
            if _perms_on() and is_world_readable(p):
                ff.append(F("OVX-152", disp + " mode " + mode_str(p), disp))
    return ff

def check_errors(vs: VclSet) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    syn = r"(?:synthetic\s*\((.*?)\)\s*;|synth\s*\(\s*\d+\s*,(.*?)\)\s*\))"
    for b, m in vs.find(syn, flags=re.I | re.S):
        arg = (m.group(1) or "") + (m.group(2) or "")
        if re.search(r"\breq\.(?:url|http\.)|\bbereq\.(?:url|http\.)", arg, re.I):
            ff.append(BF("OVX-090", b, m.start()))
        elif re.search(r"beresp\.reason|bereq\.backend|beresp\.backend|server\.hostname|server\.identity|"
                       r"guru meditation|backend\.name|local\.ip|\bxid\b", arg, re.I):
            ff.append(BF("OVX-091", b, m.start()))
    for b, m in vs.find(r"set\s+(?:resp|beresp)\.reason\s*=\s*[^;]*req\.(?:url|http\.)", flags=re.I):
        ff.append(BF("OVX-090", b, m.start()))
    if vs.blocks and not vs.has_sub("vcl_backend_error") and vs.has_sub("vcl_recv"):
        b0 = vs.subs("vcl_recv")[0]
        ff.append(F("OVX-092", "no vcl_backend_error override", b0.file, 0))
    return ff

def check_esi(vs: VclSet, inst: Install) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    xml_off = any("+esi_disable_xml_check" in (c.params().get("feature", "")).lower() for c in inst.cmdlines)
    for b, m in vs.find(r"set\s+beresp\.do_esi\s*=\s*true", ["vcl_backend_response"]):
        chain = enclosing_blocks(b.body, m.start())
        conds = " ".join(c for c, _s, _e in chain)
        if re.search(r"(?:url|bereq\.url)\s*~\s*\"[^\"]*" + _UGC_PATHS, conds, re.I):
            ff.append(BF("OVX-101", b, m.start(), b.snippet(m.start()) + "  [ESI on user-content path]"))
        elif not chain:
            if xml_off:
                ff.append(BF("OVX-101", b, m.start(), b.snippet(m.start()) + "  [+ esi_disable_xml_check]"))
            else:
                ff.append(BF("OVX-100", b, m.start()))
    for p, disp, raw, clean in vs.files:
        for m in re.finditer(r"\bC\{", clean):
            ff.append(F("OVX-102", "C{ ... }C inline C", disp, clean.count("\n", 0, m.start()) + 1))
    return ff

def check_backends(vs: VclSet) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    probes = {b.name for b in vs.of_kind("probe")}
    for b in vs.of_kind("backend"):
        pr = b.props()
        if not pr and re.search(r"\bnone\b", b.body):
            continue
        host = pr.get("host", "").strip('"')
        port = pr.get("port", "80").strip('"')
        ev = "backend " + b.name + " .host=" + host + " .port=" + port
        k = ip_kind(host) if host else "loopback"
        if host.lower() in _METADATA_HOSTS or k == "linklocal" and host.startswith("169.254"):
            ff.append(F("OVX-115", ev, b.file, b.line))
            continue
        if k not in ("loopback",) and not host.startswith("/") and "path" not in pr:
            tls = re.search(r"\.ssl\s*=\s*(?:1|true)|\.ssl_sni|\.tls\b", b.body, re.I) or port in ("443", "8443")
            if not tls and "probe" not in pr:
                ff.append(F("OVX-110", ev + " (http, no probe)", b.file, b.line))
        missing = [t for t in ("connect_timeout", "first_byte_timeout") if t not in pr]
        if missing:
            ff.append(F("OVX-111", ev + " missing ." + " / .".join(missing), b.file, b.line))
        if "max_connections" not in pr:
            ff.append(F("OVX-112", ev, b.file, b.line))
        for t in ("first_byte_timeout", "between_bytes_timeout", "connect_timeout"):
            if t in pr:
                d = vcl_duration(pr[t])
                if d is not None and d >= 300:
                    ff.append(F("OVX-113", ev + " ." + t + "=" + pr[t], b.file, b.line))
        if re.search(r"\.ssl_verify_(?:peer|host)\s*=\s*(?:0|false)", b.body, re.I):
            ff.append(F("OVX-116", ev, b.file, b.line))
    for b, m in vs.find(r"(?:backend_hint|\.backend)\s*=\s*[^;]*req\.http\.|\.(?:backend|resolve|service)\s*\(\s*(?:host\s*=\s*)?req\.http\."):
        ff.append(BF("OVX-114", b, m.start()))
    return ff

def check_vcl_syntax(vs: VclSet) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    main_disp = {vs.ctx.display(p) for p in vs.mains}
    for ver, disp, ln in vs.versions:
        if not ver and disp in main_disp:
            ff.append(F("OVX-162", disp + " has no 'vcl 4.x;' line", disp, ln))
        elif ver == "4.0":
            ff.append(F("OVX-161", "vcl 4.0;", disp, ln))
    dep = (r"\breq\.request\b|\bobj\.lastuse\b|\bremove\s+(?:req|beresp|resp|bereq|obj)\.|^\s*purge\s*;|"
           r"\berror\s+\d{3}\b|\bberesp\.storage_hint\b|\breq\.grace\b|\bobj\.grace\b\s*=\s*")
    for b, m in vs.find(dep, flags=re.I | re.M):
        ff.append(BF("OVX-163", b, m.start()))
    for b, m in vs.find(r"return\s*\(\s*lookup\s*\)", ["vcl_recv"]):
        ff.append(BF("OVX-163", b, m.start(), "return(lookup) in vcl_recv (VCL 3)"))
    return ff
