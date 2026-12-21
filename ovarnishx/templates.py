

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, json, os, re, shutil, tempfile, textwrap
from .audit import audit_targets
from .config import CONFIG
from .demo import _DEMO_A_DEFAULT, _DEMO_A_HITCH, _DEMO_A_LEGACY, _DEMO_A_PURGE, _DEMO_A_UNIT, _DEMO_A_VCL, _DEMO_B_DEFAULT, _DEMO_B_HITCH, _DEMO_B_NCSA, _DEMO_B_UNIT, _DEMO_B_VCL, _DEMO_B_VLOG, _DEMO_C_VCL, _DEMO_SECRETS, _PEM_CERT, _PEM_KEY
from .discovery import discover
from .export import EXPORTERS
from .finding_model import CATEGORIES
from .masking import mask_secret
from .paths import Ctx
from .render import render_result
from .rules import RULES
from .ui import err, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "vcl": ("default.vcl", r"""vcl 4.1;
# ── OVarnishX hardened baseline VCL (Varnish 6.0 LTS / 7.x) ──
import std;

probe healthcheck { .url = "/healthz"; .interval = 5s; .timeout = 2s; .window = 5; .threshold = 3; }

backend app {
    .host = "127.0.0.1"; .port = "8080"; .probe = healthcheck; .max_connections = 300;
    .connect_timeout = 2s; .first_byte_timeout = 30s; .between_bytes_timeout = 10s;
}

acl purge { "127.0.0.1"; "::1"; "10.0.0.5"; }   # loopback + deploy host only

sub vcl_recv {
    # never trust client supplied forwarding headers
    unset req.http.X-Forwarded-Host; unset req.http.X-Original-URL; unset req.http.X-Rewrite-URL; unset req.http.Proxy;
    set req.http.X-Forwarded-For = client.ip;
    set req.http.host = std.tolower(regsub(req.http.host, ":[0-9]+$", ""));
    set req.backend_hint = app;

    if (req.method == "PURGE") {
        if (client.ip !~ purge) { return (synth(405, "Not allowed")); }
        return (purge);
    }
    if (req.method == "BAN") {
        if (client.ip !~ purge) { return (synth(405, "Not allowed")); }
        ban("obj.http.x-url ~ " + req.http.x-ban-url);
        return (synth(200, "Ban added"));
    }
    if (req.http.upgrade ~ "(?i)websocket") { return (pipe); }
    if (req.http.Authorization) { return (pass); }
    if (req.url ~ "\.(css|js|png|jpg|gif|svg|woff2?)(\?.*)?$") { unset req.http.Cookie; }
    # fall through to the builtin vcl_recv (passes Cookie / Authorization requests)
}

sub vcl_pipe {
    if (req.http.upgrade) {
        set bereq.http.upgrade = req.http.upgrade;
        set bereq.http.connection = req.http.connection;
    } else {
        set bereq.http.connection = "close";
    }
}

sub vcl_backend_response {
    set beresp.http.x-url = bereq.url;
    if (beresp.http.Set-Cookie || beresp.http.Cache-Control ~ "(?i)private|no-store|no-cache") {
        set beresp.uncacheable = true;
        set beresp.ttl = 120s;
        return (deliver);
    }
    if (bereq.url ~ "\.(css|js|png|jpg|gif|svg|woff2?)$") { unset beresp.http.Set-Cookie; set beresp.ttl = 1d; }
    if (bereq.url ~ "^/esi/" && beresp.http.Content-Type ~ "text/html") { set beresp.do_esi = true; }
    set beresp.grace = 1h;
}

sub vcl_deliver {
    unset resp.http.x-url; unset resp.http.X-Varnish; unset resp.http.Via;
    unset resp.http.Server; unset resp.http.X-Powered-By;
}

sub vcl_backend_error {
    set beresp.http.Content-Type = "text/html; charset=utf-8";
    synthetic({"<!DOCTYPE html><html><body><h1>Service temporarily unavailable</h1></body></html>"});
    return (deliver);
}

sub vcl_synth {
    set resp.http.Content-Type = "text/html; charset=utf-8";
    synthetic({"<!DOCTYPE html><html><body><h1>"} + resp.status + {"</h1></body></html>"});
    return (deliver);
}
"""),
    "daemon": ("varnish.service.d-override.conf", """# /etc/systemd/system/varnish.service.d/override.conf
# ── OVarnishX hardened varnishd command line ──
[Service]
ExecStart=
ExecStart=/usr/sbin/varnishd -F -a 127.0.0.1:6081 -a /run/varnish.sock,PROXY,user=vcache,group=hitch,mode=660 -T 127.0.0.1:6082 -S /etc/varnish/secret -f /etc/varnish/default.vcl -s malloc,2G -j unix,user=vcache -p thread_pool_max=2000 -p timeout_idle=5 -p vcc_allow_inline_c=off
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true
ProtectKernelModules=true
# secret: head -c 64 /dev/urandom > /etc/varnish/secret && chmod 0600 /etc/varnish/secret
# logging: systemctl enable --now varnishncsa
"""),
    "hitch": ("hitch.conf", """# ── OVarnishX hardened Hitch TLS terminator ──
frontend = "[*]:443"
pem-file = "/etc/hitch/site.pem"
tls-protos = TLSv1.2 TLSv1.3
ciphers = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
prefer-server-ciphers = on
user = "hitch"
group = "hitch"
backend = "/run/varnish.sock"
write-proxy-v2 = on
alpn-protos = "h2, http/1.1"
"""),
}

_HARD_NCSA_UNIT = ("[Service]\nType=forking\nExecStart=/usr/bin/varnishncsa -a -w /var/log/varnish/varnishncsa.log"
                   " -D -P /run/varnishncsa/varnishncsa.pid\n")

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_mkdir(p: Path, mode: int) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    os.chmod(p, mode)
    return p

def _demo_check(rep: Optional[Dict[str, Any]], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    if rep is None:
        err("report missing"); missed.append("report")
        return
    got = {f["rule"] for f in rep["findings"]}
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)

_DEMO_EXPECT: Dict[str, List[Tuple[str, str]]] = {
    'A': [('OVX-001', '-T 0.0.0.0'), ('OVX-006', 'secret world-readable'), ('OVX-010', 'weak secret'),
          ('OVX-012', 'hard-coded purge token'), ('OVX-020', '-a :80 all interfaces'), ('OVX-022', 'PROXY on 0.0.0.0'),
          ('OVX-030', '-j none'), ('OVX-032', 'inline C allowed'), ('OVX-034', 'thread_pool_max'),
          ('OVX-035', 'timeout_idle 300'), ('OVX-037', 'esi_disable_xml_check'), ('OVX-039', '-s malloc no size'),
          ('OVX-040', '-n /tmp'), ('OVX-042', 'no systemd sandbox'), ('OVX-050', 'PURGE without ACL'),
          ('OVX-051', 'BAN without ACL'), ('OVX-052', 'acl 0.0.0.0/0'), ('OVX-053', 'acl 11.0.0.0/8'),
          ('OVX-054', 'ban() from req.url'), ('OVX-055', 'hostname in ACL'), ('OVX-056', 'token-only REFRESH'),
          ('OVX-060', 'unconditional hash, no Authorization handling'), ('OVX-062', 'Cookie → return(hash)'),
          ('OVX-064', 'TTL in Set-Cookie branch'), ('OVX-067', 'grace 30d'), ('OVX-070', 'vcl_hash without host'),
          ('OVX-071', 'hash X-Forwarded-Host'), ('OVX-072', 'host = X-Forwarded-Host'), ('OVX-074', 'hash Cookie'),
          ('OVX-080', 'ACL on XFF'), ('OVX-081', 'XFF never reset'), ('OVX-082', 'std.log cookie'),
          ('OVX-083', 'Via / X-Varnish not stripped'), ('OVX-090', 'synthetic reflects req.url'),
          ('OVX-091', 'backend error leak'), ('OVX-101', 'ESI + xml check off'), ('OVX-102', 'inline C block'),
          ('OVX-110', 'remote http no probe'), ('OVX-111', 'backend without timeouts'),
          ('OVX-112', 'no max_connections'), ('OVX-113', '900s timeout'), ('OVX-115', 'metadata backend'),
          ('OVX-120', 'no varnishncsa'), ('OVX-130', 'TLSv1.0/1.1'), ('OVX-131', 'RC4 / 3DES'),
          ('OVX-132', 'PEM world-readable'), ('OVX-134', 'hitch as root'), ('OVX-135', 'prefer-server-ciphers off'),
          ('OVX-136', 'hitch → remote backend'), ('OVX-137', 'no PROXY to varnish'), ('OVX-150', 'VCL world-writable'),
          ('OVX-151', '/etc/varnish 0777'), ('OVX-152', 'VCL with secret world-readable'),
          ('OVX-160', 'Varnish 6.5 EOL'), ('OVX-161', 'vcl 4.0')],
    'B': [('OVX-002', '-T public IP'), ('OVX-003', '-T private IP'), ('OVX-004', '-T without -S'),
          ('OVX-005', '-S none'), ('OVX-011', '-M remote'), ('OVX-012', 'Basic credential in VCL'),
          ('OVX-021', 'no -a'), ('OVX-023', 'UDS mode 666'), ('OVX-031', '-j user=root'),
          ('OVX-033', 'vcc_unsafe_path'), ('OVX-036', 'http_req_size 4M'), ('OVX-038', 'esi_ignore_https'),
          ('OVX-040', '-s file in /tmp'), ('OVX-041', '-b inline backend'),
          ('OVX-063', 'TTL + return(deliver), no Set-Cookie guard'), ('OVX-065', 'TTL ignores Cache-Control'),
          ('OVX-068', 'return(pipe) for all'), ('OVX-069', 'no vcl_pipe close'), ('OVX-073', 'XFH never unset'),
          ('OVX-075', 'Vary User-Agent'), ('OVX-080', 'X-Real-IP trust'), ('OVX-084', 'debug headers'),
          ('OVX-085', 'static bereq Authorization'), ('OVX-090', 'synthetic reflects req.http'),
          ('OVX-092', 'default guru page'), ('OVX-100', 'ESI for all responses'), ('OVX-111', 'no timeouts'),
          ('OVX-114', 'backend from req.http'), ('OVX-122', 'ncsa logs Authorization'), ('OVX-123', 'ncsa -w /tmp'),
          ('OVX-130', 'ssl = on'), ('OVX-133', 'missing PEM'), ('OVX-134', 'hitch user root'),
          ('OVX-162', 'no vcl version'), ('OVX-163', 'req.request')],
    'C': [('OVX-061', 'unconditional hash, Cookie requests cached'), ('OVX-083', 'no vcl_deliver stripping')],
}
_DEMO_FORBID: Dict[str, List[str]] = {
    "C": ["OVX-060", "OVX-062", "OVX-111", "OVX-110", "OVX-050"],
    "B": ["OVX-062", "OVX-001"],
}
_DEMO_EXPECT_PASS: List[str] = ["OVX-180", "OVX-181", "OVX-182", "OVX-183", "OVX-184"]

def _demo_build(tmp: Path) -> Dict[str, Any]:
    a, b, c, h = tmp / "weak-a", tmp / "weak-b", tmp / "weak-c", tmp / "hard"
    # ── weak A: offline root tree ──
    ev = _demo_mkdir(a / "etc" / "varnish", 0o777)
    _demo_write(ev / "default.vcl", _DEMO_A_VCL, 0o666)
    _demo_write(ev / "purge.vcl", _DEMO_A_PURGE, 0o644)
    _demo_write(ev / "legacy.vcl", _DEMO_A_LEGACY, 0o644)
    _demo_write(ev / "secret", "changeme\n", 0o644)
    _demo_write(a / "etc" / "default" / "varnish", _DEMO_A_DEFAULT, 0o644)
    _demo_write(a / "lib" / "systemd" / "system" / "varnish.service", _DEMO_A_UNIT, 0o644)
    _demo_write(a / "etc" / "hitch" / "hitch.conf", _DEMO_A_HITCH, 0o644)
    _demo_write(a / "etc" / "hitch" / "site.pem", _PEM_CERT + _PEM_KEY, 0o644)
    _demo_write(a / "var" / "lib" / "dpkg" / "status",
                "Package: libc6\nVersion: 2.36-9\n\nPackage: varnish\nStatus: install ok installed\n"
                "Version: 6.5.1-1+deb11u3\n", 0o644)
    # ── weak B: loose files (no root) ──
    bfiles = [
        _demo_write(b / "app.vcl", _DEMO_B_VCL, 0o640),
        _demo_write(b / "system" / "varnish.service", _DEMO_B_UNIT, 0o644),
        _demo_write(b / "default" / "varnish", _DEMO_B_DEFAULT, 0o640),
        _demo_write(b / "system" / "varnishncsa.service", _DEMO_B_NCSA, 0o644),
        _demo_write(b / "system" / "varnishlog.service", _DEMO_B_VLOG, 0o644),
        _demo_write(b / "hitch-b.conf", _DEMO_B_HITCH, 0o644),
    ]
    # ── weak C: single VCL ──
    cvcl = _demo_write(c / "site.vcl", _DEMO_C_VCL, 0o644)
    # ── hardened root (shipped templates verbatim) ──
    hv = _demo_mkdir(h / "etc" / "varnish", 0o755)
    _demo_write(hv / "default.vcl", HARDENED_TEMPLATES["vcl"][1], 0o644)
    _demo_write(hv / "secret", "k9" * 32 + "\n", 0o600)
    _demo_write(h / "etc" / "systemd" / "system" / "varnish.service.d" / "override.conf",
                HARDENED_TEMPLATES["daemon"][1], 0o644)
    _demo_write(h / "lib" / "systemd" / "system" / "varnishncsa.service", _HARD_NCSA_UNIT, 0o644)
    _demo_write(h / "etc" / "systemd" / "system" / "multi-user.target.wants" / "varnishncsa.service",
                _HARD_NCSA_UNIT, 0o644)
    _demo_mkdir(h / "var" / "log" / "varnish", 0o750)
    _demo_write(h / "etc" / "hitch" / "hitch.conf", HARDENED_TEMPLATES["hitch"][1], 0o640)
    _demo_write(h / "etc" / "hitch" / "site.pem", _PEM_CERT + _PEM_KEY, 0o640)
    _demo_write(h / "var" / "lib" / "dpkg" / "status",
                "Package: varnish\nStatus: install ok installed\nVersion: 7.7.1-1\n", 0o644)
    return {"a": a, "b": bfiles, "c": cvcl, "h": h}

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="ovarnishx-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        built = _demo_build(tmp)
        ra = audit_targets({"varnish": discover(built["a"]), "system": [Path("/")]}, Ctx(str(built["a"])))
        rb = audit_targets({"varnish": built["b"]}, Ctx(None))
        rc_ = audit_targets({"varnish": [built["c"]]}, Ctx(None))
        rh = audit_targets({"varnish": discover(built["h"]), "system": [Path("/")]}, Ctx(str(built["h"])))
        if verbose:
            for r in (ra, rb, rc_, rh):
                render_result(r, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        sets = {"A": ra, "B": rb, "C": rc_}
        for key, res in sets.items():
            section("weak set " + key)
            rep = res["reports"][0] if res["reports"] else None
            _demo_check(rep, _DEMO_EXPECT[key], missed)
            if rep:
                got = {f["rule"] for f in rep["findings"]}
                for rid in _DEMO_FORBID.get(key, []):
                    if rid in got:
                        err(rid + "  false positive in set " + key); missed.append("fp-" + rid)
        rep = ra["reports"][0] if ra["reports"] else None
        if rep and rep["score"]["grade"] not in ("E", "F"):
            err("weak set A graded " + rep["score"]["grade"] + " (expected E/F)"); missed.append("grade")
        section("hardened templates (VCL + systemd drop-in + hitch.conf)")
        hrep = rh["reports"][0] if rh["reports"] else None
        if hrep is None:
            err("hardened report missing"); missed.append("hardened")
        else:
            bad = [f for f in hrep["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp")
            else:
                ok("hardened tree: no medium/high/critical findings (grade " + hrep["score"]["grade"] + ")")
            got = {f["rule"] for f in hrep["findings"]}
            for rid in _DEMO_EXPECT_PASS:
                if rid in got:
                    ok(rid + "  recognised — " + RULES[rid]["title"])
                else:
                    err(rid + "  not recognised — " + RULES[rid]["title"]); missed.append(rid + "-pass")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("A", ra), ("B", rb), ("hard", rh)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err(fmt.upper() + " export (" + label + ") failed: " + str(e)); missed.append("export-" + fmt)
                    break
            else:
                ok(fmt.upper().ljust(5) + " export valid, secrets masked")
        print()
        total = sum(len(v) for v in _DEMO_EXPECT.values()) + len(_DEMO_EXPECT_PASS)
        if missed:
            err("Self-test FAILED — " + str(len(missed)) + " problem(s): " + ", ".join(missed[:20]))
            rc = 3
        else:
            ok("Self-test passed — " + str(total) + " expectations met, " + str(len(RULES)) + " rules loaded.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return rc

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in ("vcl", "daemon", "hitch"))

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OVX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
