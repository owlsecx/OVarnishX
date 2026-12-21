

from __future__ import annotations
from .deps import List

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════

_DEMO_SECRETS: List[str] = ["S3cr3tPurgeT0ken!", "YWRtaW46aHVudGVyMg==", "Zm9vOmJhcmJhenF1eA=="]

_DEMO_A_VCL = r"""vcl 4.0;
# OVarnishX demo — deliberately insecure VCL (do not deploy)
import std;
include "purge.vcl";
include "legacy.vcl";

backend default { .host = "203.0.113.50"; .port = "80"; }
backend meta { .host = "169.254.169.254"; .port = "80"; .connect_timeout = 1s; .first_byte_timeout = 600s; }
backend slowapi { .host = "127.0.0.1"; .port = "9000"; .connect_timeout = 1s; .first_byte_timeout = 900s;
                  .max_connections = 50; }
acl purge { "localhost"; "0.0.0.0"/0; "11.0.0.0"/8; "cms.example.com"; }

sub vcl_recv {
    if (std.ip(req.http.X-Forwarded-For, "0.0.0.0") ~ purge) { set req.http.X-Trusted = "1"; }
    if (req.http.X-Forwarded-Host) { set req.http.host = req.http.X-Forwarded-Host; }
    std.log("session cookie=" + req.http.Cookie);
    if (req.method == "PURGE") { return (purge); }
    if (req.method == "BAN") { ban("req.url ~ " + req.url); return (synth(200, "Banned")); }
    if (req.http.Cookie) { return (hash); }
    set req.backend_hint = default;
    return (hash);
}
sub vcl_hash { hash_data(req.url); hash_data(req.http.X-Forwarded-Host); hash_data(req.http.Cookie); return (lookup); }
sub vcl_backend_response {
    if (beresp.http.Set-Cookie) { set beresp.ttl = 7d; }
    set beresp.do_esi = true;
    set beresp.grace = 30d;
}
sub vcl_backend_error { synthetic("Backend " + beresp.backend.name + " failed: " + beresp.reason); return (deliver); }
sub vcl_synth { synthetic("<h1>Not found: " + req.url + "</h1>"); return (deliver); }
C{ #include <stdlib.h> }C
"""

_DEMO_A_PURGE = r"""# purge.vcl — token based refresh (insecure)
sub vcl_recv {
    if (req.method == "REFRESH") {
        if (req.http.X-Purge-Token == "S3cr3tPurgeT0ken!") { set req.hash_always_miss = true; }
    }
}
"""

_DEMO_A_LEGACY = 'sub vcl_pipe {\n    set bereq.http.X-Piped = "1";\n}\n'

_DEMO_A_DEFAULT = """# /etc/default/varnish — deliberately insecure
DAEMON_OPTS="-a :80 -a 0.0.0.0:6086,PROXY -T 0.0.0.0:6082 -f /etc/varnish/default.vcl \\
             -S /etc/varnish/secret -s malloc -j none -n /tmp/varnish -p thread_pool_max=100000 \\
             -p timeout_idle=300 -p feature=+esi_disable_xml_check -p vcc_allow_inline_c=on"
"""

_DEMO_A_UNIT = """[Unit]
Description=Varnish HTTP accelerator
[Service]
Type=forking
EnvironmentFile=-/etc/default/varnish
ExecStart=/usr/sbin/varnishd $DAEMON_OPTS
"""

_DEMO_A_HITCH = """frontend = "[*]:443"
pem-file = "/etc/hitch/site.pem"
tls-protos = TLSv1.0 TLSv1.1 TLSv1.2
ciphers = "RC4-SHA:DES-CBC3-SHA:HIGH"
prefer-server-ciphers = off
backend = "[10.0.0.20]:6086"
"""

_DEMO_B_VCL = r"""import std;
import dynamic;
backend web {
    .host = "app.internal.example"; .port = "8080";
    .probe = { .url = "/health"; .interval = 120s; .threshold = 0; }
}
sub vcl_recv {
    if (req.request == "GET") { set req.http.X-Old = "1"; }
    if (req.http.X-Real-IP ~ "^10\.") { set req.http.X-Internal = "1"; }
    set req.backend_hint = dyn.backend(req.http.X-Backend);
    return (pipe);
}
sub vcl_backend_fetch { set bereq.http.Authorization = "Basic YWRtaW46aHVudGVyMg=="; }
sub vcl_backend_response {
    set beresp.do_esi = true;
    set beresp.ttl = 2w;
    set beresp.http.Vary = "User-Agent";
    return (deliver);
}
sub vcl_deliver { set resp.http.X-Served-By = server.hostname; set resp.http.X-Cache-Hits = obj.hits; }
sub vcl_synth { synthetic("Error for " + req.url + " on " + req.http.host); return (deliver); }
"""

_DEMO_B_UNIT = """[Service]
ExecStart=/usr/sbin/varnishd -F -a /run/varnish.sock,PROXY,mode=666 -T 52.16.10.20:6082 \\
  -j unix,user=root -p vcc_unsafe_path=on -s file,/tmp/varnish_storage.bin,1G \\
  -M 198.51.100.7:6083 -p http_req_size=4M -p feature=+esi_ignore_https
"""
_DEMO_B_DEFAULT = 'DAEMON_OPTS="-T 10.1.2.3:6082 -S none -b 10.0.0.1:8080"\n'
_DEMO_B_NCSA = ("[Service]\nExecStart=/usr/bin/varnishncsa -a -w /tmp/ncsa.log -D "
                "-F '%h %u %t \"%r\" %s %{Authorization}i %{Cookie}i'\n")
_DEMO_B_VLOG = "[Service]\nExecStart=/usr/bin/varnishlog -a -w /tmp/raw.vsl -D\n"
_DEMO_B_HITCH = ('frontend = {\n    host = "*"\n    port = "443"\n    pem-file = "/nonexistent/hitch/missing.pem"\n}\n'
                 'ssl = on\nuser = "root"\n')

_DEMO_C_VCL = r"""vcl 4.1;
backend default { .host = "127.0.0.1"; .port = "8080"; .connect_timeout = 2s; .first_byte_timeout = 30s;
                  .max_connections = 200; }
sub vcl_recv {
    if (req.http.Authorization) { return (pass); }
    return (hash);
}
"""

_PEM_CERT = "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n"
_PEM_KEY = "-----BEGIN PRIVATE KEY-----\nDEMO-NOT-A-REAL-KEY\n-----END PRIVATE KEY-----\n"
