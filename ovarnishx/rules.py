

from __future__ import annotations
from .deps import Any, Dict, Optional, Tuple
from .finding_model import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE  (id → metadata; CWE + MITRE ATT&CK mapping)
# ═══════════════════════════════════════════════════════════════

def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str) -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix}

RULES: Dict[str, Dict[str, str]] = dict([
    # ── management CLI / secret ────────────────────────────────
    _rule('OVX-001', 'mgmt', 'critical', 'Management interface -T bound to all interfaces', 'CWE-1327', 'T1133',
          'varnishd -T exposes the administration CLI (vcl.inline, vcl.use, param.set, ban, stop). Bound to 0.0.0.0, '
          '[::] or a bare ":port" it is reachable from every network the host is attached to.',
          'Bind the CLI to loopback only: -T 127.0.0.1:6082 (or localhost:6082) and always pair it with -S.'),
    _rule('OVX-002', 'mgmt', 'high', 'Management interface -T bound to a public IP address', 'CWE-1327', 'T1133',
          'The -T listen address is a globally routable IP. The Varnish CLI is a plaintext protocol protected only by '
          'a challenge/response over the shared secret; it must never face the Internet.',
          'Use -T 127.0.0.1:6082 and reach it via SSH / varnishadm on the host.'),
    _rule('OVX-003', 'mgmt', 'medium', 'Management interface -T bound to a non-loopback private IP', 'CWE-1327', 'T1021',
          'The CLI is reachable from the internal network. Any compromised host on that segment can attempt the CLI '
          'handshake and, with the secret, take over cache behaviour.',
          'Prefer loopback; if remote administration is required, restrict with host firewall rules to a jump host.'),
    _rule('OVX-004', 'mgmt', 'high', 'Management interface -T enabled without -S secret file', 'CWE-306', 'T1133',
          'varnishd is started with -T but no -S. Depending on version and packaging the CLI then either generates an '
          'ephemeral secret or accepts unauthenticated commands; auditability is lost either way.',
          'Generate a random secret (dd if=/dev/random of=/etc/varnish/secret count=1; chmod 600) and add -S '
          '/etc/varnish/secret.'),
    _rule('OVX-005', 'mgmt', 'critical', 'CLI authentication explicitly disabled (-S none)', 'CWE-306', 'T1133',
          '-S none turns off the challenge/response authentication of the management CLI. Every client able to connect '
          'to -T gets full administrative control of varnishd.',
          'Remove "-S none" and point -S to a 0600 secret file owned by root.'),
    _rule('OVX-006', 'mgmt', 'high', 'Secret file (-S) is world-readable', 'CWE-732', 'T1552.001',
          'Any local user (or compromised web process) can read the CLI shared secret and, combined with -T, issue '
          'administrative commands (load VCL, ban, param.set).',
          'chown root:root /etc/varnish/secret && chmod 0600 /etc/varnish/secret.'),
    _rule('OVX-007', 'mgmt', 'high', 'Secret file (-S) is group/world-writable', 'CWE-732', 'T1222.002',
          'A writable secret file lets a local attacker replace the secret with a known value and later authenticate '
          'to the CLI.', 'chmod 0600 and make it owned by root.'),
    _rule('OVX-008', 'mgmt', 'medium', 'Secret file (-S) is group-readable', 'CWE-732', 'T1552.001',
          'Members of the owning group can read the CLI secret. Only root (and the varnish manager) needs it.',
          'chmod 0600 /etc/varnish/secret (0640 only if a dedicated varnish group requires it).'),
    _rule('OVX-009', 'mgmt', 'medium', 'Secret file referenced by -S does not exist', 'CWE-1188', 'T1562.001',
          'The secret file named by -S is missing in the audited tree; varnishd will refuse to start or a deployment '
          'step will create it with default permissions.',
          'Create the secret with a random value at provisioning time, mode 0600.'),
    _rule('OVX-010', 'mgmt', 'medium', 'Secret file is short or a well-known value', 'CWE-521', 'T1110',
          'The CLI secret is shorter than 16 bytes or matches a trivial value (secret, changeme, varnish...). The '
          'challenge/response can then be brute-forced or guessed.',
          'Regenerate: head -c 64 /dev/urandom > /etc/varnish/secret; chmod 600.'),
    _rule('OVX-011', 'mgmt', 'medium', 'Reverse CLI (-M) connects to a non-loopback host', 'CWE-319', 'T1021',
          'With -M varnishd dials out to a management console. The CLI stream is unencrypted, and whoever controls '
          'that address (or the path to it) controls varnishd.',
          'Only use -M towards a trusted local agent or over an encrypted tunnel; firewall the destination.'),
    _rule('OVX-012', 'mgmt', 'high', 'CLI secret or Basic credential hard-coded in config/VCL', 'CWE-798', 'T1552.001',
          'A static credential (Basic auth string, purge token, API key) is embedded in a VCL or daemon file readable '
          'by anyone with access to /etc/varnish or the config repository.',
          'Move the check to a vmod with a secret store, or at least keep the VCL 0640 root:varnish and rotate.'),
    # ── listen ─────────────────────────────────────────────────
    _rule('OVX-020', 'listen', 'info', '-a listens on all interfaces', 'CWE-1327', 'T1046',
          'The client listener (-a) binds every interface. Behind a load balancer this lets clients bypass the LB (and '
          'its WAF / TLS / rate limits) by talking to Varnish directly.',
          'Bind -a to the internal interface the LB uses (e.g. -a 10.0.0.10:6081) and firewall the rest.'),
    _rule('OVX-021', 'listen', 'info', 'No -a given: default listener on all interfaces port 80', 'CWE-1188', 'T1046',
          'Without -a varnishd listens on :80 on every interface.', 'Specify -a explicitly with an address.'),
    _rule('OVX-022', 'listen', 'high', 'PROXY protocol accepted on a wildcard/public listener', 'CWE-290', 'T1090',
          'An -a listener with the PROXY option trusts the client-supplied PROXY header for client.ip.',
          'Bind PROXY listeners to loopback or a unix socket used only by Hitch/HAProxy (-a /run/varnish.sock,PROXY).'),
    _rule('OVX-023', 'listen', 'medium', 'Unix-socket listener with permissive mode', 'CWE-732', 'T1068',
          'A -a UDS listener uses mode=666/777 (or no user/group restriction), so any local user can inject requests, '
          'often with the PROXY protocol trust of the terminator.',
          'Use -a /run/varnish.sock,PROXY,user=varnish,group=hitch,mode=660.'),
    # ── runtime ────────────────────────────────────────────────
    _rule('OVX-030', 'runtime', 'high', 'Jail disabled (-j none)', 'CWE-250', 'T1068',
          '-j none keeps the worker (child) process running with the privileges of the manager, typically root. Any '
          'memory-safety bug in request handling becomes a root compromise.',
          'Use the default unix jail: -j unix,user=varnish,ccgroup=varnish (drop -j none).'),
    _rule('OVX-031', 'runtime', 'high', 'Worker runs as root (-u root / -j unix,user=root)', 'CWE-250', 'T1068',
          'The worker process user is root; the unprivileged sandbox that Varnish provides is defeated.',
          'Run workers as the dedicated varnish/vcache user: -j unix,user=vcache.'),
    _rule('OVX-032', 'runtime', 'high', 'Inline C allowed (vcc_allow_inline_c=on)', 'CWE-94', 'T1059',
          'Inline C lets VCL embed arbitrary C compiled into the worker. Combined with any CLI or VCL-write access '
          'this is direct native code execution.',
          'Keep vcc_allow_inline_c=off (default) and implement custom logic as a reviewed VMOD.'),
    _rule('OVX-033', 'runtime', 'medium', 'Unrestricted include/import paths (vcc_unsafe_path=on)', 'CWE-22', 'T1574',
          'vcc_unsafe_path allows VCL to include files and import VMODs from arbitrary absolute paths, widening the '
          'impact of a VCL injection or a writable directory.',
          'Leave vcc_unsafe_path=off and set vcl_path / vmod_path to root-owned directories.'),
    _rule('OVX-034', 'runtime', 'medium', 'thread_pool_max unlimited or excessive', 'CWE-770', 'T1499',
          'A very large thread_pool_max (× thread_pools) lets a flood of slow clients create threads until the host '
          'runs out of memory/PIDs, taking down the cache and co-located services.',
          'Size thread_pool_max to RAM (e.g. 1000–5000 per pool) and rely on queueing.'),
    _rule('OVX-035', 'runtime', 'medium', 'timeout_idle / send_timeout very high (slowloris)', 'CWE-400', 'T1499.002',
          'Long idle/send timeouts let slow clients pin worker threads and sessions for minutes.',
          'Keep timeout_idle ≤ 10 s and send_timeout ≤ 600 s (defaults: 5 s / 600 s).'),
    _rule('OVX-036', 'runtime', 'low', 'HTTP header size limits raised far above defaults', 'CWE-770', 'T1499',
          'http_req_size / http_req_hdr_len / http_resp_size / workspace_client raised to MB scale increase memory per '
          'request and amplify request-smuggling and DoS payloads.',
          'Keep defaults (http_req_size 32k, http_req_hdr_len 8k) unless a measured need exists.'),
    _rule('OVX-037', 'runtime', 'info', 'feature=+esi_disable_xml_check', 'CWE-1188', 'T1190',
          'ESI processing is applied even to bodies that do not start with "<", so JSON/text/user uploads can be '
          'parsed for <esi:include> tags.', 'Leave the XML check enabled unless every ESI object is fully trusted.'),
    _rule('OVX-038', 'runtime', 'medium', 'feature=+esi_ignore_https', 'CWE-319', 'T1557',
          'esi_ignore_https treats https:// ESI includes as http://, silently downgrading included fragments.',
          'Remove the feature flag; fetch secure fragments through a TLS-capable backend.'),
    _rule('OVX-039', 'runtime', 'medium', 'Storage backend unbounded (-s malloc without size)', 'CWE-770', 'T1499',
          '-s malloc (or default) without a size, or -s file without size, lets cache growth consume all memory/disk.',
          'Give every storage an explicit size, e.g. -s malloc,2G.'),
    _rule('OVX-040', 'runtime', 'medium', 'Storage file or working dir (-n) in a world-writable location', 'CWE-379', 'T1574',
          '-s file,/tmp/... or -n /tmp/... places cache data / the shared memory log where other users can pre-create, '
          'symlink or read it.', 'Use /var/lib/varnish (root-owned) for -n and storage files.'),
    _rule('OVX-041', 'runtime', 'info', 'Inline backend (-b) used instead of VCL', 'CWE-1188', 'T1190',
          '-b uses the builtin VCL only; no purge ACL, header sanitisation or XFF handling can be applied.',
          'Use -f /etc/varnish/default.vcl with explicit policy.'),
    _rule('OVX-042', 'runtime', 'low', 'systemd unit lacks sandboxing directives', 'CWE-250', 'T1068',
          'The varnish.service unit does not set NoNewPrivileges / ProtectSystem / ProtectHome / PrivateTmp.',
          'Add a drop-in with ProtectSystem=full, ProtectHome=true, PrivateTmp=true, NoNewPrivileges=true.'),
    # ── purge / ban ────────────────────────────────────────────
    _rule('OVX-050', 'purge', 'high', 'PURGE handled without an ACL check (anyone can purge)', 'CWE-284', 'T1499',
          'vcl_recv reacts to req.method == "PURGE" with return(purge) but never matches client.ip against an ACL.',
          'acl purge { "127.0.0.1"; "10.0.0.0"/24; } and inside the PURGE branch: if (client.ip !~ purge) { return '
          '(synth(405, "Not allowed")); }'),
    _rule('OVX-051', 'purge', 'high', 'BAN handled without an ACL check', 'CWE-284', 'T1499',
          'A BAN (or custom REFRESH/XKEY) method handler invalidates content by expression without restricting who may '
          'call it.', 'Wrap every invalidation branch in if (client.ip !~ purge) { return (synth(405)); }'),
    _rule('OVX-052', 'purge', 'critical', 'Purge ACL allows the whole Internet (0.0.0.0/0, "*", ::/0)', 'CWE-284', 'T1499',
          'The ACL used to authorise PURGE/BAN contains 0.0.0.0/0, ::/0 or a match-everything entry, making the ACL '
          'check meaningless.', 'List only loopback and the specific deploy / CMS hosts.'),
    _rule('OVX-053', 'purge', 'medium', 'Purge ACL contains a very broad network', 'CWE-284', 'T1499',
          'The ACL includes a public network /16 or larger (or any /8), granting purge rights to many hosts.',
          'Restrict to /32 hosts or a small management subnet.'),
    _rule('OVX-054', 'purge', 'high', 'ban() expression built from client input', 'CWE-74', 'T1190',
          'ban() concatenates req.url / req.http.* into a ban expression. A client can inject operators (e.g. "~ ." ) '
          'to invalidate the entire cache or craft expensive lurker bans.',
          'Only allow bans from ACL-trusted clients and validate input (regsub to a safe charset).'),
    _rule('OVX-055', 'purge', 'low', 'ACL uses hostnames (resolved once at VCL compile time)', 'CWE-350', 'T1584.002',
          'Hostnames in an ACL are resolved when the VCL is compiled; DNS changes or poisoning at that moment silently '
          'alter who is trusted.', 'Use literal IPs / CIDRs in ACLs.'),
    _rule('OVX-056', 'purge', 'medium', 'Purge authorised by a static header token only', 'CWE-798', 'T1552.001',
          'The PURGE branch checks a request header against a constant instead of client.ip. The token travels in '
          'every invalidation request and in VCL/config repositories.',
          'Combine with an IP ACL and keep secrets out of VCL (vmod_kvstore / digest HMAC).'),
    # ── cache / privacy ────────────────────────────────────────
    _rule('OVX-060', 'cache', 'high', 'vcl_recv returns hash unconditionally — Authorization requests cached', 'CWE-524', 'T1530',
          'The custom vcl_recv ends in an unconditional return(hash) and never inspects req.http.Authorization. This '
          'skips the builtin vcl_recv, which passes authenticated requests;',
          'Add: if (req.http.Authorization) { return (pass); } before return(hash), or let the builtin VCL run.'),
    _rule('OVX-061', 'cache', 'high', 'vcl_recv returns hash unconditionally — Cookie requests cached', 'CWE-524', 'T1530',
          'Requests carrying session cookies are cached because the builtin "Cookie → pass" logic is skipped and '
          'cookies are neither stripped nor part of the hash. Personalised pages leak between users.',
          'Pass requests with session cookies (if (req.http.Cookie ~ "session") { return (pass); }) or strip cookies '
          'only on static URLs.'),
    _rule('OVX-062', 'cache', 'critical', 'Authorization / Cookie requests explicitly forced into cache', 'CWE-524', 'T1530',
          'A branch tests req.http.Authorization or req.http.Cookie and then returns hash: authenticated content is '
          'deliberately cached and shared.', 'Return (pass) for authenticated requests.'),
    _rule('OVX-063', 'cache', 'high', 'Forced TTL on responses that may carry Set-Cookie', 'CWE-524', 'T1539',
          'vcl_backend_response sets beresp.ttl without excluding responses with Set-Cookie (or private / no-store).',
          'if (beresp.http.Set-Cookie) { set beresp.uncacheable = true; return (deliver); } before the TTL override.'),
    _rule('OVX-064', 'cache', 'critical', 'Huge TTL explicitly set on Set-Cookie responses', 'CWE-524', 'T1539',
          'Inside a branch that matches beresp.http.Set-Cookie, a long beresp.ttl is set: responses issuing session '
          'cookies are cached and replayed to other clients.', 'Make Set-Cookie responses uncacheable.'),
    _rule('OVX-065', 'cache', 'medium', 'TTL override ignores Cache-Control private / no-store', 'CWE-525', 'T1530',
          'beresp.ttl is forced without consulting beresp.http.Cache-Control, so origin "private" or "no-store" '
          'signals for user-specific pages are overridden.',
          'Check beresp.http.Cache-Control ~ "private|no-store|no-cache" and mark uncacheable first.'),
    _rule('OVX-066', 'cache', 'medium', 'Set-Cookie stripped unconditionally from backend responses', 'CWE-524', 'T1539',
          'unset beresp.http.Set-Cookie without a URL/content-type condition caches pages that were meant to be '
          'personalised and breaks logins, often while caching the logged-in HTML.',
          'Only strip Set-Cookie on static asset URLs (\\.(css|js|png|jpg|woff2)$).'),
    _rule('OVX-067', 'cache', 'low', 'Very long grace / keep period', 'CWE-672', 'T1499',
          'beresp.grace or keep of many days means stale (possibly revoked or poisoned) content is served long after '
          'the origin changed.', 'Use grace of minutes–hours; extend only during backend outages (std.healthy).'),
    _rule('OVX-068', 'cache', 'medium', 'return(pipe) for all traffic', 'CWE-693', 'T1090',
          'vcl_recv pipes every request: Varnish becomes a blind TCP relay, all VCL protections (ACLs, header '
          'sanitising, Host handling) are skipped and subsequent requests on the connection are not inspected (request '
          'smuggling surface).',
          'Pipe only WebSocket upgrades (if (req.http.upgrade ~ "(?i)websocket") { return (pipe); }).'),
    _rule('OVX-069', 'cache', 'low', 'vcl_pipe does not force Connection: close', 'CWE-444', 'T1090',
          'Without set bereq.http.connection = "close" in vcl_pipe, follow-up requests on a piped keep-alive '
          'connection bypass VCL entirely.', 'Add set bereq.http.connection = "close"; to vcl_pipe (except websockets).'),
    # ── poisoning ──────────────────────────────────────────────
    _rule('OVX-070', 'poison', 'high', 'Custom vcl_hash omits req.http.host (cross-vhost cache poisoning)', 'CWE-349', 'T1565.002',
          'vcl_hash returns lookup without hash_data(req.http.host) / server.ip. Objects from different virtual hosts '
          "collide; an attacker-controlled vhost can poison another site's cache.",
          'hash_data(req.url); if (req.http.host) { hash_data(req.http.host); } else { hash_data(server.ip); }'),
    _rule('OVX-071', 'poison', 'high', 'X-Forwarded-Host (or similar) used in the cache key', 'CWE-349', 'T1565.002',
          'hash_data() includes a client-controlled forwarding header (X-Forwarded-Host, X-Host, X-Original-URL, '
          'Forwarded). Unless it is set by a trusted hop, attackers mint arbitrary cache variants.',
          'Hash only the normalised Host; drop untrusted forwarding headers in vcl_recv.'),
    _rule('OVX-072', 'poison', 'high', 'Host rewritten from X-Forwarded-Host (unkeyed header poisoning)', 'CWE-644', 'T1565.002',
          'vcl_recv copies X-Forwarded-Host / X-Original-Host into req.http.host. A client controls which Host the '
          'backend sees (absolute links, password-reset URLs) — classic web cache poisoning.',
          'unset req.http.X-Forwarded-Host; unless set by your own LB.'),
    _rule('OVX-073', 'poison', 'medium', 'Unkeyed client headers forwarded to backend', 'CWE-349', 'T1565.002',
          'Headers commonly reflected by frameworks (X-Forwarded-Host, X-Forwarded-Scheme, X-Original-URL, '
          'X-Rewrite-URL) are never unset in vcl_recv and are not part of the hash.',
          'unset req.http.X-Forwarded-Host; unset req.http.X-Original-URL; unset req.http.X-Rewrite-URL;'),
    _rule('OVX-074', 'poison', 'low', 'Entire Cookie header hashed (cache fragmentation / DoS)', 'CWE-400', 'T1499',
          'hash_data(req.http.Cookie) gives every user a private cache variant (no hit ratio) and lets clients fill '
          'storage with random cookies.', 'Hash only the specific cookie value that varies the page.'),
    _rule('OVX-075', 'poison', 'medium', 'Vary on client-controlled header not normalised', 'CWE-400', 'T1499',
          'The backend Vary: User-Agent or Vary: * is accepted without normalisation, multiplying variants.',
          'Normalise (e.g. device detection) and rewrite beresp.http.Vary.'),
    # ── headers / XFF ──────────────────────────────────────────
    _rule('OVX-080', 'headers', 'high', 'ACL / access decision trusts client X-Forwarded-For', 'CWE-290', 'T1090',
          'std.ip(req.http.X-Forwarded-For ...) or X-Real-IP / True-Client-IP is matched against an ACL.',
          'Use client.ip (with PROXY protocol from your LB) or take only the right-most entry appended by a trusted '
          'hop.'),
    _rule('OVX-081', 'headers', 'low', 'Client X-Forwarded-For never reset', 'CWE-348', 'T1036',
          'VCL neither unsets nor rewrites req.http.X-Forwarded-For. Varnish appends client.ip, but backends that read '
          'the left-most entry see attacker-supplied addresses (audit log forgery, rate-limit bypass).',
          'At the edge: unset req.http.X-Forwarded-For; behind a LB: rebuild it from client.ip.'),
    _rule('OVX-082', 'headers', 'high', 'std.log / syslog writes credentials or cookies', 'CWE-532', 'T1552',
          'VCL logs req.http.Authorization, Cookie, Set-Cookie, or a password/token parameter via std.log or '
          'std.syslog. These land in the VSL and varnishncsa/syslog files readable by operators.',
          'Never log credential headers; log a hash or presence flag instead.'),
    _rule('OVX-083', 'headers', 'info', 'X-Varnish / Via / Server headers not stripped', 'CWE-200', 'T1592.002',
          'vcl_deliver does not remove X-Varnish, Via or Server/X-Powered-By, disclosing the cache layer and version '
          'to clients.', 'unset resp.http.X-Varnish; unset resp.http.Via; unset resp.http.Server;'),
    _rule('OVX-084', 'headers', 'low', 'Debug / topology headers exposed to clients', 'CWE-200', 'T1592.004',
          'vcl_deliver adds X-Cache-Hits / X-Backend / server.hostname / beresp.backend.name style headers, revealing '
          'backend names and internal hosts.', 'Emit debug headers only for ACL-trusted clients.'),
    _rule('OVX-085', 'headers', 'medium', 'Authorization forwarded to a shared cache without pass', 'CWE-522', 'T1557',
          'VCL copies credentials into bereq (set bereq.http.Authorization = ...) with a static value; every cached '
          'response obtained with that credential is shared.', 'Use a dedicated backend credential and pass.'),
    # ── errors ─────────────────────────────────────────────────
    _rule('OVX-090', 'errors', 'high', 'Synthetic response reflects request data (XSS / injection)', 'CWE-79', 'T1189',
          'A synthetic() body or return(synth(..., reason)) interpolates req.url or req.http.* unescaped, giving a '
          'reflected XSS on every cached hostname.', 'Never echo request data in synthetic bodies.'),
    _rule('OVX-091', 'errors', 'medium', 'Synthetic error leaks backend / host / debug information', 'CWE-209', 'T1592',
          'vcl_backend_error / vcl_synth bodies contain beresp.reason, bereq.backend, server.hostname, '
          'server.identity, req.xid or "Guru Meditation" details exposing internals.',
          'Return a generic branded error page; log details via std.log only.'),
    _rule('OVX-092', 'errors', 'low', 'Default Guru Meditation error page in use', 'CWE-209', 'T1592.002',
          'No vcl_backend_error/vcl_synth override: the builtin page shows XID and "Varnish cache server".',
          'Override vcl_backend_error and vcl_synth with a neutral page.'),
    # ── esi ────────────────────────────────────────────────────
    _rule('OVX-100', 'esi', 'medium', 'ESI enabled for all backend responses', 'CWE-94', 'T1190',
          'set beresp.do_esi = true without a content-type or URL condition parses user-controlled content (comments, '
          'uploads, JSON) for <esi:include>, enabling ESI injection / SSRF to internal URLs.',
          'Enable ESI only for trusted templates: if (beresp.http.Content-Type ~ "text/html" && bereq.url ~ "^/tpl/").'),
    _rule('OVX-101', 'esi', 'high', 'ESI on user-controlled paths or with XML check disabled', 'CWE-94', 'T1190',
          'ESI processing is enabled for upload/user/comment/api paths, or globally while '
          'feature=+esi_disable_xml_check is set, so arbitrary bodies are parsed for ESI tags.',
          'Never enable ESI on user-generated content; keep the XML check.'),
    _rule('OVX-102', 'esi', 'high', 'Inline C block (C{ … }C) present in VCL', 'CWE-94', 'T1059',
          'VCL contains inline C code, compiled with the worker privileges and bypassing VCL safety.',
          'Replace inline C with a VMOD and set vcc_allow_inline_c=off.'),
    # ── backend ────────────────────────────────────────────────
    _rule('OVX-110', 'backend', 'info', 'Remote plain-HTTP backend without health probe', 'CWE-319', 'T1557',
          'A backend .host is a non-local address reached over cleartext HTTP and has no .probe. Traffic (cookies, '
          'Authorization) crosses the network unencrypted and failures are not detected.',
          'Front remote origins with TLS (Varnish Enterprise / hitch-as-client / stunnel) and add a probe.'),
    _rule('OVX-111', 'backend', 'medium', 'Backend without .connect_timeout / .first_byte_timeout', 'CWE-400', 'T1499',
          'Without explicit timeouts, the global defaults (3.5 s / 60 s) apply silently; slow origins pin worker '
          'threads and queue clients (DoS amplification).',
          'Set .connect_timeout = 2s; .first_byte_timeout = 30s; .between_bytes_timeout = 10s;'),
    _rule('OVX-112', 'backend', 'low', 'Backend without .max_connections', 'CWE-770', 'T1499',
          'An unlimited number of concurrent connections to the origin lets a cache-busting flood overload it.',
          'Set .max_connections to the origin capacity.'),
    _rule('OVX-113', 'backend', 'low', 'Backend timeout very long', 'CWE-400', 'T1499',
          'first_byte_timeout / between_bytes_timeout ≥ 300 s keeps threads waiting for minutes.',
          'Lower to tens of seconds and use pass for long-running endpoints.'),
    _rule('OVX-114', 'backend', 'high', 'Backend selected from client-controlled header (SSRF)', 'CWE-918', 'T1090',
          'req.backend_hint / a dynamic director is fed from req.http.* (e.g. Host or X-Backend), allowing clients to '
          'make Varnish connect to arbitrary internal hosts.',
          'Map allowed hosts to static backends with a lookup table; never resolve raw headers.'),
    _rule('OVX-115', 'backend', 'critical', 'Backend points to a cloud metadata address', 'CWE-918', 'T1552.005',
          'A backend .host is 169.254.169.254 / fd00:ec2::254 / metadata.google.internal; cached or proxied responses '
          'can expose instance credentials.', 'Remove the backend; block link-local egress.'),
    _rule('OVX-116', 'backend', 'medium', 'Backend TLS verification disabled', 'CWE-295', 'T1557',
          '.ssl_verify_peer = 0 or .ssl_verify_host = 0 (Varnish Enterprise) accepts any origin certificate.',
          'Enable peer and host verification with a pinned CA.'),
    # ── logging ────────────────────────────────────────────────
    _rule('OVX-120', 'logging', 'medium', 'varnishncsa access logging not configured', 'CWE-778', 'T1562.002',
          'No varnishncsa service/unit or log destination found. The VSL is an in-memory ring buffer; without '
          'varnishncsa there is no persistent access log for incident response.',
          'systemctl enable --now varnishncsa (with -a -w /var/log/varnish/varnishncsa.log -D).'),
    _rule('OVX-121', 'logging', 'medium', 'varnishncsa unit present but disabled', 'CWE-778', 'T1562.002',
          'The varnishncsa unit exists but is not enabled in any target.wants directory.', 'systemctl enable varnishncsa.'),
    _rule('OVX-122', 'logging', 'high', 'varnishncsa format logs Authorization / Cookie headers', 'CWE-532', 'T1552',
          'The -F format contains %{Authorization}i, %{Cookie}i or %{Set-Cookie}o: credentials and session tokens are '
          'written to disk.', 'Remove credential headers from the log format.'),
    _rule('OVX-123', 'logging', 'medium', 'Access log written to a world-writable / world-readable location', 'CWE-532', 'T1070',
          'varnishncsa/varnishlog -w writes into /tmp or a world-readable file; logs can be read or tampered with by '
          'local users.', 'Log to /var/log/varnish (0750, root:varnishlog) with 0640 files.'),
    # ── hitch ──────────────────────────────────────────────────
    _rule('OVX-130', 'hitch', 'high', 'Hitch tls-protos allows SSLv3 / TLSv1.0 / TLSv1.1', 'CWE-327', 'T1557',
          'Legacy protocols are enabled on the TLS terminator in front of Varnish (POODLE/BEAST class attacks, PCI DSS '
          'non-compliance).', 'tls-protos = TLSv1.2 TLSv1.3'),
    _rule('OVX-131', 'hitch', 'high', 'Hitch weak cipher suites', 'CWE-326', 'T1557',
          'ciphers contains RC4, DES/3DES, NULL, EXPORT, aNULL or MD5 suites.',
          'ciphers = '
          '"ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"'),
    _rule('OVX-132', 'hitch', 'high', 'Hitch PEM (private key) world-readable', 'CWE-732', 'T1552.004',
          'A pem-file containing the private key is readable by every local user.',
          'chown root:hitch; chmod 0640 (or 0600 root-only, hitch reads it before dropping privileges).'),
    _rule('OVX-133', 'hitch', 'medium', 'Hitch PEM file missing', 'CWE-1188', 'T1562.001',
          'A referenced pem-file does not exist in the audited tree.', 'Fix the path or deploy the certificate.'),
    _rule('OVX-134', 'hitch', 'high', 'Hitch runs as root (no user= or user = root)', 'CWE-250', 'T1068',
          'Without user = "hitch" the TLS terminator keeps root after binding :443; a TLS stack bug becomes root code '
          'execution.', 'user = "hitch" and group = "hitch".'),
    _rule('OVX-135', 'hitch', 'low', 'Hitch prefer-server-ciphers off', 'CWE-757', 'T1557',
          'The client chooses the cipher order, allowing weaker negotiated suites.', 'prefer-server-ciphers = on'),
    _rule('OVX-136', 'hitch', 'medium', 'Hitch forwards decrypted traffic to a remote backend', 'CWE-319', 'T1557',
          'backend points to a non-loopback host: TLS is terminated and cleartext travels over the network.',
          'Run Hitch on the Varnish host (backend = "[127.0.0.1]:8443" or a UDS).'),
    _rule('OVX-137', 'hitch', 'info', 'Hitch does not send PROXY protocol to Varnish', 'CWE-348', 'T1036',
          'write-proxy-v2 is off: Varnish sees 127.0.0.1 as client.ip, which breaks (or trivially satisfies) client.ip '
          'ACLs.', 'write-proxy-v2 = on and use a PROXY listener on Varnish.'),
    _rule('OVX-140', 'hitch', 'medium', 'Hitch frontend without explicit protocol restriction', 'CWE-327', 'T1557',
          'Neither tls-protos nor ssl/tls flags restrict versions; older hitch builds then allow TLSv1.0+.',
          'Set tls-protos = TLSv1.2 TLSv1.3 explicitly.'),
    # ── files ──────────────────────────────────────────────────
    _rule('OVX-150', 'files', 'high', 'VCL / daemon config file is world-writable', 'CWE-732', 'T1574',
          'Any local user can rewrite VCL (route traffic, log credentials, disable ACLs) or DAEMON_OPTS.',
          'chown root:root; chmod 0644 (0640 if it contains secrets).'),
    _rule('OVX-151', 'files', 'medium', '/etc/varnish (or VCL include dir) is world-writable', 'CWE-732', 'T1574',
          'A writable configuration directory lets users plant new include files or replace the secret.',
          'chmod 0755 root:root on /etc/varnish.'),
    _rule('OVX-152', 'files', 'low', 'VCL with embedded secrets is world-readable', 'CWE-732', 'T1552.001',
          'A VCL that contains credentials or tokens is readable by all users.', 'chmod 0640 root:varnish.'),
    # ── version ────────────────────────────────────────────────
    _rule('OVX-160', 'version', 'info', 'End-of-life Varnish Cache release', 'CWE-1104', 'T1190',
          'The detected Varnish version is outside the upstream support window (supported: 6.0 LTS and the two most '
          'recent feature releases). No further security fixes are published for it.',
          'Upgrade to a supported release (6.0 LTS or current 7.x/8.x).'),
    _rule('OVX-161', 'version', 'info', 'VCL 4.0 syntax (prefer vcl 4.1)', 'CWE-477', '',
          'vcl 4.0 is the legacy language level; 4.1 adds UDS listeners, stricter typing and newer variables.',
          'Change the header to "vcl 4.1;" and test with varnishd -C.'),
    _rule('OVX-162', 'version', 'low', 'Main VCL has no vcl version declaration', 'CWE-1286', '',
          'The first statement of a top-level VCL must be "vcl 4.x;"; the file will not compile.',
          'Start the file with vcl 4.1;'),
    _rule('OVX-163', 'version', 'low', 'Deprecated VCL construct', 'CWE-477', '',
          'Constructs removed in VCL 4 (req.request, obj.lastuse, remove, purge;, return(lookup) in vcl_recv, '
          'beresp.storage_hint ...) are present.', 'Port to VCL 4.1 equivalents.'),
    # ── pass / inventory / parser ──────────────────────────────
    _rule('OVX-180', 'mgmt', 'pass', 'Management CLI bound to loopback with secret', '', '',
          'The -T listener is loopback-only and -S is configured.', '—'),
    _rule('OVX-181', 'purge', 'pass', 'PURGE/BAN restricted by client.ip ACL', '', '',
          'Invalidation methods are protected by an ACL.', '—'),
    _rule('OVX-182', 'poison', 'pass', 'Cache key includes Host', '', '',
          'The cache key includes req.http.host (builtin or custom).', '—'),
    _rule('OVX-183', 'hitch', 'pass', 'Hitch restricted to TLS 1.2+', '', '',
          'tls-protos allows only modern protocols.', '—'),
    _rule('OVX-184', 'logging', 'pass', 'varnishncsa access logging enabled', '', '',
          'A persistent access log is configured.', '—'),
    _rule('OVX-190', 'parser', 'info', 'Inventory', '', '',
          'Files parsed for this installation.', '—'),
    _rule('OVX-191', 'parser', 'info', 'Internal check error', 'CWE-754', '',
          'A check raised an exception; the audit continued.', 'Please report with the evidence line.'),
    _rule('OVX-192', 'parser', 'info', 'File could not be read', 'CWE-1286', '',
          'I/O error reading a configuration file.', 'Check path and permissions.'),
    _rule('OVX-193', 'parser', 'low', 'VCL include not found', 'CWE-1286', '',
          'An include "..."; target does not exist in the audited tree; part of the policy was not audited (and '
          'varnishd will fail to compile).', 'Fix the include path.'),
    _rule('OVX-194', 'parser', 'low', 'VCL include loop or depth exceeded', 'CWE-674', '',
          'Includes recurse into themselves or exceed max_include_depth.', 'Flatten the include tree.'),
    _rule('OVX-195', 'parser', 'low', 'Unbalanced braces in VCL', 'CWE-1286', '',
          'Curly braces do not balance; subroutine boundaries may be misread and varnishd will reject the VCL.',
          'Fix the syntax (varnishd -C -f file.vcl).'),
    _rule('OVX-196', 'parser', 'info', 'No VCL found for this installation', 'CWE-1286', '',
          'Daemon configuration was found but no VCL file; VCL rules were not evaluated.',
          'Pass the VCL with -c or audit the full tree with --root.'),
])

def finding(rule_id: str, detail: str = "", evidence: str = "", file: str = "",
            line: int = 0, severity: Optional[str] = None, title: Optional[str] = None
            ) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id,
                            "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": detail or r["description"],
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": evidence, "file": file, "line": int(line or 0),
    }
