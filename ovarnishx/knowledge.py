

from __future__ import annotations
from .deps import Set, Tuple, re

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════

_WEAK_CIPHER_RE = re.compile(r"^(RC4|.*-RC4-|.*RC4-|DES|.*DES-CBC|.*-DES-|3DES|.*DES-CBC3|NULL|eNULL|aNULL|EXP|"
                             r"EXPORT|.*EXP-|.*-MD5$|MD5|LOW|ADH|AECDH|.*_anon_|SEED|IDEA|PSK)", re.I)

_WORLD_DIRS: Tuple[str, ...] = ("/tmp", "/var/tmp", "/dev/shm")
_TRIVIAL_SECRETS: Set[str] = {"secret", "changeme", "varnish", "password", "admin", "test", "default",
                              "1234", "12345678", "letmein", "qwerty"}
_METADATA_HOSTS: Set[str] = {"169.254.169.254", "fd00:ec2::254", "metadata.google.internal",
                             "metadata", "100.100.100.200", "169.254.170.2"}
_FWD_HOST_HDRS = r"(?:x-forwarded-host|x-host|x-original-host|x-original-url|x-rewrite-url|forwarded|x-forwarded-server)"
_CLIENT_IP_HDRS = r"(?:x-forwarded-for|x-real-ip|true-client-ip|cf-connecting-ip|x-client-ip|x-cluster-client-ip)"
_CRED_WORDS = r"(?:authorization|proxy-authorization|cookie|set-cookie|password|passwd|token|secret|api[-_]?key)"
_UGC_PATHS = r"(?:upload|user|comment|ugc|profile|api|search|forum|media)"

# Upstream support window (offline knowledge, refreshed with each OVarnishX release).
_SUPPORTED_LTS: Tuple[Tuple[int, int], ...] = ((6, 0),)
_MIN_SUPPORTED_FEATURE: Tuple[int, int] = (7, 6)
