

from __future__ import annotations
from .deps import Any, re
from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# SECRET MASKING
# ═══════════════════════════════════════════════════════════════

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

_AUTH_SCHEME_RE = re.compile(r"((?:Basic|Bearer|Digest|Token)\s+)([A-Za-z0-9+/=._~-]{4,})", re.I)
_HDR_CMP_RE = re.compile(r"(req\.http\.[\w-]*(?:token|secret|key|auth|pass|signature)[\w-]*\s*(?:==|!=)\s*\")([^\"]+)(\")",
                         re.I)
_HDR_SET_RE = re.compile(r"(set\s+bereq\.http\.(?:authorization|[\w-]*(?:token|secret|key|pass)[\w-]*)\s*=\s*\")([^\"]+)(\")",
                         re.I)
_KV_PW_RE = re.compile(r"((?:password|passwd|pass|secret|token|apikey|api_key)=)([^&\s\"';]+)", re.I)

def redact(raw: str) -> str:
    """Mask credentials inside one config / VCL line before it is shown anywhere."""
    s = " ".join(str(raw).strip().split())
    if CONFIG.get("show_secrets"):
        return s[:220]
    s = _AUTH_SCHEME_RE.sub(lambda m: m.group(1) + mask_secret(m.group(2)), s)
    s = _HDR_CMP_RE.sub(lambda m: m.group(1) + mask_secret(m.group(2)) + m.group(3), s)
    s = _HDR_SET_RE.sub(lambda m: m.group(1) + mask_secret(m.group(2)) + m.group(3), s)
    s = _KV_PW_RE.sub(lambda m: m.group(1) + mask_secret(m.group(2)), s)
    return s[:220]
