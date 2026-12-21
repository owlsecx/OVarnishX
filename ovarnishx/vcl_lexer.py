

from __future__ import annotations
from .deps import List, Optional, Tuple, ipaddress, re

# ═══════════════════════════════════════════════════════════════
# VCL LEXING HELPERS
# ═══════════════════════════════════════════════════════════════

def _str_end(text: str, i: int) -> int:
    """If a "..." or {"..."} string starts at i, return the index just past it, else -1."""
    if text.startswith('{"', i):
        j = text.find('"}', i + 2)
        return len(text) if j < 0 else j + 2
    if text[i] == '"':
        j = text.find('"', i + 1)
        return len(text) if j < 0 else j + 1
    return -1

def strip_vcl_comments(text: str) -> str:
    """Blank out //, # and /* */ comments while keeping strings, long strings and line numbers."""
    out: List[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        nx = text[i + 1] if i + 1 < n else ""
        j = _str_end(text, i)
        if j > 0:                                         # "..." or long string {" ... "}
            out.append(text[i:j]); i = j; continue
        if ch == "C" and nx == "{":                       # inline C — keep verbatim
            j = text.find("}C", i + 2)
            j = n if j < 0 else j + 2
            out.append(text[i:j]); i = j; continue
        if (ch == "/" and nx == "/") or ch == "#":
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i)); i = j; continue
        if ch == "/" and nx == "*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("".join("\n" if c == "\n" else " " for c in text[i:j])); i = j; continue
        out.append(ch); i += 1
    return "".join(out)

def match_brace(text: str, open_idx: int) -> int:
    """Index of the '}' matching text[open_idx] == '{' (strings skipped); -1 if unbalanced."""
    depth = 0
    i, n = open_idx, len(text)
    while i < n:
        ch = text[i]
        j = _str_end(text, i)
        if j > 0:
            i = j
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1

def brace_balance(text: str) -> int:
    t = re.sub(r'\{".*?"\}', "", text, flags=re.S)
    t = re.sub(r'"[^"\n]*"', "", t)
    t = re.sub(r"C\{.*?\}C", "", t, flags=re.S)
    return t.count("{") - t.count("}")

def top_level(body: str) -> str:
    """Return the body with every nested { ... } block removed (statements that always run)."""
    out: List[str] = []
    depth = 0
    i, n = 0, len(body)
    while i < n:
        ch = body[i]
        j = _str_end(body, i) if ch == '"' else -1
        if j > 0:
            if depth == 0:
                out.append(body[i:j])
            i = j
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
        elif depth == 0:
            out.append(ch)
        i += 1
    return "".join(out)

def enclosing_blocks(body: str, pos: int) -> List[Tuple[str, int, int]]:
    """List (condition_text, block_start, block_end) for every block enclosing pos, innermost first."""
    res: List[Tuple[str, int, int]] = []
    depth = 0
    i = pos - 1
    while i >= 0:
        ch = body[i]
        if ch == "}":
            depth += 1
        elif ch == "{":
            if depth == 0:
                end = match_brace(body, i)
                head_start = max(body.rfind(";", 0, i), body.rfind("}", 0, i), body.rfind("{", 0, i)) + 1
                res.append((body[head_start:i].strip(), i, end if end >= 0 else len(body)))
            else:
                depth -= 1
        i -= 1
    return res

def if_block_after(body: str, pos: int) -> Tuple[str, str]:
    """For a match inside an if (...) condition, return (condition, block_text)."""
    start = body.rfind("if", 0, pos + 1)
    ob = body.find("{", pos)
    if ob < 0:
        return body[start:pos], ""
    cb = match_brace(body, ob)
    return body[max(0, start):ob], body[ob:(cb if cb >= 0 else len(body))]

_DUR_RE = re.compile(r"^\s*(-?\d+(?:\.\d+)?)\s*(ms|s|m|h|d|w|y)?\s*$", re.I)
_DUR_MUL = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "y": 31536000, None: 1}

def vcl_duration(v: str) -> Optional[float]:
    m = _DUR_RE.match(v or "")
    if not m:
        return None
    return float(m.group(1)) * _DUR_MUL.get((m.group(2) or "").lower() or None, 1)

def human_secs(n: float) -> str:
    for unit, d in (("y", 31536000), ("w", 604800), ("d", 86400), ("h", 3600), ("m", 60)):
        if n >= d:
            return str(round(n / d, 1)).rstrip("0").rstrip(".") + unit
    return str(int(n)) + "s"

def size_bytes(v: str) -> Optional[int]:
    m = re.match(r"^\s*(\d+(?:\.\d+)?)\s*([kmgt]?)b?\s*$", (v or ""), re.I)
    if not m:
        return None
    mul = {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3, "t": 1024 ** 4}[m.group(2).lower()]
    return int(float(m.group(1)) * mul)

def split_hostport(v: str) -> Tuple[str, str]:
    v = (v or "").strip().strip('"')
    if v.startswith("["):
        h, _, rest = v[1:].partition("]")
        return h, rest.lstrip(":")
    if v.count(":") > 1:                                 # bare IPv6 without port
        return v, ""
    h, sep, p = v.rpartition(":")
    if not sep:
        return v, ""
    return h, p

def is_wildcard_host(h: str) -> bool:
    return h.strip().strip("[]") in ("", "*", "0.0.0.0", "::", "0", "[::]", "any")

def is_loopback(h: str) -> bool:
    h = h.strip().strip("[]").lower()
    if h in ("localhost", "localhost.localdomain", "ip6-localhost"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False

def ip_kind(h: str) -> str:
    """'wildcard' | 'loopback' | 'private' | 'public' | 'hostname' | 'linklocal'."""
    h = h.strip().strip("[]")
    if is_wildcard_host(h):
        return "wildcard"
    if is_loopback(h):
        return "loopback"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return "hostname"
    if ip.is_link_local:
        return "linklocal"
    if ip.is_private:
        return "private"
    return "public"
