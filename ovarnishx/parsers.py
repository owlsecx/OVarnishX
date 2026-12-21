

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Set, Tuple, re, shlex

# ═══════════════════════════════════════════════════════════════
# SHELL / SYSTEMD / HITCH PARSERS
# ═══════════════════════════════════════════════════════════════

def parse_shell_env(text: str) -> Dict[str, Tuple[str, int]]:
    """Parse KEY=value assignments (with backslash continuation and quotes) from an env-style file."""
    out: Dict[str, Tuple[str, int]] = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        ln = lines[i]
        start = i + 1
        while ln.rstrip().endswith("\\") and i + 1 < len(lines):
            i += 1
            ln = ln.rstrip()[:-1] + " " + lines[i]
        s = ln.strip()
        if s.startswith("export "):
            s = s[7:].strip()
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", s)
        if m and not s.startswith("#"):
            val = m.group(2).strip()
            while val.count('"') % 2 and i + 1 < len(lines):   # multi-line double-quoted value
                i += 1; val += " " + lines[i].strip()
            try:
                parts = shlex.split(val, comments=True)
                val = " ".join(parts)
            except ValueError:
                val = val.strip('"').strip("'")
            out[m.group(1)] = (val, start)
        i += 1
    return out

def expand_vars(s: str, env: Dict[str, str]) -> str:
    def rep(m: re.Match) -> str:
        k = m.group(1) or m.group(2)
        return env.get(k, "")
    for _ in range(3):
        s = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", rep, s)
    return s

def parse_unit(text: str) -> Dict[str, List[Tuple[str, int]]]:
    """Parse a systemd unit / drop-in into {key: [(value, line)]} (continuations joined)."""
    out: Dict[str, List[Tuple[str, int]]] = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        ln = lines[i]
        start = i + 1
        while ln.rstrip().endswith("\\") and i + 1 < len(lines):
            i += 1
            ln = ln.rstrip()[:-1] + " " + lines[i].strip()
        s = ln.strip()
        if s and not s.startswith(("#", ";", "[")) and "=" in s:
            k, _, v = s.partition("=")
            out.setdefault(k.strip(), []).append((v.strip(), start))
        i += 1
    return out

_NOARG: Dict[str, Set[str]] = {
    "varnishd": {"-d", "-C", "-F", "-V", "-?"},
    "varnishncsa": {"-a", "-b", "-c", "-D", "-d", "-E", "-h", "-V", "-u", "-?"},
    "varnishlog": {"-a", "-b", "-c", "-D", "-d", "-E", "-h", "-V", "-u", "-v", "-?"},
}

class Cmdline:
    """One effective varnishd / varnishncsa command line with option origins."""

    def __init__(self, source: str, line: int, text: str, kind: str = "varnishd") -> None:
        self.source, self.line, self.text, self.kind = source, line, text, kind
        self.opts: List[Tuple[str, str]] = []
        try:
            toks = shlex.split(text)
        except ValueError:
            toks = text.split()
        if toks and ("/" in toks[0] or toks[0].startswith("varnish")):
            toks = toks[1:]
        i = 0
        noarg = _NOARG.get(kind, _NOARG["varnishd"])
        while i < len(toks):
            t = toks[i]
            if re.match(r"^-[A-Za-z?]$", t):
                if t in noarg:
                    self.opts.append((t, "")); i += 1; continue
                v = toks[i + 1] if i + 1 < len(toks) else ""
                self.opts.append((t, v)); i += 2; continue
            if re.match(r"^-[A-Za-z].+", t) and kind == "varnishd":
                self.opts.append((t[:2], t[2:])); i += 1; continue
            i += 1

    def get(self, flag: str) -> List[str]:
        return [v for f, v in self.opts if f == flag]

    def has(self, flag: str) -> bool:
        return any(f == flag for f, _v in self.opts)

    def params(self) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for v in self.get("-p"):
            k, _, val = v.partition("=")
            k = k.strip()
            if k in ("feature", "vcc_feature", "debug", "vsl_mask") and k in out:
                out[k] = out[k] + "," + val.strip()
            else:
                out[k] = val.strip()
        return out

def parse_hitch(text: str) -> Dict[str, Any]:
    """Parse hitch.conf into globals + frontends; keeps line numbers."""
    res: Dict[str, Any] = {"globals": {}, "frontends": [], "pems": []}
    cur: Optional[Dict[str, Tuple[str, int]]] = None
    for no, raw in enumerate(text.splitlines(), 1):
        s = raw.split("#", 1)[0].strip()
        if not s:
            continue
        if re.match(r"^(frontend|pem-file)\s*=\s*\{", s):
            cur = {"_kind": (s.split("=")[0].strip(), no)}
            continue
        if s.startswith("}"):
            if cur is not None:
                kind = cur.pop("_kind")[0]
                if kind == "frontend":
                    res["frontends"].append(cur)
                    if "pem-file" in cur:
                        res["pems"].append(cur["pem-file"])
                else:
                    if "cert" in cur:
                        res["pems"].append(cur["cert"])
            cur = None
            continue
        m = re.match(r"^([\w-]+)\s*=\s*(.*?)\s*;?\s*$", s)
        if not m:
            continue
        k, v = m.group(1).lower(), m.group(2).strip().strip('"')
        if cur is not None:
            cur[k] = (v, no)
            continue
        if k == "pem-file":
            res["pems"].append((v, no))
        elif k == "frontend":
            res["frontends"].append({"_inline": (v, no)})
        else:
            res["globals"][k] = (v, no)
    return res
