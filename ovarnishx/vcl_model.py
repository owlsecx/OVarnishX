

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Set, Tuple, glob, os, re
from .config import CONFIG
from .masking import redact
from .paths import Ctx
from .rules import finding
from .vcl_lexer import brace_balance, match_brace, strip_vcl_comments

# ═══════════════════════════════════════════════════════════════
# VCL MODEL
# ═══════════════════════════════════════════════════════════════

class Block:
    """A top-level VCL object: sub / backend / probe / acl."""

    def __init__(self, kind: str, name: str, body: str, file: str, line: int, raw_file: Path) -> None:
        self.kind, self.name, self.body = kind, name, body
        self.file, self.line, self.raw_file = file, line, raw_file

    def line_of(self, pos: int) -> int:
        return self.line + self.body.count("\n", 0, max(0, pos))

    def snippet(self, pos: int, length: int = 160) -> str:
        s = self.body.rfind("\n", 0, pos) + 1
        e = self.body.find("\n", pos)
        e = len(self.body) if e < 0 else e
        return redact(self.body[s:e])[:length]

    def props(self) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for m in re.finditer(r"\.(\w+)\s*=\s*(?:(\{.*?\})|(\"[^\"]*\"|[^;{]+);)", self.body, re.S):
            out[m.group(1).lower()] = (m.group(2) or m.group(3) or "").strip()
        return out

class VclSet:
    """All VCL reachable from the main file(s) through include statements."""

    _BLOCK_RE = re.compile(r"(?m)^[ \t]*(sub|backend|probe|acl)\s+([A-Za-z_][\w.-]*)\s*(?:[-+]?\w+\s*)?\{")

    def __init__(self, ctx: Ctx) -> None:
        self.ctx = ctx
        self.mains: List[Path] = []
        self.files: List[Tuple[Path, str, str, str]] = []   # (real, display, raw, clean)
        self.blocks: List[Block] = []
        self.versions: List[Tuple[str, str, int]] = []      # (version, file, line)
        self.errors: List[Dict[str, Any]] = []
        self.imports: List[str] = []
        self._seen: Set[str] = set()

    def add_main(self, p: Path) -> None:
        k = os.path.abspath(p)
        if k in self._seen:
            return
        self.mains.append(p)
        self._load(p, 0, [], main=True)

    def _load(self, p: Path, depth: int, stack: List[str], main: bool = False) -> None:
        k = os.path.abspath(p)
        disp = self.ctx.display(p)
        if k in stack or depth > int(CONFIG.get("max_include_depth", 16)):
            self.errors.append(finding("OVX-194", file=disp, evidence=" → ".join(
                [self.ctx.display(Path(x)) for x in stack[-4:]] + [disp])))
            return
        if k in self._seen:
            return
        if len(self._seen) >= int(CONFIG.get("max_files", 400)):
            return
        self._seen.add(k)
        try:
            raw = p.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.errors.append(finding("OVX-192", file=disp, evidence=type(e).__name__ + ": " + str(e)))
            return
        clean = strip_vcl_comments(raw)
        self.files.append((p, disp, raw, clean))
        vm = re.search(r"^\s*vcl\s+(\d+\.\d+)\s*;", clean, re.M)
        if vm:
            self.versions.append((vm.group(1), disp, clean.count("\n", 0, vm.start()) + 1))
        elif main:
            self.versions.append(("", disp, 1))
        for m in re.finditer(r"^\s*import\s+(\w+)", clean, re.M):
            self.imports.append(m.group(1))
        if brace_balance(clean) != 0:
            self.errors.append(finding("OVX-195", file=disp, evidence="brace balance " + str(brace_balance(clean))))
        for m in self._BLOCK_RE.finditer(clean):
            ob = clean.find("{", m.start())
            cb = match_brace(clean, ob)
            body = clean[ob + 1:(cb if cb >= 0 else len(clean))]
            self.blocks.append(Block(m.group(1), m.group(2), body, disp,
                                     clean.count("\n", 0, ob) + 1, p))
        for m in re.finditer(r"^\s*include\s+\"([^\"]+)\"\s*;", clean, re.M):
            inc = m.group(1)
            target = self._resolve_include(inc, p.parent)
            if target is None:
                self.errors.append(finding("OVX-193", file=disp, line=clean.count("\n", 0, m.start()) + 1,
                                           evidence='include "' + inc + '"'))
                continue
            self._load(target, depth + 1, stack + [k])

    def _resolve_include(self, inc: str, base: Path) -> Optional[Path]:
        cands: List[Path] = []
        if inc.startswith("/"):
            cands.append(self.ctx.real(inc))
        else:
            cands.append(base / inc)
            cands.append(self.ctx.real("/etc/varnish/" + inc))
            cands.append(self.ctx.real("/usr/share/varnish/vcl/" + inc))
        for c in cands:
            if c.is_file():
                return c
        if any(ch in inc for ch in "*?["):
            hits = sorted(glob.glob(str(cands[0])))
            if hits:
                return Path(hits[0])
        return None

    def subs(self, name: str) -> List[Block]:
        return [b for b in self.blocks if b.kind == "sub" and b.name == name]

    def sub_text(self, name: str) -> str:
        return "\n".join(b.body for b in self.subs(name))

    def has_sub(self, name: str) -> bool:
        return bool(self.subs(name))

    def of_kind(self, kind: str) -> List[Block]:
        return [b for b in self.blocks if b.kind == kind]

    def find(self, pattern: str, subs: Optional[List[str]] = None, flags: int = re.I
             ) -> List[Tuple[Block, re.Match]]:
        rx = re.compile(pattern, flags)
        out = []
        for b in self.blocks:
            if b.kind != "sub" or (subs and b.name not in subs):
                continue
            for m in rx.finditer(b.body):
                out.append((b, m))
        return out
