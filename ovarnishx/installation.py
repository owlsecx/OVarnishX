

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, glob, os, re, shlex
from .masking import redact
from .parsers import Cmdline, expand_vars, parse_hitch, parse_shell_env, parse_unit
from .paths import Ctx
from .rules import finding
from .vcl_lexer import enclosing_blocks, if_block_after
from .vcl_model import Block, VclSet

# ═══════════════════════════════════════════════════════════════
# INSTALLATION MODEL
# ═══════════════════════════════════════════════════════════════

def classify(p: Path) -> str:
    """vcl | env | unit | dropin | ncsa_* | vlog_unit | hitch | secret | '' (not Varnish related)."""
    n, par = p.name.lower(), p.parent.name.lower()
    prog = "ncsa" if n.startswith("varnishncsa") or par.startswith("varnishncsa") else \
           "vlog" if n.startswith("varnishlog") or par.startswith("varnishlog") else "varnishd"
    if n.endswith(".vcl"):
        return "vcl"
    if n == "hitch.conf" or (n.endswith(".conf") and "hitch" in n):
        return "hitch"
    if par.startswith("varnish") and par.endswith(".service.d") and n.endswith(".conf"):
        return {"ncsa": "ncsa_dropin", "vlog": "", "varnishd": "dropin"}[prog]
    if n.endswith(".service"):
        return "" if not n.startswith("varnish") else {"ncsa": "ncsa_unit", "vlog": "vlog_unit", "varnishd": "unit"}[prog]
    if n in ("varnish", "varnish.params", "varnishncsa", "varnishlog") or \
            (n.startswith("varnish") and par in ("default", "sysconfig")):
        return {"ncsa": "ncsa_env", "vlog": "", "varnishd": "env"}[prog]
    if n == "secret" and par.startswith("varnish"):
        return "secret"
    return ""

class Install:
    """Everything known about one Varnish deployment (one report)."""

    def __init__(self, ctx: Ctx, label: str) -> None:
        self.ctx, self.label = ctx, label
        self.files: Dict[str, List[Path]] = {}
        self.system_view = False          # full tree (root/scan) or daemon files were supplied
        self.ncsa_enabled = False
        self.vcl = VclSet(ctx)
        self.cmdlines: List[Cmdline] = []
        self.ncsa_cmds: List[Cmdline] = []
        self.vlog_cmds: List[Cmdline] = []
        self.unit_text = ""
        self.hitch: List[Tuple[Path, Dict[str, Any]]] = []
        self.errors: List[Dict[str, Any]] = []
        self.version: Optional[str] = ctx.varnish_version
        self.version_src = "--varnish-version" if ctx.varnish_version else ""
        self.explicit_vcl: List[Path] = []

    def add(self, p: Path, kind: Optional[str] = None) -> None:
        k = kind or classify(p)
        if not k:
            return
        lst = self.files.setdefault(k, [])
        if all(os.path.abspath(x) != os.path.abspath(p) for x in lst):
            lst.append(p)
        if k not in ("vcl", "hitch", "secret"):
            self.system_view = True

    def disp(self, p: Path) -> str:
        return self.ctx.display(p)

    def _read(self, p: Path) -> str:
        try:
            return p.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.errors.append(finding("OVX-192", file=self.disp(p), evidence=type(e).__name__ + ": " + str(e)))
            return ""

    def load(self) -> "Install":
        env: Dict[str, str] = {}
        env_src: Dict[str, Tuple[str, int]] = {}
        for p in self.files.get("env", []):
            for k, (v, ln) in parse_shell_env(self._read(p)).items():
                env[k], env_src[k] = v, (self.disp(p), ln)
        used_daemon_opts = False
        # systemd: base unit first (lib → usr/lib → etc), then drop-ins sorted by name
        units = sorted(self.files.get("unit", []), key=lambda x: (0 if "/lib/" in str(x) else 1, str(x)))
        units = [u for u in units if u.name.lower() in ("varnish.service", "varnishd.service")] or units
        exec_start: Optional[Tuple[str, str, int]] = None
        texts: List[str] = []
        for u in units + sorted(self.files.get("dropin", []), key=lambda x: x.name):
            t = self._read(u)
            texts.append(t)
            kv = parse_unit(t)
            for ef, _ln in kv.get("EnvironmentFile", []):
                rp = self.ctx.real(ef.lstrip("-"))
                if rp.is_file() and all(os.path.abspath(rp) != os.path.abspath(x) for x in self.files.get("env", [])):
                    self.add(rp, "env")
                    for k, (v, ln) in parse_shell_env(self._read(rp)).items():
                        env[k] = v
                        env_src[k] = (self.disp(rp), ln)
            for k, ln in kv.get("Environment", []):
                for tok in shlex.split(k) if k else []:
                    a, _, b = tok.partition("=")
                    env[a] = b
            for v, ln in kv.get("ExecStart", []):
                exec_start = None if not v else (v, self.disp(u), ln)
        self.unit_text = "\n".join(texts)
        if exec_start and "varnishd" in exec_start[0]:
            used_daemon_opts = "DAEMON_OPTS" in exec_start[0]
            self.cmdlines.append(Cmdline(exec_start[1], exec_start[2], expand_vars(exec_start[0], env)))
        if not exec_start or not self.cmdlines:
            synth = self._synth_from_params(env)
            if synth:
                src = env_src.get("VARNISH_LISTEN_PORT", env_src.get("VARNISH_ADMIN_LISTEN_ADDRESS", ("?", 0)))
                self.cmdlines.append(Cmdline(src[0], src[1], synth))
                used_daemon_opts = True
        if "DAEMON_OPTS" in env and not used_daemon_opts:
            src = env_src["DAEMON_OPTS"]
            self.cmdlines.append(Cmdline(src[0], src[1], "varnishd " + expand_vars(env["DAEMON_OPTS"], env)))
        # VCL: explicit files, then -f from command lines, then default.vcl
        for p in self.explicit_vcl:
            self.vcl.add_main(p)
        for c in self.cmdlines:
            for f in c.get("-f"):
                if f:
                    rp = self.ctx.real(f)
                    if rp.is_file():
                        self.vcl.add_main(rp)
                    else:
                        self.errors.append(finding("OVX-193", file=c.source, line=c.line,
                                                   evidence="-f " + f + " (not found)"))
        if not self.vcl.mains:
            for p in self.files.get("vcl", []):
                if p.name == "default.vcl":
                    self.vcl.add_main(p)
        if not self.vcl.mains:
            included = set()
            for p in self.files.get("vcl", []):
                for m in re.finditer(r'include\s+"([^"]+)"', self._read(p)):
                    included.add(Path(m.group(1)).name)
            for p in self.files.get("vcl", []):
                if p.name not in included:
                    self.vcl.add_main(p)
        # varnishncsa / varnishlog
        ncsa_env: Dict[str, str] = {}
        for p in self.files.get("ncsa_env", []):
            ncsa_env.update({k: v for k, (v, _ln) in parse_shell_env(self._read(p)).items()})
            if ncsa_env.get("VARNISHNCSA_ENABLED", "").strip() in ("1", "yes", "true"):
                self.ncsa_enabled = True
            if "DAEMON_OPTS" in ncsa_env:
                self.ncsa_cmds.append(Cmdline(self.disp(p), 1, "varnishncsa " + ncsa_env["DAEMON_OPTS"], "varnishncsa"))
        for kind, store, prog in (("ncsa_unit", self.ncsa_cmds, "varnishncsa"), ("vlog_unit", self.vlog_cmds, "varnishlog")):
            units2 = self.files.get(kind, [])
            drop = self.files.get("ncsa_dropin", []) if kind == "ncsa_unit" else []
            last: Optional[Tuple[str, str, int]] = None
            for u in units2 + sorted(drop, key=lambda x: x.name):
                for v, ln in parse_unit(self._read(u)).get("ExecStart", []):
                    last = None if not v else (v, self.disp(u), ln)
            if last:
                store.append(Cmdline(last[1], last[2], expand_vars(last[0], ncsa_env), prog))
        if self.ctx.root:
            for wants in glob.glob(str(self.ctx.root / "etc" / "systemd" / "system" / "*.wants" / "varnishncsa*.service")):
                self.ncsa_enabled = True
        # hitch
        for p in self.files.get("hitch", []):
            self.hitch.append((p, parse_hitch(self._read(p))))
        if not self.version:
            self._detect_version()
        return self

    _PARAM_MAP: Tuple[Tuple[str, str], ...] = (("VARNISH_SECRET_FILE", "-S"), ("VARNISH_VCL_CONF", "-f"),
                                               ("VARNISH_STORAGE", "-s"), ("VARNISH_USER", "-u"))

    def _synth_from_params(self, env: Dict[str, str]) -> str:
        """Rebuild the command line RHEL's varnish.params / sysconfig variables produce."""
        if not any(k.startswith("VARNISH_") for k in env):
            return ""
        parts = ["varnishd"]
        for addr, port, flag, dport in (("VARNISH_LISTEN_ADDRESS", "VARNISH_LISTEN_PORT", "-a", "6081"),
                                        ("VARNISH_ADMIN_LISTEN_ADDRESS", "VARNISH_ADMIN_LISTEN_PORT", "-T", "6082")):
            if env.get(addr) or env.get(port):
                parts += [flag, shlex.quote(env.get(addr, "") + ":" + (env.get(port) or dport))]
        for var, flag in self._PARAM_MAP:
            if env.get(var):
                parts += [flag, shlex.quote(env[var])]
        return " ".join(parts + [env.get("DAEMON_OPTS", "")]).strip()

    def _detect_version(self) -> None:
        base = self.ctx.root or (Path("/") if self.system_view else None)
        if base is None:
            return
        status = base / "var" / "lib" / "dpkg" / "status"
        try:
            txt = status.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        for blk in txt.split("\n\n"):
            m = re.search(r"^Version:\s*(?:\d+:)?([\d.]+)", blk, re.M)
            if m and re.search(r"^Package:\s*varnish\s*$", blk, re.M):
                self.version, self.version_src = m.group(1), self.ctx.display(status)
                return

    def secret_paths(self) -> List[Tuple[str, str, int]]:
        return [(s, c.source, c.line) for c in self.cmdlines for s in c.get("-S")]

def F(rid: str, ev: str = "", file: str = "", line: int = 0, **kw: Any) -> Dict[str, Any]:
    return finding(rid, evidence=redact(ev) if ev else "", file=file, line=line, **kw)

def BF(rid: str, b: Block, pos: int, ev: str = "", **kw: Any) -> Dict[str, Any]:
    return finding(rid, evidence=(redact(ev) if ev else b.snippet(pos)), file=b.file,
                   line=b.line_of(pos), **kw)

_ACL_CHECK_RE = re.compile(r"client\.ip\s*!?~|std\.ip\s*\([^)]*\)\s*!?~|!\s*\(\s*client\.ip\s*~|"
                           r"(?:local|remote|server)\.ip\s*!?~|\b\w+\.match\s*\(\s*client\.ip", re.I)
_TOKEN_CMP_RE = re.compile(r"req\.http\.[\w-]+\s*(?:==|!=)\s*\"[^\"]{4,}\"", re.I)

def _protected(b: Block, pos: int) -> Tuple[bool, bool]:
    """(acl_protected, token_protected) for the branch containing pos."""
    texts: List[str] = []
    cond, block = if_block_after(b.body, pos)
    texts.append(cond); texts.append(block)
    chain = enclosing_blocks(b.body, pos)
    for c, s, e in chain:
        texts.append(c)
    if chain:
        texts.append(b.body[chain[0][1]:chain[0][2]])
    joined = "\n".join(texts)
    return bool(_ACL_CHECK_RE.search(joined)), bool(_TOKEN_CMP_RE.search(joined))
