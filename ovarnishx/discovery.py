

from __future__ import annotations
from .deps import List, Optional, Path, Tuple, os, re
from .config import CONFIG
from .installation import Install, classify
from .paths import Ctx

# ═══════════════════════════════════════════════════════════════
# DISCOVERY
# ═══════════════════════════════════════════════════════════════

_VARNISH_DIRS: Tuple[str, ...] = ("etc/varnish", "usr/local/etc/varnish", "opt/varnish/etc", "etc/varnish-cache")
_ENV_FILES: Tuple[str, ...] = ("etc/default/varnish", "etc/sysconfig/varnish", "etc/varnish/varnish.params",
                               "etc/default/varnishncsa", "etc/sysconfig/varnishncsa", "etc/default/varnishlog")
_UNIT_DIRS: Tuple[str, ...] = ("lib/systemd/system", "usr/lib/systemd/system", "etc/systemd/system",
                               "usr/local/lib/systemd/system", "run/systemd/system")
_HITCH_FILES: Tuple[str, ...] = ("etc/hitch/hitch.conf", "etc/hitch.conf", "usr/local/etc/hitch.conf",
                                 "usr/local/etc/hitch/hitch.conf")

def _safe_is(p, kind: str) -> bool:
    """Path.is_file()/is_dir()/exists() that treat unreadable paths as absent instead of raising."""
    try:
        if kind == "f":
            return p.is_file()
        if kind == "d":
            return p.is_dir()
        return p.exists()
    except OSError:
        return False


def _safe_list(fn):
    """Materialise a directory listing, returning [] when the directory cannot be read."""
    try:
        return list(fn())
    except OSError:
        return []


def _walk_dir(d: Path, out: List[Path], limit: int, depth: int = 4) -> None:
    base = len(d.parts)
    for dp, dns, fns in os.walk(d):
        if len(Path(dp).parts) - base >= depth:
            dns[:] = []
        dns[:] = sorted(x for x in dns if x not in (".git", "node_modules", "__pycache__"))
        for fn in sorted(fns):
            p = Path(dp) / fn
            if classify(p) and p not in out:
                out.append(p)
            if len(out) >= limit:
                return

def discover(root: Path, limit: Optional[int] = None) -> List[Path]:
    """Collect every Varnish / Hitch related file under a filesystem root (read-only)."""
    limit = limit or int(CONFIG.get("max_files", 400))
    found: List[Path] = []
    for rel in _VARNISH_DIRS:
        d = root / rel
        if _safe_is(d, "d"):
            _walk_dir(d, found, limit)
    for rel in _ENV_FILES + _HITCH_FILES:
        p = root / rel
        if _safe_is(p, "f") and p not in found:
            found.append(p)
    for rel in _UNIT_DIRS:
        d = root / rel
        if not _safe_is(d, "d"):
            continue
        for p in _safe_list(lambda: sorted(d.glob("varnish*.service"))) + _safe_list(lambda: sorted(d.glob("varnish*.service.d/*.conf"))):
            if _safe_is(p, "f") and p not in found:
                found.append(p)
    hd = root / "etc" / "hitch"
    if _safe_is(hd, "d"):
        for p in _safe_list(lambda: sorted(hd.glob("*.conf"))):
            if p not in found:
                found.append(p)
    return found[:limit]

def expand_input(p: Path) -> List[Path]:
    if _safe_is(p, "f"):
        return [p]
    out: List[Path] = []
    _walk_dir(p, out, int(CONFIG.get("max_files", 400)))
    return out

def build_install(paths: List[Path], ctx: Ctx, label: str, system_view: bool = False) -> Install:
    inst = Install(ctx, label)
    inst.system_view = system_view
    for p in paths:
        if _safe_is(p, "d"):
            for f in expand_input(p):
                inst.add(f)
            continue
        k = classify(p)
        if not k:
            try:
                head = p.read_text(encoding="utf-8", errors="replace")[:4000]
            except OSError:
                head = ""
            if re.search(r"^\s*vcl\s+4\.\d\s*;|^\s*sub\s+vcl_\w+", head, re.M):
                k = "vcl"
            elif re.search(r"^\s*(frontend|pem-file|tls-protos|backend)\s*=", head, re.M):
                k = "hitch"
            elif "DAEMON_OPTS" in head or "VARNISH_" in head:
                k = "env"
            elif "ExecStart" in head and "varnishd" in head:
                k = "unit"
        if k == "vcl" and not system_view:
            inst.explicit_vcl.append(p)
        if k:
            inst.add(p, k)
    return inst.load()
