

from __future__ import annotations
from .deps import Dict, List
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

CATEGORIES: Dict[str, str] = {
    "mgmt":     "Management CLI (-T / -S / -M) & Secret File",
    "listen":   "Listen Addresses (-a) & PROXY Protocol",
    "runtime":  "Process, Jail, Storage & Runtime Parameters (-p)",
    "purge":    "PURGE / BAN Access Control",
    "cache":    "Caching Logic, Privacy & Private Content",
    "poison":   "Cache Key & Cache Poisoning",
    "headers":  "Client IP Trust, Headers & Disclosure",
    "errors":   "Synthetic Responses & Error Leakage",
    "esi":      "Edge Side Includes & Inline C",
    "backend":  "Backends & Probes",
    "logging":  "varnishncsa / varnishlog Logging",
    "hitch":    "Hitch TLS Terminator",
    "files":    "VCL & Config File Permissions",
    "version":  "Varnish Version & VCL Syntax",
    "parser":   "Configuration Hygiene",
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
