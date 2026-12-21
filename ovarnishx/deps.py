

#!/usr/bin/env python3
# ============================================================
#    OVarnishX — Varnish Cache Configuration Hardening Auditor
#    VCL | varnishd DAEMON_OPTS | -T / -S Management | Purge
#    Cache Poisoning | ESI | Backends | varnishncsa | Hitch TLS
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Stdlib VCL parser — comments, long strings {"..."},
#          include "..."; following with loop detection, backend /
#          probe / acl blocks, sub bodies (concatenated like varnishd)
#   [NEW]  varnishd command line — /etc/default/varnish DAEMON_OPTS,
#          /etc/sysconfig/varnish, varnish.params, systemd ExecStart
#          + drop-ins: -a -T -S -M -f -s -j -u -n -p parameters
#   [NEW]  Management CLI exposure (-T 0.0.0.0 / public), -S secret
#          missing / world-readable / weak, jail & privilege checks
#   [NEW]  VCL logic — PURGE / BAN without ACL, wide purge ACLs,
#          return(pipe) for all, builtin bypass caching Authorization
#          and Cookie requests, Set-Cookie TTL, hash_data(host),
#          X-Forwarded-Host poisoning, XFF trust, std.log credentials,
#          synthetic error leaks, ESI, inline C, backend timeouts
#   [NEW]  varnishncsa logging and Hitch TLS terminator (hitch.conf)
#   [NEW]  Secrets masked everywhere; --root offline trees; CWE + MITRE
#   [NEW]  Export TXT / Markdown / JSON / CSV / SARIF 2.1.0
#   [NEW]  Self-test --demo, CI gates --fail-on / --min-severity
# ============================================================

from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import glob
import io
import ipaddress
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
