<h1 align="center">🦉 OVarnishX</h1>

<p align="center"><b>Varnish Cache Configuration Hardening Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OWeb-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OWeb"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OVarnishX is an offline, read-only Varnish Cache configuration auditor that parses VCL files and systemd/init service arguments with stdlib-only parsers. It reviews the admin/CLI interface and secret-file exposure, ACL definitions for PURGE/BAN, backend TLS, header handling and cache-poisoning risks. Findings are mapped to CWE and MITRE ATT&CK, scored and graded, and exported as TXT, Markdown, JSON, CSV or SARIF.

---

## ✨ Features

- VCL parser (vcl_recv/backend/deliver subs, ACLs, backends, includes) plus systemd/init varnishd args
- Admin interface checks: -T bind address, -S secret file presence/perms and management exposure
- PURGE/BAN ACL review, client.ip trust, X-Forwarded-For handling and cache-poisoning vectors
- Backend security: TLS to origin, host-header validation and health-probe exposure
- Header hygiene (Set-Cookie caching, Vary, sensitive header leakage) and VMOD risk notes
- CWE+ATT&CK mapping, offline --root trees, score/grade and TXT/MD/JSON/CSV/SARIF export

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OVarnishX.git
cd OVarnishX
pip install .          # installs the `OVarnishX` command
# or run it without installing:
python3 -m ovarnishx
```

## 🚀 Usage

```bash
OVarnishX -c /etc/varnish/default.vcl
OVarnishX -c default.vcl -c /etc/default/varnish
OVarnishX --root /mnt/image
OVarnishX --scan
OVarnishX --root /mnt/img --sarif -o ovarnishx.sarif --min-severity medium --fail-on high
OVarnishX -c default.vcl --varnish-version 6.0.13
OVarnishX --list-rules --format md
OVarnishX --explain OVX-050
OVarnishX --template vcl > default-hardened.vcl
OVarnishX --demo
OVarnishX --help

# without installing:
python3 -m ovarnishx --help
```

## 🗂️ Project layout

A Python package (`ovarnishx/`): `audit`, `checks_cmdline`, `checks_misc`, `checks_vcl`, `cli`, `config`, `constants`, `demo`, `deps`, `discovery`, `entry_point`, `export`, `finding_model`, `installation`, `interactive`, `knowledge`, `masking`, `menu`, `parsers`, `paths`, `render`, `rules`, `save`, `templates`, `ui`, `vcl_lexer`, `vcl_model`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OVarnishX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
