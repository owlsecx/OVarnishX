# 🦉 OVarnishX

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0c10?style=flat-square"/>
  <img src="https://img.shields.io/badge/Category-OWeb-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-Source_by_2027-red?style=flat-square"/>
  <img src="https://img.shields.io/badge/Part%20of-OwlSec%20Toolkit-7b5ea7?style=flat-square"/>
  <img src="https://img.shields.io/badge/Version-1.0-cyan?style=flat-square"/>
</p>

> **OVarnishX** — Varnish Cache Configuration Hardening Auditor

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

---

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
- **No Python installation needed** — runs as a standalone executable

---

## 🚀 Usage

```bash
./OVarnishX -c /etc/varnish/default.vcl
./OVarnishX -c default.vcl -c /etc/default/varnish
./OVarnishX --root /mnt/image
./OVarnishX --scan
./OVarnishX --root /mnt/img --sarif -o ovarnishx.sarif --min-severity medium --fail-on high
./OVarnishX -c default.vcl --varnish-version 6.0.13
./OVarnishX --list-rules --format md
./OVarnishX --explain OVX-050
./OVarnishX --template vcl > default-hardened.vcl
./OVarnishX --demo
./OVarnishX --help
```

---

## 📦 Part of OwlSec Toolkit

This tool is part of the **OwlSec** suite — a collection of 275+ security and privacy tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Owlsec LLC. All rights reserved — source will be published by 1 January 2027.

*Tools are distributed as pre-built executables until their source is published, by 1 January 2027 at the latest.*

---

## 🔍 Verification & Transparency

This tool is a pre-built executable until its source is published. These files let you see exactly what is inside it,
without the source:

- [`SBOM.cdx.json`](SBOM.cdx.json) — CycloneDX inventory: SHA-256 of this
  binary, bundled CPython version, and every bundled library with its exact
  version and license. Feed it to Grype, Trivy or Dependency-Track to audit
  our dependencies for CVEs yourself.
- [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) — the full license text
  of every third-party component, extracted from this binary.

**No telemetry, no analytics, no licence check-in.** This tool does not phone
home. Verify that claim yourself:

```bash
sudo strace -f -e trace=network ./OVarnishX --help   # watch every network call
firejail --net=none ./OVarnishX --help               # deny the network entirely
```

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)
