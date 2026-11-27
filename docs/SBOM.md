# Software Bill of Materials (SBOM) — AegisMCP 2.0 (`docs/SBOM.md`)

**Format:** CycloneDX / SPDX Specification Mapping  
**Product:** AegisMCP  
**Version:** 2.0.0  
**Timestamp:** 2026-11-27T13:12:00Z  

---

## 1. Backend Components (Go)

| Component / Package | Direct / Transitive | Version | License | Security Advisory / Vulnerability Check |
|---|---|---|---|---|
| `modernc.org/sqlite` | Direct | `v1.33.1` | BSD-3-Clause | Pure-Go CGo-free SQLite engine. No known CVEs. |
| `gopkg.in/yaml.v3` | Direct | `v3.0.1` | MIT / Apache-2.0 | Strict YAML parsing (`dec.KnownFields(true)`). |
| `golang.org/x/sys` | Direct | `v0.27.0` | BSD-3-Clause | Standard Windows system call wrappers. |
| `modernc.org/libc` | Transitive | `v1.55.3` | BSD-3-Clause | Memory management runtime for pure-Go sqlite. |
| `modernc.org/mathutil` | Transitive | `v1.6.0` | BSD-3-Clause | Math utility routines. |
| `github.com/google/uuid`| Transitive | `v1.6.0` | BSD-3-Clause | RFC 4122 UUID generator. |
| `github.com/dustin/go-humanize` | Transitive | `v1.0.1` | MIT | Unit formatting. |

---

## 2. Frontend Components (npm)

| Component / Package | Direct / Transitive | Version | License | Security Advisory / Vulnerability Check |
|---|---|---|---|---|
| `react` | Direct | `^18.3.1` | MIT | Zero vulnerabilities reported by `npm audit`. |
| `react-dom` | Direct | `^18.3.1` | MIT | Zero vulnerabilities. |
| `lucide-react` | Direct | `^0.468.0` | ISC | Accessible UI iconography. |
| `vite` | DevDependency | `^6.0.3` | MIT | Production bundler & asset compiler. |
| `tailwindcss` | DevDependency | `^3.4.16` | MIT | Utility CSS engine. |
| `typescript` | DevDependency | `^5.7.2` | Apache-2.0 | Static type checker. |
