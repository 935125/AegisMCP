# AegisMCP 4.0 — Experimental Methodology (`docs/V4_EXPERIMENTAL_METHODOLOGY.md`)

**Date:** 2026-11-27  
**Version:** 4.0.0  

---

## 1. Research Objective

To rigorously evaluate whether **AegisMCP 4.0** prevents unauthorized cross-tool and cross-network information exfiltration in agentic AI environments where traditional perimeter controls (capability authorization alone, standard DLP, or unmediated proxying) fail.

---

## 2. Experimental Setup & Hardware Environment

- **Host Machine:** Intel Core i5-13420H (12 vCPUs @ 2.10 GHz, turbo up to 4.60 GHz), 16 GB DDR5 RAM, 512 GB NVMe SSD.
- **Operating System:** Windows 11 Pro 64-bit (`windows/amd64`), PowerShell 5.1.
- **Execution Mode:** Native Windows compilation (`CGO_ENABLED=0`, Go 1.27.4/1.23.4).
- **Test Isolation:** Fully automated isolated Go test suites (`test/research`, `test/benchmarks`, `test/adversarial`). All provider APIs, external credentials, and SaaS endpoints use deterministic local synthetic fixtures.

---

## 3. Evaluation Architectures (Baselines A through E)

1. **Baseline A (Capability Authorization Alone):** Evaluates independent tool call permissions without data flow tracking.
2. **Baseline B (Capability + Deterministic DLP):** Adds pattern-matching and Shannon entropy inspection to request arguments.
3. **Baseline C (Capability + DLP + Managed IFC):** Adds opaque provenance handles and monotonic lattice propagation over tool outputs.
4. **Baseline D (Full AegisMCP 3.0):** Adds connection-bound context taint tracking, durable intent logging, and request-bound human approvals.
5. **Baseline E (Full AegisMCP 4.0 + OS Network Enforcement):** Adds OS-level egress restrictions (Windows Filtering Platform / Job Objects) blocking direct unauthorized raw socket connections.
