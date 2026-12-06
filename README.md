# `humangate-admt-lite` — Kovel-Privileged ADMT Synthetic Canary & Meaningful Human Review Verifier

[![CI](https://github.com/pjrpjr/humangate-admt-lite/actions/workflows/ci.yml/badge.svg)](https://github.com/pjrpjr/humangate-admt-lite/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B%20stdlib%20only-brightgreen.svg)](#3-second-quickstart)
[![Live Browser Demo](https://img.shields.io/badge/Demo-Interactive%20ADMT%20HITL%20Verifier-38bdf8.svg)](https://pjrpjr.github.io/humangate-admt-lite/)

> **Verify meaningful human review (`canary_catch_rate`, `override_rate`, latency distribution) and zero-leak Pre-Use Notice / Opt-Out / Access controls ahead of the 2027-01-01 California CPPA ADMT cliff and 2027-12-02 EU AI Act Annex III deadline — under a strict Kovel pass-only privilege architecture.**
> Single-file Python 3 stdlib CLI · Zero `pip` dependencies · Zero real PII · Strictly non-accusatory wording guardrail · Fail-closed exit code `2` · 100% client-side dark-mode browser verifier (`docs/index.html`).

> **Live Interactive Browser Demo**: https://pjrpjr.github.io/humangate-admt-lite/

---

## Why 2027-01-01 (CA CPPA ADMT) & 2027-12-02 (EU Annex III) Demand Active Canary Telemetry

1. **California CPPA CCPA ADMT Final Regulations (`2027-01-01`)**: Applies to significant decisions across hiring/ATS, housing/tenant screening, consumer credit, healthcare, and education — requiring **Pre-Use Notice** prior to inference, an enforceable **Opt-Out** boundary (zero silent third-party scoring webhooks), **Access / explanation** rights, and genuine human involvement rather than passive approval.
2. **EU AI Act (EU) 2024/1689 Annex III (`2027-12-02`, per Digital Omnibus Reg (EU) 2026/1744)**: Mandates **Art. 14 Human Oversight** (explicitly guarding against automation bias) and **Art. 86 Right to Explanation** across high-risk employment, creditworthiness, and insurance AI systems.
3. **Why Naive Unprivileged "Anti-Rubber-Stamp Ledgers" Are Dangerous**: Writing failed diagnostic runs (e.g., 1.8s median clicks or missed defective cases) into an unprivileged immutable log manufactures discoverable adverse exhibits. `humangate-admt-lite` enforces:
   - **Kovel Dual-Phase `pass_only_gate`**: Calibration variances stay ephemeral (`ledger_write_permitted = false`, exit code `2`) for counsel-directed remediation — external attestation is emitted ONLY after 100% of hard invariants pass.
   - **Zero Real PII Synthetic Canaries**: Deterministic regex scrubbing rejects accidental real email/SSN/phone contamination.
   - **Runtime Non-Accusatory Wording Guardrail**: Programmatically blocks legal conclusions or inflammatory phrasing across all JSON and Markdown outputs.

---

## 3-Second Quickstart

No `pip install` required (or install via `uvx` / `pip`). Runs 100% offline on Python 3.10+ — or open [`docs/index.html`](./docs/index.html) / [pjrpjr.github.io/humangate-admt-lite](https://pjrpjr.github.io/humangate-admt-lite/).

### 1. Verify a Passing Meaningful Human Review + Clean Canary Run (Exit Code `0`)

```bash
python3 humangate_admt_lite.py \
  --audit-json examples/admt_pass_meaningful_review.json
```

Or run via `uvx`:

```bash
uvx --from git+https://github.com/pjrpjr/humangate-admt-lite humangate-admt-lite \
  --audit-json examples/admt_pass_meaningful_review.json
```

### 2. Detect Fast Click-Through / Missed Seeded Canaries (Fail-Closed Kovel Hold — Exit Code `2`)

```bash
python3 humangate_admt_lite.py \
  --audit-json examples/admt_hold_passive_review.json \
  --format json
```

### 3. Detect Covert Opt-Out Third-Party Webhook Dispatch (Fail-Closed Exit Code `2`)

```bash
python3 humangate_admt_lite.py \
  --audit-json examples/admt_hold_opt_out_webhook_leak.json \
  --format json
```

---

## Fail-Closed Controls & Exit Codes

| Control | Deterministic Check | Failure Exit Code |
|---|---|---:|
| **Zero Real PII Isolation** | Confirms synthetic-only cohort and rejects real email/SSN/phone patterns | `2` |
| **Pre-Use Notice Precedence** | 0 invocations on `notice_ack=false`; 100% `t_notice_ack_ms < t_admt_infer_ms` | `2` |
| **Opt-Out Zero-Scoring & Webhooks** | 0 scoring calls & 0 downstream third-party webhook events on `opt_out=true` | `2` |
| **Access / EU Art. 86 Replay** | 100% deterministic SHA-256 match across dual explanation replays | `2` |
| **Meaningful Human Review** | Seeded `canary_catch_rate >= 90%`, `override_rate >= 5%`, `p50_median >= 20s`, fast (`<15s`) ratio `<= 10%` | `2` |
| **Privilege-Safe Wording** | Runtime guardrail enforces strictly factual, non-accusatory Kovel-safe telemetry language | `2` / error |
| **Corrupt Input** | Malformed JSON or unsupported regime tag | `3` |

---

## Run Standalone Tests

```bash
python3 -W error::ResourceWarning -m unittest test_standalone.py -v
```

---

## Enterprise Dual-Key Counsel + Client Ed25519 + RFC 3161 TSA Full Edition

`humangate-admt-lite` evaluates read-only synthetic canary traces locally without cryptographic non-repudiation. When unblocking **2027 Q1 enterprise DPA renewals** or delivering **counsel-attested safe-harbor packages** to Fortune 500 legal/procurement and Tech E&O/EPLI underwriters, self-run local JSON outputs cannot prove independent testing or timestamp integrity.

**HumanGate-ADMT Full Edition** adds:
- **Live Read-Only Staging HTTP Synthetic Canary Runner** (`POST /audit/evaluate`, `GET /audit/explain`, `GET /audit/webhooks`).
- **Bilateral Dual-Key Ed25519 Co-Signing** (Independent Kovel Counsel / Legal-Tech Auditor + Client CTO — rejects same-key self-cosigning, strictly pass-only).
- **Native OpenSSL RFC 3161 TSA Anchoring** + pass-only hash-chained attestation ledger & 1-page offline-verifiable HTML/MD DPA clearance dossiers.

👉 **[Request a Kovel-Privileged Sandbox Canary Pilot or Counsel Attestation](https://github.com/pjrpjr/humangate-admt-lite/issues/new?template=b2b_kovel_audit_inquiry.yml)**
