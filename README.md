# 🛡️ NOCTRA: Static Analysis Tool for Solana Smart Contracts

**Noctra** is a modular, heuristic-based static analysis scanner designed to detect common vulnerability patterns in Solana Anchor programs. Built for security researchers and developers to quickly triage smart contract risks.

> ⚠️ **Status: Alpha Release (v3.0.0-alpha - AST Powered)**  
> Noctra is a triage tool, not a replacement for manual security audits. It uses heuristic pattern matching, which has inherent limitations. See [Benchmark Results](#-benchmark--accuracy) for current detection capabilities.

## 🏗️ Architecture

Noctra uses a modular **NEA (Noctra Engine Architecture)** pipeline:

1. **Scope Resolver:** Filters out dependencies, tests, and vendored code (e.g., `target/`, `3rdparty/`).
2. **Struct & Function Extractor:** Maps Anchor `#[derive(Accounts)]` to their respective instruction functions using brace-matching and context scoping.
3. **Heuristic Engines:** 5 independent engines analyzing different attack vectors:
   - `CPI Spoofing Scanner` (v1.6.2): Detects unvalidated program IDs in `invoke()` and SPL helpers.
   - `Privilege Escalation Scanner` (v1.0.3): Identifies missing `Signer` constraints on authority fields.
   - `Account Initialization Scanner` (v1.0.8): Finds manual account data access without state/initialization checks. Note: standard SPL/Anchor deserialization (unpack, try_from_slice) is whitelisted to avoid false positives.
   - `Zero-Amount Scanner` (v1.1.1): Detects missing `> 0` validation on token transfers.
   - `IDL Constraint Extractor` (v1.1.1): Verifies Anchor macro constraints.
   - `Duplicate Mutable Accounts Scanner` (v1.0.3): Detects same-type accounts that are mutated without inequality checks.

## 🚀 Quick Start

```bash
# Clone the repository
git clone https://github.com/0xjenichord/noctra.git
cd noctra

# Install dependencies
npm install

# Run via CLI
./bin/noctra.mjs audit <github_url_or_local_path>
```

## 📊 Benchmark & Accuracy

Noctra is continuously tested against the [Coral XYZ Sealevel Attacks](https://github.com/coral-xyz/sealevel-attacks) benchmark (11 known vulnerability classes).

| Metric | Result (v3.0.0-alpha) | Notes |
| :--- | :---: | :--- |
| **Precision** | **73%** (8/11) | Minimal false positives on verified secure code. |
| **Recall** | **55%** (6/11) | Successfully detects Signer Auth, Arbitrary CPI, Initialization flaws, Duplicate Mutable Accounts, and PDA Bump Canonicalization (via AST parsing). |

*Detailed benchmark logs are available in `BENCHMARK_REPORT_v1.0.8.txt`.*

### ⚠️ Current Limitations (v2.2.0)

Due to the heuristic (regex-based) nature of the current engine, the following vulnerability classes are **NOT** reliably detected and are slated for AST-based parsing in v2.0.0:

- **Type Cosplay / Data Matching:** Missing program owner validation (e.g., `2-owner-checks`).
- **Duplicate Mutable Accounts:** Same account passed multiple times in an instruction.
- **PDA Bump Canonicalization:** Missing bump seed validation.
- **Account Closing:** Unsafe account closure patterns.

## 🛡️ Security & Licensing

- Noctra does **not** copy or store target source code. All analysis is performed locally in memory.
- Engine logic is written independently. No code from audited repositories is included.
- Licensed under MIT.

---

*Built by [0xjenichord] - Solana Security Research & Tooling.*

## 🔬 Reproducing Benchmark

To reproduce the benchmark results:

```bash
git clone https://github.com/coral-xyz/sealevel-attacks /tmp/sealevel-attacks
node benchmark.mjs /tmp/sealevel-attacks/programs

## 🔬 Reproducing Benchmark

To reproduce the benchmark results:
```bash
git clone https://github.com/coral-xyz/sealevel-attacks /tmp/sealevel-attacks
node benchmark.mjs /tmp/sealevel-attacks/programs
```
