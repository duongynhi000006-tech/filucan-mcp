# Filecoin Public Goods Funding (ProPGF) — R&D RFP 3 Application Pack

- **Target Program**: Filecoin Public Goods Funding (ProPGF) — **R&D Funding (`Program #1505`, `status: Active`, `offChain: true`)**
- **Portal URL**: `https://app.filpgf.io/programs/1505/apply`
- **Live Schema API**: `https://gapapi.karmahq.xyz/v2/funding-program-configs/1505`
- **RFP Brief**: `https://www.filpgf.io/rnd/#rfp-3` — **RFP 3: Bridging UCAN to Mainstream Web3, On-Chain Execution and AI Agents**
- **Review Cycle**: Rolling basis; post-December-15 submissions enter the **January 7, 2027** review queue (2-week initial response window).
- **License & Provenance**: 100% MIT Open Source. All current benchmark checks are deterministic offline unit fixtures and pure-JS cryptographic test vectors (not live mainnet Filecoin Pay transactions or third-party audits).

---

## 1. Project Links and Contacts

- **1.1 Project Name** (`field_1791952167420`, required):
  `FilUCAN-MCP: EIP-712 & WebAuthn Varsig Codec, UCAN Receipt Spec & Interop Suite`
- **1.2 Project GitHub** (`field_1792978725271_gu9o2vi`):
  `https://github.com/duongynhi000006-tech/filucan-mcp`
- **1.3 Project Website** (`field_1791952306569`):
  `https://filucan-mcp.pages.dev`
- **1.4 Team Lead/Point of Contact** (`field_1794992165408_ufueogp`, required):
  `Nguyen Quang Huy — Independent Protocol & Cryptographic Tooling Engineer`
- **Handle(s)** (`field_1794992165408_oj08a4r`, optional/private):
  `GitHub: @duongynhi000006-tech (Email preferred: duongynhi000005@gmail.com)`
- **Email Address** (`field_1791952379001`, required/private):
  `duongynhi000005@gmail.com`
- **1.5 Category** (`field_1794992165408_8k4cbgt`, required checkbox):
  `[x] RFP 3: Bridging UCAN to Mainstream Web3, On-Chain Execution and AI Agents`
- **1.6 Open Source Status** (`field_1791952836954`, required select):
  `Fully Open Source`
- **Open Source Context** (`field_1794992165408_0nc96te`, optional):
  `100% MIT-licensed open-source specification, pure Web-Standard reference codec/verifier, CLI, MCP server, and cross-language JSON interop vectors published publicly at https://github.com/duongynhi000006-tech/filucan-mcp.`

*(Section K.1 / K.2 / 2.5 skipped — Kernel applicants only.)*

---

## 2. Project Scope

### 2.1 Project Summary (`field_1794991548981_rbk7pko`, required)
FilUCAN-MCP directly closes the three RFP 3 bottlenecks blocking mainstream UCAN adoption for EVM wallets, passkeys, and Filecoin Pay AI agents: (1) readable EIP-712 typed-data signing and WebAuthn ES256 support under canonical LEB128 multicodec varsig headers; (2) a finalised, unambiguous UCAN Receipt specification binding every invocation CID to an auditable off-chain execution outcome and cumulative USDFC spend accounting; and (3) a shared cross-language JSON interop test-vector suite (>=40 positive, negative, attenuation, expiry, revocation, replay, and EIP-712/WebAuthn edge vectors) validated across JS, Rust, and Go libraries.

At the end of this 16-week grant, Filecoin Onchain Cloud, Filecoin Pay (USDFC), and AI-agent developers will have:
1. Finalised EIP-712 (`0x3401e7011b8503`) and WebAuthn ES256 (`0x34018024128104`) varsig specifications with human-readable typed-data schemas (`UCANDelegation`, `UCANInvocation`) bound to FEVM `chainId` (`314` / `314159`).
2. A finalised `UCAN Receipt` specification with deterministic `ran` invocation CID binding, exclusive `ok`/`error` discriminated outputs, issuer continuity, and cumulative spend enforcement.
3. Cross-language interop test vectors validated in CI against JS, Rust (`rs-ucan`), and Go (`go-ucan`) harnesses.
4. Editorial and technical PRs resolving ambiguities in the core UCAN specification.
5. An end-to-end off-chain AI-agent Filecoin Pay USDFC reference demo where a wallet owner delegates a bounded 7-day USDFC rail capability, an agent invokes it, the receiving service verifies the full chain off-chain, and a signed UCAN Receipt records execution.

A working zero-dependency v1.0.0 prototype is already live at `https://filucan-mcp.pages.dev` (with 1-page proposal PDF at `/FilUCAN_Filecoin_RFP3_1Page_Proposal.pdf` and MIT source at `https://github.com/duongynhi000006-tech/filucan-mcp`). All current test suites are deterministic offline unit fixtures and cryptographic test vectors, not live mainnet transactions.

### 2.2 Project Approach (`field_1794992165409_w32znxi`, required — strictly <= 400 words)
Our approach prioritizes specification determinism, strict off-chain verification boundaries, and zero-drift cross-language testing from day one.

First, instead of coupling UCAN framing to a heavy framework or non-portable crypto wrapper, we built a pure Web-Standard reference engine (zero external npm dependencies, pure Keccak-256 and SHA-256, canonical minimal unsigned LEB128 multicodec varsig encoding/decoding). Every EIP-712 delegation and invocation compiles to explicit `EIP712Domain(name, version, chainId, verifyingContract)` plus readable struct fields (`resource`, `ability`, `maxUsdfcMicro`, `railId`, `maxCalls`, `nbf`, `exp`, `nonce`), so MetaMask and hardware wallets render human-auditable spending limits before signing. For passkeys, our WebAuthn ES256 varsig profile enforces `authenticatorData` length (`>= 37` bytes), `rpIdHash` equality, `UP` and `UV` flags (`0x05`), allowed origin matching, and `clientDataJSON.challenge` binding to `base64url(sha256(digest))`.

Second, we model capability attenuation as a formal 10-invariant lattice verifier rather than ad-hoc string checks: principal continuity (`parent.aud === child.iss`), finite temporal monotonicity (`child.nbf >= parent.nbf`, `child.exp <= parent.exp`), resource URI prefix containment, slash-delimited action narrowing (`filecoin/pay/spend <= filecoin/pay/*`), monotonic USDFC/call/payee caveats, nonce replay rejection, and signed revocation CID checks. The `UCAN Receipt` verifier closes the execution loop by verifying `receipt.ran === invocationCid`, `receipt.iss === invocation.aud`, exclusive `ok`/`error` results, and cumulative USDFC spend against delegated caps.

Third, earlier multi-language UCAN efforts drifted because JS, Rust, and Go implementations encoded edge cases differently (non-minimal LEB128 varints, missing `chainId`, lenient `UV` flags, inconsistent caveat inheritance). We prevent drift by making the canonical JSON interop test-vector suite the single source of truth, starting with 18 live vectors in our v1.0.0 prototype and expanding to >=40 vectors run automatically against JS, Rust, and Go adapters in CI.

We strictly honor RFP 3 out-of-scope rules: no production wallet or agent framework product, no signature schemes beyond EIP-712 and WebAuthn, and zero on-chain Solidity UCAN verifier contracts or on-chain UCAN storage.

### 2.3 Total Funding Requested (USDC) (`field_1794991548981_xusaf89`, required)
`30000`

### 2.4 Milestones & Budget (`field_1794991548981_52fpdz4`, required — 3 milestones, $0 upfront, $62.50/h Vietnam-COL rate)
1. **Milestone 1 — EIP-712 & WebAuthn Varsig Codec Specification + Reference Verifier (Weeks 1–5)**
   - **Funding**: `10000` USDC (`160h × $62.50/h`)
   - **Deliverables**: Finalised EIP-712 (`0x3401e7011b8503`) and WebAuthn ES256 (`0x34018024128104`) varsig multicodec specification, canonical `UCANDelegation` and `UCANInvocation` typed-data schemas for FEVM mainnet (`314`) and calibnet (`314159`), deterministic Web-Standard reference encoder/verifier, and static CI auditor (`FU-01..FU-16` + SARIF 2.1.0).
   - **Verification Criteria**: Public MIT GitHub release tag `v1.1.0`, reproducible `npm test` passing 100% of EIP-712 and WebAuthn unit/edge tests (including MetaMask-compatible EIP-712 digest parity against `viem`/`alloy`), and live MCP endpoint verification.
2. **Milestone 2 — Finalised UCAN Receipt Spec + Cross-Language JS/Rust/Go Interop Vector Suite (Weeks 6–11)**
   - **Funding**: `10000` USDC (`160h × $62.50/h`)
   - **Deliverables**: Finalised `UCAN Receipt` specification (`ran` CID binding, issuer continuity, `out.ok`/`out.error` union, cumulative USDFC spend accounting, revocation & nonce replay rules) plus >=40 canonical JSON interop test vectors covering valid chains, expiry, attenuation violations, revocations, and EIP-712/WebAuthn edge cases with automated CI adapter harnesses for JS, Rust (`rs-ucan`), and Go (`go-ucan`).
   - **Verification Criteria**: Public GitHub release tag `v1.2.0` with green cross-language CI logs showing 40/40 deterministic pass/reject parity across JS, Rust, and Go test runners.
3. **Milestone 3 — Filecoin Pay USDFC AI-Agent Reference Flow, Core Spec PRs & v1.0 Stable Release (Weeks 12–16)**
   - **Funding**: `10000` USDC (`160h × $62.50/h`)
   - **Deliverables**: End-to-end off-chain AI-agent Filecoin Pay USDFC reference flow (wallet owner delegates bounded 7-day USDFC rail capability -> AI agent invokes -> receiving service validates chain off-chain -> emits signed UCAN Receipt with cumulative budget ledger), editorial and technical refinement PRs submitted to core UCAN spec repositories, developer integration guide for Filecoin Onchain Cloud / Synapse SDK teams, and final v1.3.0 / spec v1.0 release.
   - **Verification Criteria**: Reproducible end-to-end demo script & live MCP verification trace, public spec PR links, and final closeout report.

---

## 3. Team

### 3.1 Core Team (`field_1794992007364_06c9i7q`, required)
- **Nguyen Quang Huy** — Protocol & Cryptographic Tooling Engineer (Solo Lead, **100% FTE** for 16 weeks, based in Vietnam).
- **Relevant Shipped Work**:
  - Live FilUCAN-MCP v1.0.0 prototype (pure Web-Standard Keccak-256 / SHA-256, LEB128 varsig codec, 10-invariant UCAN lattice verifier, UCAN Receipt engine, 18 interop vectors, 16 static audit rules + SARIF 2.1.0, live Cloudflare Pages MCP server): `https://github.com/duongynhi000006-tech/filucan-mcp` and `https://filucan-mcp.pages.dev`
  - Public open-source static verification, MCP tooling, and security specification portfolio: `https://github.com/duongynhi000006-tech`
- Ready for standard KYC verification and milestone-based invoicing upon approval.

### 3.2 Prior Funding (`field_1794992007364_8b5zl74`, required)
`No prior funding received from Protocol Labs or Filecoin ProPGF (any batch, Pods, or RetroPGF).`

---

## 4. Impact

### Impacted Teams and Users (`field_1794992007364_79wt91h`)
- **Filecoin Onchain Cloud (FOC) & Filecoin Pay / USDFC Developers**: Can adopt human-readable EIP-712 / WebAuthn capability delegation so users safely authorize AI agents to pay for warm storage and retrieval rails without handing over private keys or unlimited USDFC approvals.
- **UCAN Ecosystem Maintainers (Storacha / JS / Rust `rs-ucan` / Go `go-ucan`)**: Gain a single canonical >=40-vector cross-language interop suite and finalised `UCAN Receipt` schema preventing subtle encoding and attenuation drift across implementations.
- **Autonomous AI-Agent & Synapse SDK Builders**: Can plug directly into the MIT CLI / MCP server (`filucan-mcp`) to pre-audit delegation configs (SARIF 2.1.0 in CI) and verify off-chain execution receipts before settlement.

### Network Objectives (`field_1794992165409_45xxflv`, required checkbox)
- `[x] Paid onchain deals `
- `[x] Flagship client adoption`
- `[x] Network security and resilience`

---

## 5. Other

### Anything else? (`field_1794992165409_a7f80e0`)
- **1-Page Executive Proposal PDF**: `https://filucan-mcp.pages.dev/FilUCAN_Filecoin_RFP3_1Page_Proposal.pdf`
- **Modular Phase-1 Option ($15,000 USDC / 8 Weeks / 240h @ $62.50/h)**: If the committee prefers a staged pilot before committing the full $30,000 USDC scope, we are happy to execute Phase-1 ($15,000 USDC across 2 milestones of $7,500 each) delivering the finalised EIP-712 & WebAuthn varsig codec spec, 24 cross-language JS/Rust/Go interop vectors, and the off-chain Filecoin Pay USDFC AI-agent reference flow.
- **Honest Provenance Note**: Every verification result currently exposed in our v1.0.0 prototype and 18-vector suite represents deterministic offline cryptographic unit fixtures — no live mainnet transactions or external audits are claimed.
