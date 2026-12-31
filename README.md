# FilUCAN-MCP v1.0.0

**Deterministic EIP-712 & WebAuthn `varsig` Codec, 10-Invariant UCAN Capability-Attenuation Lattice Verifier, UCAN Receipt Spec Engine & Filecoin Pay USDFC AI-Agent Delegation Auditor.**

Built for **Filecoin Public Goods Funding (ProPGF) — R&D RFP 3: Bridging UCAN to Mainstream Web3, On-Chain Execution and AI Agents** (`https://www.filpgf.io/rnd/#rfp-3`).

- **Live MCP & Demo Endpoint**: `https://filucan-mcp.pages.dev` (`POST /mcp`, `GET /health`, `GET /.well-known/mcp/server-card.json`)
- **1-Page Executive Proposal PDF**: `https://filucan-mcp.pages.dev/FilUCAN_Filecoin_RFP3_1Page_Proposal.pdf`
- **License**: MIT (`Copyright (c) 2027 Nguyen Quang Huy`)
- **Dependencies**: `0` external runtime dependencies (`100%` pure Web-Standard JavaScript for Cloudflare Pages Workers & Node.js `>=20`, zero `node:` imports or `Buffer` usage in edge/engine code).

## What FilUCAN-MCP Implements

1. **Pure-JS Cryptographic Primitives (`lib/filucan_engine.mjs`)**:
   - Exact Ethereum/FEVM **Keccak-256** (`0x01` domain padding, 24-round Keccak-f[1600]) verified against canonical EIP-712 domain and digest test vectors.
   - Exact FIPS 180-4 **SHA-256** used for WebAuthn `rpIdHash`, `clientDataJSON.challenge` binding, and deterministic `ucan-cid-v1:<sha256>` content identifiers.
   - Canonical minimal unsigned **LEB128 multicodec `varsig`** encoder/decoder:
     - `eip712-secp256k1` -> `0x3401e7011b8503` (FEVM Mainnet `314` & Calibnet `314159` domain separation)
     - `webauthn-es256` -> `0x34018024128104` (enforces `authenticatorData >= 37B`, `UP+UV` flags `0x05`, `rpIdHash`, allowed origins, and `challenge` CID binding)
2. **10-Invariant UCAN Capability-Attenuation Lattice & Chain Verifier (`verifyUcanChain`)**:
   - Principal continuity (`parent.aud === child.iss`), finite temporal monotonicity (`child.nbf >= parent.nbf`, `child.exp <= parent.exp`), resource URI containment, slash-delimited ability narrowing (`filecoin/pay/spend <= filecoin/pay/*`), monotonic USDFC/call/rail/payee caveats, nonce replay rejection, and revocation CID checks.
3. **Finalised UCAN Receipt Verifier & Filecoin Pay USDFC Reference Flow (`verifyUcanReceipt`, `buildDemoFilecoinPayAgentFlow`)**:
   - Verifies `receipt.ran === invocationCid`, `receipt.iss === invocation.aud`, exclusive `ok`/`error` discriminated union, invocation timestamp window, and cumulative USDFC spend against delegated limits — **100% off-chain** (no on-chain Solidity verifier or on-chain UCAN storage).
4. **18 Cross-Language Interop Vectors (`specs/ucan_interop_test_vectors_v1.json`) & 16 Static Rules (`FU-01..FU-16`)**:
   - Machine-readable JSON test vectors (`TV-01..TV-18`) portable across JS, Rust (`rs-ucan`), and Go (`go-ucan`), plus 16 deterministic static UCAN/varsig/receipt audit rules with string-aware `//`, `/* */`, and `#` comment stripping and OASIS **SARIF 2.1.0** export.

## Quick Start

```bash
# Run full engine, Workers-isolation (Buffer=undefined), CLI, spec & PDF test suites
npm test

# Run integrity & static security verification
npm run verify

# CLI commands
node bin/filucan-mcp.mjs varsig delegation
node bin/filucan-mcp.mjs verify-chain
node bin/filucan-mcp.mjs vectors
node bin/filucan-mcp.mjs analyze docs/filpgf_1505_portal_payload.json
```

## Live MCP Tools (`POST /mcp`)

| Tool | Description |
| :--- | :--- |
| `analyze_ucan_spec` | Audits UCAN/varsig/receipt configs against `FU-01..FU-16` with comment stripping |
| `encode_eip712_varsig` | Computes EIP-712 `domainSeparator`, `structHash`, `0x1901` digest, CID & LEB128 `varsig` |
| `verify_ucan_chain` | Verifies multi-hop UCAN delegation chains, AI-agent invocations & Filecoin Pay receipts |
| `export_interop_vectors` | Executes the 18 cross-language interop vectors + 12 static unit fixtures |
| `generate_sarif_report` | Emits OASIS SARIF 2.1.0 JSON for CI pipelines |

## Provenance Notice

All built-in vectors, Filecoin Pay USDFC delegation chains, and receipt traces shipped in v1.0.0 are **deterministic offline cryptographic unit fixtures** designed for cross-language specification verification — not live mainnet Filecoin transactions or third-party security audits.
