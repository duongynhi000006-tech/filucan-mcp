# FilUCAN Specification Draft v1.0.0: EIP-712 & WebAuthn Varsig Codec + UCAN Receipt

**Scope Alignment**: Filecoin Public Goods Funding (ProPGF) R&D **RFP 3: Bridging UCAN to Mainstream Web3, On-Chain Execution and AI Agents**.
**Explicit Off-Chain Boundary**: All UCAN delegations, invocations, and receipts are verified **off-chain** by receiving services. No Solidity on-chain UCAN verifier contract or on-chain UCAN storage is proposed or required.

## 1. Canonical Unsigned LEB128 Varsig Multicodec Header

Every signed UCAN envelope carries a canonical unsigned LEB128 varint `varsig` prefix (non-minimal overlong encodings MUST be rejected):

| Profile | Prefix | Version | Signature Codec | Hash Codec | Payload Encoding | Canonical Hex |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `eip712-secp256k1` | `0x34` | `0x01` | `0xe7` (`secp256k1-pub`) | `0x1b` (`keccak-256`) | `0x0185` (`eip712-typed-data`) | `0x3401e7011b8503` |
| `webauthn-es256` | `0x34` | `0x01` | `0x1200` (`p256-pub`) | `0x12` (`sha2-256`) | `0x0201` (`webauthn-assertion-v1`) | `0x34018024128104` |

## 2. EIP-712 Typed-Data Schemas for Wallet Readability

### Domain Separator (`EIP712Domain`)
```text
EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)
```
- Filecoin Mainnet (`chainId = 314`) and Calibration Testnet (`chainId = 314159`) produce distinct `domainSeparator` digests, eliminating cross-network replay.

### Delegation Struct (`UCANDelegation`)
```text
UCANDelegation(string iss,string aud,string resource,string ability,uint256 maxUsdfcMicro,uint256 railId,uint256 maxCalls,uint256 nbf,uint256 exp,string nonce)
```

### Invocation Struct (`UCANInvocation`)
```text
UCANInvocation(string iss,string aud,string resource,string ability,uint256 amountUsdfcMicro,uint256 railId,string payee,uint256 nbf,uint256 exp,string nonce,bytes32 proofCidHash)
```

Final EIP-712 signing digest: `keccak256(0x19 || 0x01 || domainSeparator || structHash)`.

## 3. WebAuthn ES256 (`webauthn-es256`) Assertion Verification

1. Decode `varsigHex` and assert profile === `webauthn-es256`.
2. Parse `authenticatorData` (`>= 37` bytes):
   - Bytes `[0..31]` MUST equal `sha256(expectedRpId)`.
   - Byte `[32]` (`flags`) MUST set `UP (0x01)` AND `UV (0x04)` when user verification is required.
   - Bytes `[33..36]` encode big-endian `signCount`.
3. Parse `clientDataJSON`:
   - `type` MUST equal `"webauthn.get"`.
   - `origin` MUST match service `allowedOrigins`.
   - `challenge` MUST equal `base64url(sha256(signingDigestOrCid))`.

## 4. Capability Attenuation Lattice Invariants

For every delegation link `parent -> child` and final `leaf -> invocation`:
1. **Principal Continuity**: `parent.aud === child.iss`; `leaf.aud === invocation.iss`; `invocation.aud === expectedServiceAud`.
2. **Temporal Monotonicity**: `child.nbf >= parent.nbf`, `child.exp <= parent.exp`, finite `exp > nbf`, active at `nowUnix`.
3. **Resource Containment**: `child.with` MUST equal or fall under `parent.with` wildcard prefix.
4. **Action Monotonicity**: `child.can` MUST equal or narrow `parent.can` slash hierarchy (`filecoin/pay/spend <= filecoin/pay/* <= *`).
5. **Caveat Monotonicity**: `child.maxUsdfc <= parent.maxUsdfc`, `child.maxCalls <= parent.maxCalls`, identical `railId`/`chainId`, subset `allowedPayees`.
6. **Replay & Revocation**: Unique nonces (`>= 12` chars) checked against `seenNonces`; all delegation and invocation CIDs checked against signed revocation lists.

## 5. Finalised UCAN Receipt Schema

```json
{
  "ran": "ucan-cid-v1:<sha256-of-canonical-invocation>",
  "iss": "did:web:pay.filecoin.cloud",
  "ts": 1798765205,
  "varsigHex": "0x3401e7011b8503",
  "out": {
    "ok": {
      "railId": 42,
      "settledUsdfc": 12.5,
      "settlementRef": "offchain-filecoin-pay-unit-fixture-001"
    }
  }
}
```
- `receipt.ran` MUST exactly equal the canonical invocation CID.
- `receipt.iss` MUST equal `invocation.aud`.
- `receipt.ts` MUST lie within `[invocation.nbf, invocation.exp]`.
- `receipt.out` MUST be an exclusive discriminated union (`ok` XOR `error`).
- Cumulative settled USDFC across receipts under a delegation MUST NOT exceed `delegatedMaxUsdfc`.
