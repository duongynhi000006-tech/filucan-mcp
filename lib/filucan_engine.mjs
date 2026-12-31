// SPDX-License-Identifier: MIT
// Pure Web-Standard cryptographic & formal UCAN verification engine (zero Node builtins, pure Uint8Array/DataView).

export const ENGINE_VERSION = "1.0.0";
export const ECOSYSTEM_ID = "filecoin-propgf-rfp3";
export const MAX_SOURCE_BYTES = 65536;
export const MAX_CHAIN_DEPTH = 8;

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: false });

export function utf8ToBytes(str) {
  return UTF8_ENCODER.encode(String(str ?? ""));
}

export function utf8ByteLength(str) {
  return UTF8_ENCODER.encode(String(str ?? "")).length;
}

export function bytesToHex(bytes, prefix = "0x") {
  let out = prefix;
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string") {
    throw new Error("HEX_TYPE_ERROR");
  }
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error("HEX_MALFORMED");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const arr of arrays) total += arr.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.length;
  }
  return out;
}

const B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

export function bytesToBase64Url(bytes) {
  let out = "";
  let i = 0;
  while (i < bytes.length) {
    const b0 = bytes[i++];
    const has1 = i < bytes.length;
    const b1 = has1 ? bytes[i++] : 0;
    const has2 = i < bytes.length;
    const b2 = has2 ? bytes[i++] : 0;
    const n = (b0 << 16) | (b1 << 8) | b2;
    out += B64URL_ALPHABET[(n >>> 18) & 63];
    out += B64URL_ALPHABET[(n >>> 12) & 63];
    if (has1) out += B64URL_ALPHABET[(n >>> 6) & 63];
    if (has2) out += B64URL_ALPHABET[n & 63];
  }
  return out;
}

// ============================================================================
// 1. Pure-JS FIPS-202 / Ethereum Keccak-256 (0x01 padding, 24-round Keccak-f)
// ============================================================================

const MASK64 = 0xffffffffffffffffn;
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n
];
const KECCAK_ROTC = [
  1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
  27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
];
const KECCAK_PILN = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
  15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
];

function rotl64(x, s) {
  const n = BigInt(s);
  return ((x << n) | (x >> (64n - n))) & MASK64;
}

function keccakF1600(st) {
  const bc = new Array(5);
  for (let round = 0; round < 24; round++) {
    // Theta
    for (let i = 0; i < 5; i++) {
      bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    }
    for (let i = 0; i < 5; i++) {
      const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
      for (let j = 0; j < 25; j += 5) {
        st[j + i] = (st[j + i] ^ t) & MASK64;
      }
    }
    // Rho and Pi
    let t = st[1];
    for (let i = 0; i < 24; i++) {
      const j = KECCAK_PILN[i];
      bc[0] = st[j];
      st[j] = rotl64(t, KECCAK_ROTC[i]);
      t = bc[0];
    }
    // Chi
    for (let j = 0; j < 25; j += 5) {
      for (let i = 0; i < 5; i++) bc[i] = st[j + i];
      for (let i = 0; i < 5; i++) {
        st[j + i] = (bc[i] ^ ((~bc[(i + 1) % 5] & MASK64) & bc[(i + 2) % 5])) & MASK64;
      }
    }
    // Iota
    st[0] = (st[0] ^ KECCAK_RC[round]) & MASK64;
  }
}

export function keccak256Bytes(input) {
  const data = typeof input === "string" ? utf8ToBytes(input) : input;
  const rate = 136; // 1088 bits for Keccak-256
  const state = new Array(25).fill(0n);
  let offset = 0;

  while (data.length - offset >= rate) {
    for (let i = 0; i < rate / 8; i++) {
      let lane = 0n;
      for (let b = 0; b < 8; b++) {
        lane |= BigInt(data[offset + i * 8 + b]) << BigInt(8 * b);
      }
      state[i] ^= lane;
    }
    keccakF1600(state);
    offset += rate;
  }

  const block = new Uint8Array(rate);
  const rem = data.length - offset;
  block.set(data.subarray(offset), 0);
  block[rem] ^= 0x01; // Original Keccak domain separation (Ethereum EIP-712)
  block[rate - 1] ^= 0x80;

  for (let i = 0; i < rate / 8; i++) {
    let lane = 0n;
    for (let b = 0; b < 8; b++) {
      lane |= BigInt(block[i * 8 + b]) << BigInt(8 * b);
    }
    state[i] ^= lane;
  }
  keccakF1600(state);

  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    let lane = state[i];
    for (let b = 0; b < 8; b++) {
      out[i * 8 + b] = Number((lane >> BigInt(8 * b)) & 0xffn);
    }
  }
  return out;
}

export function keccak256Hex(input) {
  return bytesToHex(keccak256Bytes(input), "0x");
}

// ============================================================================
// 2. Pure-JS FIPS 180-4 SHA-256 (WebAuthn rpIdHash, challenge, UCAN CIDs)
// ============================================================================

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

function rotr32(x, n) {
  return (x >>> n) | (x << (32 - n));
}

export function sha256Bytes(input) {
  const data = typeof input === "string" ? utf8ToBytes(input) : input;
  const bitLen = BigInt(data.length) * 8n;
  const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(data, 0);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Number((bitLen >> 32n) & 0xffffffffn), false);
  view.setUint32(paddedLen - 4, Number(bitLen & 0xffffffffn), false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, h0, false); ov.setUint32(4, h1, false);
  ov.setUint32(8, h2, false); ov.setUint32(12, h3, false);
  ov.setUint32(16, h4, false); ov.setUint32(20, h5, false);
  ov.setUint32(24, h6, false); ov.setUint32(28, h7, false);
  return out;
}

export function sha256Hex(input) {
  return bytesToHex(sha256Bytes(input), "");
}

// ============================================================================
// 3. Multicodec Unsigned LEB128 Varsig Codec (EIP-712 & WebAuthn ES256)
// ============================================================================

export const VARSIG_CODES = Object.freeze({
  VARSIG_PREFIX: 0x34,
  VARSIG_VERSION_1: 0x01,
  SIG_SECP256K1: 0xe7,
  SIG_P256_ES256: 0x1200,
  HASH_KECCAK_256: 0x1b,
  HASH_SHA2_256: 0x12,
  ENC_EIP712_TYPED_DATA: 0x0185,
  ENC_WEBAUTHN_ASSERTION_V1: 0x0201
});

export function encodeUvarint(value) {
  if (!Number.isInteger(value) || value < 0 || value > 0x7fffffff) {
    throw new Error("UVARINT_RANGE_ERROR");
  }
  const out = [];
  let v = value;
  while (v >= 0x80) {
    out.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  out.push(v);
  return new Uint8Array(out);
}

export function decodeUvarint(bytes, offset = 0) {
  let value = 0;
  let shift = 0;
  let idx = offset;
  while (idx < bytes.length) {
    const b = bytes[idx++];
    value |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) {
      // Reject non-minimal overlong encodings
      if (idx - offset > 1 && b === 0) {
        throw new Error("UVARINT_NON_MINIMAL");
      }
      return { value, nextOffset: idx };
    }
    shift += 7;
    if (shift > 28) throw new Error("UVARINT_OVERFLOW");
  }
  throw new Error("UVARINT_TRUNCATED");
}

export function encodeVarsigHeader(profile = "eip712-secp256k1") {
  let parts;
  if (profile === "eip712-secp256k1") {
    parts = [
      VARSIG_CODES.VARSIG_PREFIX,
      VARSIG_CODES.VARSIG_VERSION_1,
      VARSIG_CODES.SIG_SECP256K1,
      VARSIG_CODES.HASH_KECCAK_256,
      VARSIG_CODES.ENC_EIP712_TYPED_DATA
    ];
  } else if (profile === "webauthn-es256") {
    parts = [
      VARSIG_CODES.VARSIG_PREFIX,
      VARSIG_CODES.VARSIG_VERSION_1,
      VARSIG_CODES.SIG_P256_ES256,
      VARSIG_CODES.HASH_SHA2_256,
      VARSIG_CODES.ENC_WEBAUTHN_ASSERTION_V1
    ];
  } else {
    throw new Error(`UNSUPPORTED_VARSIG_PROFILE:${profile}`);
  }
  const bytes = concatBytes(...parts.map(encodeUvarint));
  return {
    profile,
    codes: parts,
    hex: bytesToHex(bytes, "0x"),
    byteLength: bytes.length
  };
}

export function decodeVarsigHeader(varsigHex) {
  let bytes;
  try {
    bytes = hexToBytes(varsigHex);
  } catch (err) {
    return { valid: false, error: err.message };
  }
  const codes = [];
  let offset = 0;
  try {
    while (offset < bytes.length && codes.length < 5) {
      const { value, nextOffset } = decodeUvarint(bytes, offset);
      codes.push(value);
      offset = nextOffset;
    }
  } catch (err) {
    return { valid: false, error: err.message };
  }
  if (codes.length !== 5 || offset !== bytes.length) {
    return { valid: false, error: "VARSIG_INVALID_ARITY_OR_TRAILING_BYTES", codes };
  }
  const [prefix, version, sigCodec, hashCodec, payloadEncoding] = codes;
  if (prefix !== VARSIG_CODES.VARSIG_PREFIX) {
    return { valid: false, error: "VARSIG_PREFIX_MISMATCH", codes };
  }
  if (version !== VARSIG_CODES.VARSIG_VERSION_1) {
    return { valid: false, error: "VARSIG_UNSUPPORTED_VERSION", codes };
  }
  let profile = null;
  if (
    sigCodec === VARSIG_CODES.SIG_SECP256K1 &&
    hashCodec === VARSIG_CODES.HASH_KECCAK_256 &&
    payloadEncoding === VARSIG_CODES.ENC_EIP712_TYPED_DATA
  ) {
    profile = "eip712-secp256k1";
  } else if (
    sigCodec === VARSIG_CODES.SIG_P256_ES256 &&
    hashCodec === VARSIG_CODES.HASH_SHA2_256 &&
    payloadEncoding === VARSIG_CODES.ENC_WEBAUTHN_ASSERTION_V1
  ) {
    profile = "webauthn-es256";
  } else {
    return { valid: false, error: "VARSIG_UNSUPPORTED_CODEC_TUPLE", codes };
  }
  return {
    valid: true,
    profile,
    prefix,
    version,
    sigCodec,
    hashCodec,
    payloadEncoding,
    hex: bytesToHex(bytes, "0x")
  };
}

// ============================================================================
// 4. Canonical EIP-712 Typed-Data Encoder & Digest (UCANDelegation / Invocation)
// ============================================================================

export const EIP712_DOMAIN_TYPE = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";
export const UCAN_DELEGATION_TYPE = "UCANDelegation(string iss,string aud,string resource,string ability,uint256 maxUsdfcMicro,uint256 railId,uint256 maxCalls,uint256 nbf,uint256 exp,string nonce)";
export const UCAN_INVOCATION_TYPE = "UCANInvocation(string iss,string aud,string resource,string ability,uint256 amountUsdfcMicro,uint256 railId,string payee,uint256 nbf,uint256 exp,string nonce,bytes32 proofCidHash)";

function abiUint256(val) {
  let n;
  try {
    n = BigInt(val);
  } catch {
    throw new Error(`UINT256_INVALID:${val}`);
  }
  if (n < 0n || n >= (1n << 256n)) {
    throw new Error(`UINT256_RANGE:${val}`);
  }
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

function abiAddress(addr) {
  if (typeof addr !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(addr)) {
    throw new Error(`ADDRESS_INVALID:${addr}`);
  }
  const raw = hexToBytes(addr);
  const out = new Uint8Array(32);
  out.set(raw, 12);
  return out;
}

function abiBytes32(hex) {
  if (typeof hex !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(hex)) {
    throw new Error(`BYTES32_INVALID:${hex}`);
  }
  return hexToBytes(hex);
}

function abiStringHash(str) {
  return keccak256Bytes(String(str ?? ""));
}

export function hashEip712Domain(domain) {
  const name = String(domain?.name ?? "FilUCAN-Pay");
  const version = String(domain?.version ?? "1");
  const chainId = domain?.chainId;
  const verifyingContract = domain?.verifyingContract;
  if (!Number.isInteger(Number(chainId)) || Number(chainId) <= 0) {
    throw new Error("DOMAIN_CHAIN_ID_REQUIRED");
  }
  const typeHash = keccak256Bytes(EIP712_DOMAIN_TYPE);
  const encoded = concatBytes(
    typeHash,
    abiStringHash(name),
    abiStringHash(version),
    abiUint256(chainId),
    abiAddress(verifyingContract)
  );
  return {
    typeHash: bytesToHex(typeHash),
    domainSeparator: bytesToHex(keccak256Bytes(encoded)),
    domain: { name, version, chainId: Number(chainId), verifyingContract }
  };
}

export function encodeEip712VarsigEnvelope(input = {}) {
  const kind = input.kind === "invocation" ? "invocation" : "delegation";
  const domainInput = {
    name: input.domain?.name ?? "FilUCAN-Pay",
    version: input.domain?.version ?? "1",
    chainId: input.domain?.chainId ?? 314,
    verifyingContract: input.domain?.verifyingContract ?? "0x0000000000000000000000000000000000000314"
  };
  const domainInfo = hashEip712Domain(domainInput);
  const msg = input.message ?? {};
  const varsig = encodeVarsigHeader("eip712-secp256k1");

  let structType;
  let structTypeHash;
  let structEncoded;
  let normalizedMessage;

  if (kind === "delegation") {
    structType = UCAN_DELEGATION_TYPE;
    structTypeHash = keccak256Bytes(structType);
    normalizedMessage = {
      iss: String(msg.iss ?? "did:pkh:eip155:314:0x1111111111111111111111111111111111111111"),
      aud: String(msg.aud ?? "did:key:z6MkiFilAgentDemo00000000000000000000000000001"),
      resource: String(msg.resource ?? "filecoin:pay:rail/42"),
      ability: String(msg.ability ?? "filecoin/pay/spend"),
      maxUsdfcMicro: Number(msg.maxUsdfcMicro ?? 50_000_000),
      railId: Number(msg.railId ?? 42),
      maxCalls: Number(msg.maxCalls ?? 10),
      nbf: Number(msg.nbf ?? 1798761600),
      exp: Number(msg.exp ?? 1799366400),
      nonce: String(msg.nonce ?? "filucan-nonce-20270101-a1b2c3")
    };
    structEncoded = concatBytes(
      structTypeHash,
      abiStringHash(normalizedMessage.iss),
      abiStringHash(normalizedMessage.aud),
      abiStringHash(normalizedMessage.resource),
      abiStringHash(normalizedMessage.ability),
      abiUint256(normalizedMessage.maxUsdfcMicro),
      abiUint256(normalizedMessage.railId),
      abiUint256(normalizedMessage.maxCalls),
      abiUint256(normalizedMessage.nbf),
      abiUint256(normalizedMessage.exp),
      abiStringHash(normalizedMessage.nonce)
    );
  } else {
    structType = UCAN_INVOCATION_TYPE;
    structTypeHash = keccak256Bytes(structType);
    const proofCidHash = msg.proofCidHash ?? keccak256Hex("demo-delegation-proof-cid");
    normalizedMessage = {
      iss: String(msg.iss ?? "did:key:z6MkiFilAgentDemo00000000000000000000000000001"),
      aud: String(msg.aud ?? "did:web:pay.filecoin.cloud"),
      resource: String(msg.resource ?? "filecoin:pay:rail/42"),
      ability: String(msg.ability ?? "filecoin/pay/spend"),
      amountUsdfcMicro: Number(msg.amountUsdfcMicro ?? 12_500_000),
      railId: Number(msg.railId ?? 42),
      payee: String(msg.payee ?? "0x2222222222222222222222222222222222222222"),
      nbf: Number(msg.nbf ?? 1798761660),
      exp: Number(msg.exp ?? 1798848000),
      nonce: String(msg.nonce ?? "filucan-inv-20270101-d4e5f6"),
      proofCidHash
    };
    structEncoded = concatBytes(
      structTypeHash,
      abiStringHash(normalizedMessage.iss),
      abiStringHash(normalizedMessage.aud),
      abiStringHash(normalizedMessage.resource),
      abiStringHash(normalizedMessage.ability),
      abiUint256(normalizedMessage.amountUsdfcMicro),
      abiUint256(normalizedMessage.railId),
      abiStringHash(normalizedMessage.payee),
      abiUint256(normalizedMessage.nbf),
      abiUint256(normalizedMessage.exp),
      abiStringHash(normalizedMessage.nonce),
      abiBytes32(normalizedMessage.proofCidHash)
    );
  }

  const structHashBytes = keccak256Bytes(structEncoded);
  const digestPrefix = new Uint8Array([0x19, 0x01]);
  const signingDigestBytes = keccak256Bytes(
    concatBytes(digestPrefix, hexToBytes(domainInfo.domainSeparator), structHashBytes)
  );
  const deterministicCid = `ucan-cid-v1:${sha256Hex(concatBytes(hexToBytes(varsig.hex), signingDigestBytes))}`;

  return {
    kind,
    varsig,
    domain: domainInfo.domain,
    domainTypeHash: domainInfo.typeHash,
    domainSeparator: domainInfo.domainSeparator,
    structType,
    structTypeHash: bytesToHex(structTypeHash),
    structHash: bytesToHex(structHashBytes),
    signingDigest: bytesToHex(signingDigestBytes),
    deterministicCid,
    message: normalizedMessage
  };
}

// ============================================================================
// 5. WebAuthn ES256 Varsig Assertion Structural & Challenge Binding Verifier
// ============================================================================

export function buildWebAuthnChallenge(payloadDigestHex) {
  return bytesToBase64Url(sha256Bytes(String(payloadDigestHex)));
}

export function buildSyntheticAuthenticatorData(rpId, flags = 0x05, signCount = 1) {
  const rpIdHash = sha256Bytes(rpId);
  const out = new Uint8Array(37);
  out.set(rpIdHash, 0);
  out[32] = flags & 0xff;
  const dv = new DataView(out.buffer);
  dv.setUint32(33, signCount >>> 0, false);
  return bytesToHex(out, "0x");
}

export function verifyWebAuthnVarsigAssertion(assertion = {}) {
  const reasons = [];
  const varsigDecoded = decodeVarsigHeader(assertion.varsigHex ?? "");
  if (!varsigDecoded.valid || varsigDecoded.profile !== "webauthn-es256") {
    reasons.push(`VARSIG_NOT_WEBAUTHN:${varsigDecoded.error || varsigDecoded.profile}`);
  }

  let authData;
  try {
    authData = hexToBytes(assertion.authenticatorDataHex ?? "");
  } catch (err) {
    reasons.push(`AUTHDATA_HEX_INVALID:${err.message}`);
    authData = null;
  }

  let flags = null;
  let userPresent = false;
  let userVerified = false;
  let signCount = null;
  let rpIdHashMatch = false;

  if (authData) {
    if (authData.length < 37) {
      reasons.push(`AUTHDATA_TOO_SHORT:${authData.length}`);
    } else {
      const actualRpHash = bytesToHex(authData.subarray(0, 32), "");
      const expectedRpHash = sha256Hex(String(assertion.expectedRpId ?? ""));
      rpIdHashMatch = actualRpHash === expectedRpHash;
      if (!rpIdHashMatch) {
        reasons.push("WEBAUTHN_RPID_HASH_MISMATCH");
      }
      flags = authData[32];
      userPresent = (flags & 0x01) !== 0;
      userVerified = (flags & 0x04) !== 0;
      const requireUv = assertion.requireUv !== false;
      if (!userPresent) reasons.push("WEBAUTHN_UP_FLAG_MISSING");
      if (requireUv && !userVerified) reasons.push("WEBAUTHN_UV_FLAG_MISSING");
      const dv = new DataView(authData.buffer, authData.byteOffset, authData.byteLength);
      signCount = dv.getUint32(33, false);
    }
  }

  let clientData = null;
  try {
    clientData = typeof assertion.clientDataJSON === "string"
      ? JSON.parse(assertion.clientDataJSON)
      : assertion.clientDataJSON;
  } catch {
    reasons.push("WEBAUTHN_CLIENTDATA_PARSE_ERROR");
  }

  let challengeMatch = false;
  if (clientData && typeof clientData === "object") {
    if (clientData.type !== "webauthn.get") {
      reasons.push(`WEBAUTHN_TYPE_INVALID:${clientData.type}`);
    }
    const allowedOrigins = Array.isArray(assertion.allowedOrigins) ? assertion.allowedOrigins : [];
    if (allowedOrigins.length > 0 && !allowedOrigins.includes(clientData.origin)) {
      reasons.push(`WEBAUTHN_ORIGIN_REJECTED:${clientData.origin}`);
    }
    const expectedChallenge = buildWebAuthnChallenge(assertion.expectedChallengeInput ?? "");
    challengeMatch = clientData.challenge === expectedChallenge;
    if (!challengeMatch) {
      reasons.push("WEBAUTHN_CHALLENGE_MISMATCH");
    }
  }

  return {
    valid: reasons.length === 0,
    profile: varsigDecoded.profile ?? null,
    userPresent,
    userVerified,
    signCount,
    rpIdHashMatch,
    challengeMatch,
    reasons
  };
}

// ============================================================================
// 6. UCAN Capability Attenuation Lattice, Chain Verifier & UCAN Receipt Engine
// ============================================================================

export function isResourceAttenuated(parentRes, childRes) {
  if (typeof parentRes !== "string" || typeof childRes !== "string" || !parentRes || !childRes) {
    return false;
  }
  if (parentRes === "*") return true;
  if (parentRes === childRes) return true;
  if (parentRes.endsWith("*")) {
    const prefix = parentRes.slice(0, -1);
    return childRes.startsWith(prefix);
  }
  return false;
}

export function isAbilityAttenuated(parentCan, childCan) {
  if (typeof parentCan !== "string" || typeof childCan !== "string" || !parentCan || !childCan) {
    return false;
  }
  if (parentCan === "*") return true;
  if (parentCan === childCan) return true;
  if (parentCan.endsWith("/*")) {
    const prefix = parentCan.slice(0, -1); // keeps trailing '/'
    return childCan.startsWith(prefix) && childCan.length > prefix.length;
  }
  return false;
}

function canonicalStringify(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalStringify).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(",")}}`;
}

export function computeDeterministicUcanCid(obj) {
  return `ucan-cid-v1:${sha256Hex(canonicalStringify(obj))}`;
}

export function verifyUcanChain(input = {}) {
  const delegations = Array.isArray(input.delegations) ? input.delegations : [];
  const invocation = input.invocation ?? null;
  const nowUnix = Number.isFinite(input.nowUnix) ? input.nowUnix : 1798765200;
  const revocations = new Set(Array.isArray(input.revocations) ? input.revocations : []);
  const seenNonces = new Set(Array.isArray(input.seenNonces) ? input.seenNonces : []);
  const expectedServiceAud = input.expectedServiceAud ?? null;

  const violations = [];
  const computedCids = [];

  if (delegations.length === 0) {
    violations.push("CHAIN_EMPTY_DELEGATIONS");
  }
  if (delegations.length > MAX_CHAIN_DEPTH) {
    violations.push(`CHAIN_MAX_DEPTH_EXCEEDED:${delegations.length}>${MAX_CHAIN_DEPTH}`);
  }
  if (!invocation || typeof invocation !== "object") {
    violations.push("INVOCATION_MISSING");
  }

  let effectiveCap = null;

  for (let i = 0; i < delegations.length; i++) {
    const d = delegations[i];
    const cid = d.cid || computeDeterministicUcanCid({
      iss: d.iss, aud: d.aud, cap: d.cap, nbf: d.nbf, exp: d.exp, nonce: d.nonce, varsigHex: d.varsigHex
    });
    computedCids.push({ index: i, role: "delegation", cid });

    if (revocations.has(cid)) {
      violations.push(`DELEGATION_REVOKED:idx=${i}:${cid}`);
    }
    const vs = decodeVarsigHeader(d.varsigHex ?? "");
    if (!vs.valid) {
      violations.push(`DELEGATION_INVALID_VARSIG:idx=${i}:${vs.error}`);
    }
    if (d.webauthnAssertion) {
      const wa = verifyWebAuthnVarsigAssertion(d.webauthnAssertion);
      if (!wa.valid) {
        violations.push(`DELEGATION_WEBAUTHN_FAILED:idx=${i}:${wa.reasons.join(",")}`);
      }
    }
    if (!Number.isFinite(d.nbf) || !Number.isFinite(d.exp) || d.exp <= d.nbf) {
      violations.push(`DELEGATION_INVALID_TIME_BOUNDS:idx=${i}`);
    } else if (nowUnix < d.nbf || nowUnix >= d.exp) {
      violations.push(`DELEGATION_TIME_OUT_OF_WINDOW:idx=${i}`);
    }
    if (typeof d.nonce !== "string" || d.nonce.trim().length < 12) {
      violations.push(`DELEGATION_WEAK_OR_MISSING_NONCE:idx=${i}`);
    }

    if (i > 0) {
      const prev = delegations[i - 1];
      if (prev.aud !== d.iss) {
        violations.push(`PRINCIPAL_CHAIN_BROKEN:idx=${i}:prevAud=${prev.aud}:iss=${d.iss}`);
      }
      if (d.nbf < prev.nbf) {
        violations.push(`TIME_NBF_ESCALATION:idx=${i}`);
      }
      if (d.exp > prev.exp) {
        violations.push(`TIME_EXP_ESCALATION:idx=${i}`);
      }
      if (!isResourceAttenuated(prev.cap?.with, d.cap?.with)) {
        violations.push(`RESOURCE_ESCALATION:idx=${i}:${prev.cap?.with}->${d.cap?.with}`);
      }
      if (!isAbilityAttenuated(prev.cap?.can, d.cap?.can)) {
        violations.push(`ABILITY_ESCALATION:idx=${i}:${prev.cap?.can}->${d.cap?.can}`);
      }
      const pNb = prev.cap?.nb ?? {};
      const cNb = d.cap?.nb ?? {};
      if (Number.isFinite(pNb.maxUsdfc)) {
        if (!Number.isFinite(cNb.maxUsdfc) || cNb.maxUsdfc > pNb.maxUsdfc) {
          violations.push(`CAVEAT_MAX_USDFC_ESCALATION:idx=${i}:${cNb.maxUsdfc}>${pNb.maxUsdfc}`);
        }
      }
      if (Number.isFinite(pNb.maxCalls)) {
        if (!Number.isFinite(cNb.maxCalls) || cNb.maxCalls > pNb.maxCalls) {
          violations.push(`CAVEAT_MAX_CALLS_ESCALATION:idx=${i}:${cNb.maxCalls}>${pNb.maxCalls}`);
        }
      }
      if (pNb.railId !== undefined && cNb.railId !== pNb.railId) {
        violations.push(`CAVEAT_RAIL_ID_MISMATCH:idx=${i}`);
      }
      if (pNb.chainId !== undefined && cNb.chainId !== pNb.chainId) {
        violations.push(`CAVEAT_CHAIN_ID_MISMATCH:idx=${i}`);
      }
      if (Array.isArray(pNb.allowedPayees) && pNb.allowedPayees.length > 0) {
        const parentSet = new Set(pNb.allowedPayees.map((x) => String(x).toLowerCase()));
        if (!Array.isArray(cNb.allowedPayees) || cNb.allowedPayees.length === 0 ||
            cNb.allowedPayees.some((x) => !parentSet.has(String(x).toLowerCase()))) {
          violations.push(`CAVEAT_PAYEE_ESCALATION:idx=${i}`);
        }
      }
    }
    effectiveCap = d.cap ?? null;
  }

  let invocationCid = null;
  if (invocation && typeof invocation === "object") {
    invocationCid = invocation.cid || computeDeterministicUcanCid({
      iss: invocation.iss,
      aud: invocation.aud,
      with: invocation.with,
      can: invocation.can,
      args: invocation.args,
      nbf: invocation.nbf,
      exp: invocation.exp,
      nonce: invocation.nonce,
      varsigHex: invocation.varsigHex
    });
    computedCids.push({ index: delegations.length, role: "invocation", cid: invocationCid });

    if (revocations.has(invocationCid)) {
      violations.push(`INVOCATION_REVOKED:${invocationCid}`);
    }
    if (typeof invocation.nonce !== "string" || invocation.nonce.trim().length < 12) {
      violations.push("INVOCATION_WEAK_OR_MISSING_NONCE");
    } else if (seenNonces.has(invocation.nonce)) {
      violations.push(`INVOCATION_NONCE_REPLAY:${invocation.nonce}`);
    }
    const invVs = decodeVarsigHeader(invocation.varsigHex ?? "");
    if (!invVs.valid) {
      violations.push(`INVOCATION_INVALID_VARSIG:${invVs.error}`);
    }
    if (invocation.webauthnAssertion) {
      const wa = verifyWebAuthnVarsigAssertion(invocation.webauthnAssertion);
      if (!wa.valid) {
        violations.push(`INVOCATION_WEBAUTHN_FAILED:${wa.reasons.join(",")}`);
      }
    }
    if (!Number.isFinite(invocation.nbf) || !Number.isFinite(invocation.exp) || invocation.exp <= invocation.nbf) {
      violations.push("INVOCATION_INVALID_TIME_BOUNDS");
    } else if (nowUnix < invocation.nbf || nowUnix >= invocation.exp) {
      violations.push("INVOCATION_TIME_OUT_OF_WINDOW");
    }
    if (expectedServiceAud && invocation.aud !== expectedServiceAud) {
      violations.push(`INVOCATION_SERVICE_AUD_MISMATCH:${invocation.aud}!=${expectedServiceAud}`);
    }

    if (delegations.length > 0) {
      const leaf = delegations[delegations.length - 1];
      if (leaf.aud !== invocation.iss) {
        violations.push(`INVOCATION_PRINCIPAL_MISMATCH:leafAud=${leaf.aud}:invIss=${invocation.iss}`);
      }
      if (Number.isFinite(leaf.nbf) && invocation.nbf < leaf.nbf) {
        violations.push("INVOCATION_NBF_BEFORE_DELEGATION");
      }
      if (Number.isFinite(leaf.exp) && invocation.exp > leaf.exp) {
        violations.push("INVOCATION_EXP_AFTER_DELEGATION");
      }
      if (!isResourceAttenuated(leaf.cap?.with, invocation.with)) {
        violations.push(`INVOCATION_RESOURCE_ESCALATION:${leaf.cap?.with}->${invocation.with}`);
      }
      if (!isAbilityAttenuated(leaf.cap?.can, invocation.can)) {
        violations.push(`INVOCATION_ABILITY_ESCALATION:${leaf.cap?.can}->${invocation.can}`);
      }
      const nb = leaf.cap?.nb ?? {};
      const args = invocation.args ?? {};
      if (!Number.isFinite(args.amountUsdfc) || args.amountUsdfc <= 0) {
        violations.push("INVOCATION_INVALID_AMOUNT");
      } else if (Number.isFinite(nb.maxUsdfc) && args.amountUsdfc > nb.maxUsdfc) {
        violations.push(`INVOCATION_SPEND_EXCEEDS_CAP:${args.amountUsdfc}>${nb.maxUsdfc}`);
      }
      if (nb.railId !== undefined && args.railId !== nb.railId) {
        violations.push(`INVOCATION_RAIL_ID_MISMATCH:${args.railId}!=${nb.railId}`);
      }
      if (nb.chainId !== undefined && args.chainId !== nb.chainId) {
        violations.push(`INVOCATION_CHAIN_ID_MISMATCH:${args.chainId}!=${nb.chainId}`);
      }
      if (Array.isArray(nb.allowedPayees) && nb.allowedPayees.length > 0) {
        const allow = new Set(nb.allowedPayees.map((x) => String(x).toLowerCase()));
        if (!args.payee || !allow.has(String(args.payee).toLowerCase())) {
          violations.push(`INVOCATION_PAYEE_NOT_ALLOWED:${args.payee}`);
        }
      }
    }
  }

  return {
    valid: violations.length === 0,
    delegationDepth: delegations.length,
    invocationCid,
    effectiveCap,
    computedCids,
    violations
  };
}

export function verifyUcanReceipt(input = {}) {
  const { invocation, invocationCid, receipt, priorSpentUsdfc = 0, delegatedMaxUsdfc = Infinity } = input;
  const violations = [];

  if (!receipt || typeof receipt !== "object") {
    return { valid: false, receiptCid: null, violations: ["RECEIPT_MISSING"] };
  }
  const expectedCid = invocationCid || (invocation ? computeDeterministicUcanCid({
    iss: invocation.iss,
    aud: invocation.aud,
    with: invocation.with,
    can: invocation.can,
    args: invocation.args,
    nbf: invocation.nbf,
    exp: invocation.exp,
    nonce: invocation.nonce,
    varsigHex: invocation.varsigHex
  }) : null);

  if (!expectedCid || receipt.ran !== expectedCid) {
    violations.push(`RECEIPT_RAN_CID_MISMATCH:${receipt.ran}!=${expectedCid}`);
  }
  if (!invocation || receipt.iss !== invocation.aud) {
    violations.push(`RECEIPT_ISSUER_MISMATCH:${receipt.iss}!=${invocation?.aud}`);
  }
  const vs = decodeVarsigHeader(receipt.varsigHex ?? "");
  if (!vs.valid) {
    violations.push(`RECEIPT_INVALID_VARSIG:${vs.error}`);
  }
  if (!Number.isFinite(receipt.ts) || (invocation && (receipt.ts < invocation.nbf || receipt.ts > invocation.exp))) {
    violations.push("RECEIPT_TIMESTAMP_OUT_OF_INVOCATION_WINDOW");
  }
  const out = receipt.out;
  const hasOk = out && typeof out === "object" && Object.prototype.hasOwnProperty.call(out, "ok");
  const hasErr = out && typeof out === "object" && Object.prototype.hasOwnProperty.call(out, "error");
  if ((hasOk && hasErr) || (!hasOk && !hasErr)) {
    violations.push("RECEIPT_OUT_MUST_BE_EXCLUSIVE_OK_OR_ERROR");
  }
  const settledUsdfc = hasOk ? Number(out.ok?.settledUsdfc ?? 0) : 0;
  const cumulativeSpentUsdfc = Number(priorSpentUsdfc) + settledUsdfc;
  if (hasOk) {
    if (!Number.isFinite(settledUsdfc) || settledUsdfc < 0) {
      violations.push("RECEIPT_INVALID_SETTLED_AMOUNT");
    }
    if (invocation?.args?.amountUsdfc !== undefined && settledUsdfc > invocation.args.amountUsdfc) {
      violations.push(`RECEIPT_SETTLED_EXCEEDS_INVOCATION:${settledUsdfc}>${invocation.args.amountUsdfc}`);
    }
    if (cumulativeSpentUsdfc > delegatedMaxUsdfc) {
      violations.push(`RECEIPT_CUMULATIVE_BUDGET_EXCEEDED:${cumulativeSpentUsdfc}>${delegatedMaxUsdfc}`);
    }
  }

  const receiptCid = computeDeterministicUcanCid({
    ran: receipt.ran,
    iss: receipt.iss,
    ts: receipt.ts,
    out: receipt.out,
    varsigHex: receipt.varsigHex
  });

  return {
    valid: violations.length === 0,
    receiptCid,
    ranCid: expectedCid,
    settledUsdfc,
    cumulativeSpentUsdfc,
    remainingBudgetUsdfc: Number.isFinite(delegatedMaxUsdfc)
      ? Math.max(0, Number((delegatedMaxUsdfc - cumulativeSpentUsdfc).toFixed(6)))
      : null,
    violations
  };
}

export function buildDemoFilecoinPayAgentFlow() {
  const eip712Varsig = encodeVarsigHeader("eip712-secp256k1").hex;
  const rootDelegation = {
    iss: "did:pkh:eip155:314:0x1111111111111111111111111111111111111111",
    aud: "did:key:z6MkiOrchestrator0000000000000000000000000001",
    cap: {
      with: "filecoin:pay:rail/*",
      can: "filecoin/pay/*",
      nb: {
        maxUsdfc: 50,
        maxCalls: 10,
        chainId: 314,
        allowedPayees: ["0x2222222222222222222222222222222222222222", "0x3333333333333333333333333333333333333333"]
      }
    },
    nbf: 1798761600,
    exp: 1799366400, // 7 days
    nonce: "filucan-root-20270101-9a8b7c",
    varsigHex: eip712Varsig
  };
  const agentDelegation = {
    iss: "did:key:z6MkiOrchestrator0000000000000000000000000001",
    aud: "did:key:z6MkiStorageAgent0000000000000000000000000002",
    cap: {
      with: "filecoin:pay:rail/42",
      can: "filecoin/pay/spend",
      nb: {
        maxUsdfc: 25,
        maxCalls: 4,
        railId: 42,
        chainId: 314,
        allowedPayees: ["0x2222222222222222222222222222222222222222"]
      }
    },
    nbf: 1798761660,
    exp: 1799107200, // 4 days (attenuated)
    nonce: "filucan-sub-20270101-4d5e6f",
    varsigHex: eip712Varsig
  };
  const invocation = {
    iss: "did:key:z6MkiStorageAgent0000000000000000000000000002",
    aud: "did:web:pay.filecoin.cloud",
    with: "filecoin:pay:rail/42",
    can: "filecoin/pay/spend",
    args: {
      amountUsdfc: 12.5,
      railId: 42,
      chainId: 314,
      payee: "0x2222222222222222222222222222222222222222",
      memo: "warm-storage-epoch-2027-01"
    },
    nbf: 1798762000,
    exp: 1798848400,
    nonce: "filucan-inv-20270101-1c2d3e",
    varsigHex: eip712Varsig
  };
  const chainResult = verifyUcanChain({
    delegations: [rootDelegation, agentDelegation],
    invocation,
    nowUnix: 1798765200,
    expectedServiceAud: "did:web:pay.filecoin.cloud"
  });
  const receipt = {
    ran: chainResult.invocationCid,
    iss: "did:web:pay.filecoin.cloud",
    ts: 1798765205,
    varsigHex: eip712Varsig,
    out: {
      ok: {
        railId: 42,
        settledUsdfc: 12.5,
        settlementRef: "offchain-filecoin-pay-unit-fixture-001"
      }
    }
  };
  const receiptResult = verifyUcanReceipt({
    invocation,
    invocationCid: chainResult.invocationCid,
    receipt,
    priorSpentUsdfc: 0,
    delegatedMaxUsdfc: agentDelegation.cap.nb.maxUsdfc
  });
  return {
    provenance: "deterministic_offline_unit_fixture_not_live_mainnet_tx",
    delegations: [rootDelegation, agentDelegation],
    invocation,
    receipt,
    chainResult,
    receiptResult
  };
}

// ============================================================================
// 7. String-Aware Comment Stripping (//, /* */, #) & 16 Static Audit Rules
// ============================================================================

export function stripCommentsPreserveLines(source) {
  let out = "";
  let i = 0;
  const n = source.length;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let escaped = false;

  while (i < n) {
    const ch = source[i];
    const next = i + 1 < n ? source[i + 1] : "";

    if (inSingle || inDouble || inTemplate) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (inSingle && ch === "'") {
        inSingle = false;
      } else if (inDouble && ch === '"') {
        inDouble = false;
      } else if (inTemplate && ch === "`") {
        inTemplate = false;
      }
      i++;
      continue;
    }

    if (ch === "'") { inSingle = true; out += ch; i++; continue; }
    if (ch === '"') { inDouble = true; out += ch; i++; continue; }
    if (ch === "`") { inTemplate = true; out += ch; i++; continue; }

    // Line comments: // or #
    if ((ch === "/" && next === "/") || ch === "#") {
      while (i < n && source[i] !== "\n") {
        out += " ";
        i++;
      }
      continue;
    }

    // Block comments: /* ... */
    if (ch === "/" && next === "*") {
      out += "  ";
      i += 2;
      while (i < n) {
        if (source[i] === "*" && i + 1 < n && source[i + 1] === "/") {
          out += "  ";
          i += 2;
          break;
        }
        out += source[i] === "\n" ? "\n" : " ";
        i++;
      }
      continue;
    }

    out += ch;
    i++;
  }
  return out;
}

export const FILUCAN_RULES = Object.freeze([
  {
    id: "FU-01",
    severity: "critical",
    axis: "capability_attenuation",
    title: "Wildcard capability delegated to AI agent",
    pattern: /(?:"?(?:can|ability)"?\s*[:=]\s*["']\*["']|"with"\s*[:=]\s*["']\*["']|\bcan\s*=\s*["']\*["'])/i,
    remediation: "Scope capabilities narrowly (e.g., can: 'filecoin/pay/spend', with: 'filecoin:pay:rail/<id>') rather than wildcard '*'."
  },
  {
    id: "FU-02",
    severity: "critical",
    axis: "temporal_bounds",
    title: "Missing or infinite UCAN expiration",
    pattern: /(?:"?exp"?\s*[:=]\s*(?:null|0|Infinity|None|false)\b|\bno_expiry\s*[:=]\s*(?:true|True|1)\b)/i,
    remediation: "Require a finite Unix timestamp exp > nbf (e.g., <= 7 days for autonomous agent Filecoin Pay delegations)."
  },
  {
    id: "FU-03",
    severity: "critical",
    axis: "spend_caveats",
    title: "Unbounded USDFC spend caveat",
    pattern: /(?:"?maxUsdfc(?:Micro)?"?\s*[:=]\s*(?:null|Infinity|MAX_UINT256|None|-1)\b|\bunbounded_spend\s*[:=]\s*(?:true|True|1)\b)/i,
    remediation: "Enforce an explicit numeric maxUsdfc ceiling in capability caveats (nb.maxUsdfc) and verify monotonic attenuation."
  },
  {
    id: "FU-04",
    severity: "high",
    axis: "eip712_varsig",
    title: "EIP-712 domain separator missing chainId or verifyingContract",
    pattern: /(?:"?chainId"?\s*[:=]\s*(?:null|0|undefined|None)\b|\bskip_domain_chain_id\s*[:=]\s*(?:true|True|1)\b|"?verifyingContract"?\s*[:=]\s*(?:null\b|""|''|0x0{40}\b))/i,
    remediation: "Bind EIP712Domain to explicit Filecoin chainId (314 mainnet / 314159 calibnet) and non-zero verifyingContract to prevent cross-chain replay."
  },
  {
    id: "FU-05",
    severity: "high",
    axis: "eip712_varsig",
    title: "Unverified varsig multicodec prefix or raw untyped personal_sign",
    pattern: /(?:\bskip_varsig_check\s*[:=]\s*(?:true|True|1)\b|\bpersonal_sign\s*\(|\beth_sign\s*\()/i,
    remediation: "Decode and validate the canonical LEB128 varsig prefix (0x34 0x01 ...) and use EIP-712 structured typed data instead of opaque personal_sign/eth_sign."
  },
  {
    id: "FU-06",
    severity: "high",
    axis: "webauthn_varsig",
    title: "WebAuthn User Verification (UV) flag bypassed",
    pattern: /(?:"?requireUserVerification"?\s*[:=]\s*(?:false|False)\b|\brequireUv"?\s*[:=]\s*(?:false|False)\b|\bskip_uv_check\s*[:=]\s*(?:true|True|1)\b|\buserVerification"?\s*[:=]\s*["']discouraged["'])/i,
    remediation: "Require authenticatorData UV bit (0x04) alongside UP (0x01) for high-value passkey UCAN delegations."
  },
  {
    id: "FU-07",
    severity: "high",
    axis: "webauthn_varsig",
    title: "WebAuthn clientDataJSON challenge not bound to invocation CID",
    pattern: /(?:\bskip_challenge_binding\s*[:=]\s*(?:true|True|1)\b|\bstatic_webauthn_challenge\s*[:=]\s*(?:true|True|1)\b|\bchallenge"?\s*[:=]\s*["'](?:static|test|0{8,})["'])/i,
    remediation: "Bind clientDataJSON.challenge strictly to base64url(sha256(invocationOrDelegationDigest)) and validate rpIdHash."
  },
  {
    id: "FU-08",
    severity: "high",
    axis: "temporal_bounds",
    title: "Delegation chain nbf/exp monotonicity check disabled",
    pattern: /(?:\bskip_time_monotonicity\s*[:=]\s*(?:true|True|1)\b|\ballow_exp_extension\s*[:=]\s*(?:true|True|1)\b)/i,
    remediation: "Enforce child.nbf >= parent.nbf and child.exp <= parent.exp at every delegation hop."
  },
  {
    id: "FU-09",
    severity: "high",
    axis: "revocation",
    title: "UCAN revocation list check bypassed",
    pattern: /(?:\bskip_revocation_check\s*[:=]\s*(?:true|True|1)\b|\bignore_revocations\s*[:=]\s*(?:true|True|1)\b)/i,
    remediation: "Check every delegation CID and invocation CID against active signed revocation sets before execution."
  },
  {
    id: "FU-10",
    severity: "high",
    axis: "replay_protection",
    title: "Missing, empty, or static nonce enabling invocation replay",
    pattern: /(?:"?nonce"?\s*[:=]\s*(?:""|''|"0"|'0'|(?:null|None)\b)|\bskip_nonce_check\s*[:=]\s*(?:true|True|1)\b)/i,
    remediation: "Require >= 12-char high-entropy unique nonces and track seenNonces on the receiving service."
  },
  {
    id: "FU-11",
    severity: "critical",
    axis: "principal_continuity",
    title: "Audience-to-issuer principal continuity check disabled",
    pattern: /(?:\bskip_audience_check\s*[:=]\s*(?:true|True|1)\b|\bignore_aud_mismatch\s*[:=]\s*(?:true|True|1)\b)/i,
    remediation: "Strictly enforce parent.aud === child.iss for every link and invocation.aud === serviceDid."
  },
  {
    id: "FU-12",
    severity: "high",
    axis: "ucan_receipt",
    title: "UCAN Receipt missing ran invocation CID verification",
    pattern: /(?:\bskip_ran_cid_check\s*[:=]\s*(?:true|True|1)\b|"?ran"?\s*[:=]\s*(?:""|''|(?:null|None)\b))/i,
    remediation: "Bind every UCAN Receipt's ran field to the exact content-addressed invocation CID."
  },
  {
    id: "FU-13",
    severity: "high",
    axis: "ucan_receipt",
    title: "Unsigned or unauthenticated UCAN Receipt accepted",
    pattern: /(?:\bverify_receipt_sig\s*[:=]\s*(?:false|False)\b|\bunsigned_receipt\s*[:=]\s*(?:true|True|1)\b)/i,
    remediation: "Require a valid varsig signature from invocation.aud on every UCAN Receipt before recording settlement."
  },
  {
    id: "FU-14",
    severity: "critical",
    axis: "agent_key_hygiene",
    title: "Raw wallet private key or mnemonic handed to AI agent",
    pattern: /(?:\bexport_private_key_to_agent\s*[:=]\s*(?:true|True|1)\b|\bagent_private_key\s*[:=]\s*["']0x[0-9a-fA-F]{16,}["']|\bshare_wallet_mnemonic\s*[:=]\s*(?:true|True|1)\b)/i,
    remediation: "Never give wallet private keys to AI agents; issue an attenuated, revocable, time-bound UCAN delegation instead."
  },
  {
    id: "FU-15",
    severity: "high",
    axis: "filecoin_pay_usdfc",
    title: "Unlimited ERC-20 / USDFC approve(MAX_UINT256) granted to agent",
    pattern: /(?:\bapprove\s*\([^)]*(?:MaxUint256|MAX_UINT256|type\(uint256\)\.max|0xf{64})|\bunlimited_usdfc_approval\s*[:=]\s*(?:true|True|1)\b)/i,
    remediation: "Replace unlimited ERC-20 approvals with bounded Filecoin Pay rail caveats (maxUsdfc, railId, allowedPayees, exp)."
  },
  {
    id: "FU-16",
    severity: "medium",
    axis: "offchain_scope_privacy",
    title: "Storing raw UCAN delegations or receipts on-chain",
    pattern: /(?:\bstore_ucan_onchain\s*[:=]\s*(?:true|True|1)\b|\bonchain_ucan_storage\s*[:=]\s*(?:true|True|1)\b)/i,
    remediation: "Keep UCAN delegations, invocations, and receipts off-chain for privacy and gas efficiency per Filecoin R&D RFP 3 scope."
  }
]);

const SEVERITY_WEIGHT = Object.freeze({ critical: 25, high: 15, medium: 8, low: 3 });

export function analyzeUcanSpec(source, filename = "ucan_spec.json") {
  if (typeof source !== "string") {
    throw new Error("SOURCE_MUST_BE_STRING");
  }
  const byteLength = utf8ByteLength(source);
  if (byteLength > MAX_SOURCE_BYTES) {
    throw new Error(`SOURCE_TOO_LARGE:${byteLength}>${MAX_SOURCE_BYTES}`);
  }
  const stripped = stripCommentsPreserveLines(source);
  const lines = stripped.split(/\r?\n/);
  const findings = [];

  for (const rule of FILUCAN_RULES) {
    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx];
      if (rule.pattern.test(line)) {
        findings.push({
          ruleId: rule.id,
          severity: rule.severity,
          axis: rule.axis,
          title: rule.title,
          line: idx + 1,
          snippet: line.trim().slice(0, 140),
          remediation: rule.remediation
        });
        break; // Report first hit per rule deterministically
      }
    }
  }

  let penalty = 0;
  for (const f of findings) penalty += SEVERITY_WEIGHT[f.severity] ?? 5;
  const safetyScore = Math.max(0, 100 - penalty);

  return {
    tool: "filucan-mcp",
    version: ENGINE_VERSION,
    ecosystem: ECOSYSTEM_ID,
    filename,
    byteLength,
    lineCount: lines.length,
    rulesEvaluated: FILUCAN_RULES.length,
    findingCount: findings.length,
    safetyScore,
    status: findings.length === 0 ? "PASS" : "FAIL",
    findings
  };
}

export function toSarifReport(analysis) {
  return {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [
      {
        tool: {
          driver: {
            name: "FilUCAN-MCP",
            version: ENGINE_VERSION,
            informationUri: "https://filucan-mcp.pages.dev",
            rules: FILUCAN_RULES.map((r) => ({
              id: r.id,
              name: r.axis,
              shortDescription: { text: r.title },
              help: { text: r.remediation },
              defaultConfiguration: {
                level: r.severity === "critical" || r.severity === "high" ? "error" : "warning"
              }
            }))
          }
        },
        results: analysis.findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === "critical" || f.severity === "high" ? "error" : "warning",
          message: { text: `${f.title}: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: analysis.filename },
                region: { startLine: f.line }
              }
            }
          ]
        }))
      }
    ]
  };
}

export function decodeUtf8Bytes(bytes) {
  return UTF8_DECODER.decode(bytes);
}
