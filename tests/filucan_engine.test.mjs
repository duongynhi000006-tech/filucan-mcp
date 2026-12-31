// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import test from "node:test";
import {
  FILUCAN_RULES,
  MAX_SOURCE_BYTES,
  analyzeUcanSpec,
  buildDemoFilecoinPayAgentFlow,
  buildSyntheticAuthenticatorData,
  buildWebAuthnChallenge,
  decodeVarsigHeader,
  encodeEip712VarsigEnvelope,
  encodeVarsigHeader,
  keccak256Hex,
  sha256Hex,
  toSarifReport,
  verifyUcanChain,
  verifyUcanReceipt,
  verifyWebAuthnVarsigAssertion
} from "../lib/filucan_engine.mjs";
import { evaluateInteropSuite } from "../lib/ucan_interop_vectors.mjs";
import { onRequestGet as healthGet } from "../functions/health.js";
import { onRequestGet as mcpGet, onRequestPost as mcpPost } from "../functions/mcp.js";

test("Pure-JS Keccak-256 and SHA-256 match canonical Ethereum/NIST vectors", () => {
  assert.equal(keccak256Hex(""), "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
  assert.equal(keccak256Hex("abc"), "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
  assert.equal(
    keccak256Hex("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
    "0x8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f"
  );
  assert.equal(sha256Hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.equal(sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});

test("LEB128 multicodec varsig roundtrip & strict non-minimal rejection", () => {
  const eip = encodeVarsigHeader("eip712-secp256k1");
  assert.equal(eip.hex, "0x3401e7011b8503");
  assert.equal(decodeVarsigHeader(eip.hex).profile, "eip712-secp256k1");

  const wa = encodeVarsigHeader("webauthn-es256");
  assert.equal(wa.hex, "0x34018024128104");
  assert.equal(decodeVarsigHeader(wa.hex).profile, "webauthn-es256");

  // Reject overlong varint and bad prefix
  assert.equal(decodeVarsigHeader("0x348100e7011b8503").valid, false);
  assert.equal(decodeVarsigHeader("0x3501e7011b8503").valid, false);
});

test("EIP-712 UCANDelegation & UCANInvocation digests enforce Filecoin chainId separation", () => {
  const m314 = encodeEip712VarsigEnvelope({ kind: "delegation", domain: { chainId: 314 } });
  const c314159 = encodeEip712VarsigEnvelope({ kind: "delegation", domain: { chainId: 314159 } });
  assert.notEqual(m314.domainSeparator, c314159.domainSeparator);
  assert.notEqual(m314.signingDigest, c314159.signingDigest);
  assert.match(m314.deterministicCid, /^ucan-cid-v1:[0-9a-f]{64}$/);

  const inv = encodeEip712VarsigEnvelope({ kind: "invocation", domain: { chainId: 314 } });
  assert.equal(inv.kind, "invocation");
  assert.match(inv.signingDigest, /^0x[0-9a-f]{64}$/);
});

test("WebAuthn ES256 varsig enforces UP+UV, rpIdHash, origin, and challenge binding", () => {
  const waHex = encodeVarsigHeader("webauthn-es256").hex;
  const rpId = "pay.filecoin.cloud";
  const digest = "0x" + "ab".repeat(32);
  const ok = verifyWebAuthnVarsigAssertion({
    varsigHex: waHex,
    authenticatorDataHex: buildSyntheticAuthenticatorData(rpId, 0x05, 3),
    expectedRpId: rpId,
    allowedOrigins: ["https://pay.filecoin.cloud"],
    expectedChallengeInput: digest,
    clientDataJSON: JSON.stringify({
      type: "webauthn.get",
      challenge: buildWebAuthnChallenge(digest),
      origin: "https://pay.filecoin.cloud"
    })
  });
  assert.equal(ok.valid, true);
  assert.equal(ok.userVerified, true);

  const noUv = verifyWebAuthnVarsigAssertion({
    varsigHex: waHex,
    authenticatorDataHex: buildSyntheticAuthenticatorData(rpId, 0x01, 3),
    expectedRpId: rpId,
    allowedOrigins: ["https://pay.filecoin.cloud"],
    expectedChallengeInput: digest,
    clientDataJSON: JSON.stringify({
      type: "webauthn.get",
      challenge: buildWebAuthnChallenge(digest),
      origin: "https://pay.filecoin.cloud"
    })
  });
  assert.equal(noUv.valid, false);
  assert.ok(noUv.reasons.includes("WEBAUTHN_UV_FLAG_MISSING"));
});

test("Filecoin Pay USDFC demo chain, receipt & replay protection pass/reject deterministically", () => {
  const demo = buildDemoFilecoinPayAgentFlow();
  assert.equal(demo.chainResult.valid, true);
  assert.equal(demo.receiptResult.valid, true);
  assert.equal(demo.receiptResult.remainingBudgetUsdfc, 12.5);

  // Replay nonce rejection
  const replay = verifyUcanChain({
    delegations: demo.delegations,
    invocation: demo.invocation,
    nowUnix: 1798765200,
    seenNonces: [demo.invocation.nonce]
  });
  assert.equal(replay.valid, false);
  assert.ok(replay.violations.some((v) => v.startsWith("INVOCATION_NONCE_REPLAY:")));

  // Receipt exclusive ok/error union violation
  const badOut = verifyUcanReceipt({
    invocation: demo.invocation,
    invocationCid: demo.chainResult.invocationCid,
    receipt: { ...demo.receipt, out: { ok: { settledUsdfc: 1 }, error: "both" } }
  });
  assert.equal(badOut.valid, false);
  assert.ok(badOut.violations.includes("RECEIPT_OUT_MUST_BE_EXCLUSIVE_OK_OR_ERROR"));
});

test("All 18 cross-language interop vectors + 12 static unit fixtures pass with 0 comment FPs", () => {
  const suite = evaluateInteropSuite();
  assert.equal(suite.allPassed, true);
  assert.equal(suite.interopVectorsPassed, 18);
  assert.equal(suite.interopVectorsTotal, 18);
  assert.equal(suite.staticFixturesPassed, 12);
  assert.equal(suite.staticFixturesTotal, 12);
  assert.equal(suite.commentFalsePositives, 0);
  assert.equal(FILUCAN_RULES.length, 16);
});

test("SARIF 2.1.0 report structure is valid", () => {
  const report = analyzeUcanSpec('can = "*"\nexp = null\n', "bad.py");
  const sarif = toSarifReport(report);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results.length, 2);
});

test("Cloudflare Pages Workers isolation: functions/health.js & functions/mcp.js run cleanly with globalThis.Buffer = undefined", async () => {
  // Replace Node's undici Response (which internally calls Buffer.byteLength in Node 24)
  // with a pure Web-Standard Response shim so our handlers & engines execute strictly with globalThis.Buffer === undefined.
  class PureWorkersResponse {
    constructor(body, init = {}) {
      this._body = String(body ?? "");
      this.status = init.status ?? 200;
      const map = new Map();
      for (const [k, v] of Object.entries(init.headers || {})) {
        map.set(k.toLowerCase(), String(v));
      }
      this.headers = { get: (k) => map.get(String(k).toLowerCase()) ?? null };
    }
    async text() { return this._body; }
    async json() { return JSON.parse(this._body); }
  }
  const makeReq = (bodyObj) => ({
    text: async () => (typeof bodyObj === "string" ? bodyObj : JSON.stringify(bodyObj))
  });

  const savedBuffer = globalThis.Buffer;
  const savedResponse = globalThis.Response;
  try {
    globalThis.Response = PureWorkersResponse;
    globalThis.Buffer = undefined;

    // 1. GET /health
    const hResp = healthGet();
    assert.equal(hResp.status, 200);
    const hJson = await hResp.json();
    assert.equal(hJson.ok, true);
    assert.equal(hJson.service, "filucan-mcp");
    assert.equal(hJson.toolsCount, 5);

    // 2. GET /mcp -> 405
    const gResp = mcpGet();
    assert.equal(gResp.status, 405);
    assert.equal(gResp.headers.get("Allow"), "POST");

    // 3. POST /mcp initialize & tools/list
    const initResp = await mcpPost({ request: makeReq({ jsonrpc: "2.0", id: 1, method: "initialize" }) });
    assert.equal(initResp.status, 200);
    const initJson = await initResp.json();
    assert.equal(initJson.result.serverInfo.name, "filucan-mcp");

    const listResp = await mcpPost({ request: makeReq({ jsonrpc: "2.0", id: 2, method: "tools/list" }) });
    assert.equal(listResp.status, 200);
    const listJson = await listResp.json();
    assert.equal(listJson.result.tools.length, 5);

    // 4. Call ALL 5 MCP tools with globalThis.Buffer === undefined
    const toolCalls = [
      { name: "analyze_ucan_spec", arguments: {} },
      { name: "encode_eip712_varsig", arguments: { kind: "delegation" } },
      { name: "verify_ucan_chain", arguments: {} },
      { name: "export_interop_vectors", arguments: {} },
      { name: "generate_sarif_report", arguments: {} }
    ];
    for (let i = 0; i < toolCalls.length; i++) {
      const resp = await mcpPost({
        request: makeReq({ jsonrpc: "2.0", id: 10 + i, method: "tools/call", params: toolCalls[i] })
      });
      assert.equal(resp.status, 200);
      const body = await resp.json();
      assert.equal(body.result.isError, false, `Tool ${toolCalls[i].name} returned error`);
    }

    // 5. Oversized payload -> 413
    const bigResp = await mcpPost({ request: makeReq("a".repeat(MAX_SOURCE_BYTES + 10)) });
    assert.equal(bigResp.status, 413);
  } finally {
    globalThis.Response = savedResponse;
    globalThis.Buffer = savedBuffer;
  }

  // Also verify native Fetch Request/Response compatibility
  const nativeResp = await mcpPost({
    request: new Request("https://filucan-mcp.pages.dev/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 99, method: "ping" })
    })
  });
  assert.equal(nativeResp.status, 200);
  assert.equal((await nativeResp.json()).result.ok, true);
});
