// SPDX-License-Identifier: MIT
// Cross-language UCAN EIP-712 / WebAuthn / Attenuation / Receipt Interop Vector Suite (pure Web Standard).

import {
  ENGINE_VERSION,
  ECOSYSTEM_ID,
  analyzeUcanSpec,
  buildDemoFilecoinPayAgentFlow,
  buildSyntheticAuthenticatorData,
  buildWebAuthnChallenge,
  computeDeterministicUcanCid,
  decodeVarsigHeader,
  encodeEip712VarsigEnvelope,
  encodeVarsigHeader,
  keccak256Hex,
  sha256Hex,
  verifyUcanChain,
  verifyUcanReceipt,
  verifyWebAuthnVarsigAssertion
} from "./filucan_engine.mjs";

export function buildCanonicalInteropVectors() {
  const eip712Varsig = encodeVarsigHeader("eip712-secp256k1").hex;
  const webauthnVarsig = encodeVarsigHeader("webauthn-es256").hex;
  const demo = buildDemoFilecoinPayAgentFlow();

  const fevmMainnetEnv = encodeEip712VarsigEnvelope({
    kind: "delegation",
    domain: {
      name: "FilUCAN-Pay",
      version: "1",
      chainId: 314,
      verifyingContract: "0x0000000000000000000000000000000000000314"
    },
    message: {
      iss: "did:pkh:eip155:314:0x1111111111111111111111111111111111111111",
      aud: "did:key:z6MkiStorageAgent0000000000000000000000000002",
      resource: "filecoin:pay:rail/42",
      ability: "filecoin/pay/spend",
      maxUsdfcMicro: 50000000,
      railId: 42,
      maxCalls: 10,
      nbf: 1798761600,
      exp: 1799366400,
      nonce: "filucan-tv01-20270101-aa11bb"
    }
  });

  const fevmCalibnetEnv = encodeEip712VarsigEnvelope({
    kind: "delegation",
    domain: {
      name: "FilUCAN-Pay",
      version: "1",
      chainId: 314159,
      verifyingContract: "0x000000000000000000000000000000000004cb2f"
    },
    message: {
      iss: "did:pkh:eip155:314159:0x1111111111111111111111111111111111111111",
      aud: "did:key:z6MkiStorageAgent0000000000000000000000000002",
      resource: "filecoin:pay:rail/42",
      ability: "filecoin/pay/spend",
      maxUsdfcMicro: 50000000,
      railId: 42,
      maxCalls: 10,
      nbf: 1798761600,
      exp: 1799366400,
      nonce: "filucan-tv01-20270101-aa11bb"
    }
  });

  const rpId = "pay.filecoin.cloud";
  const challengeInput = fevmMainnetEnv.signingDigest;
  const validChallenge = buildWebAuthnChallenge(challengeInput);
  const validAuthData = buildSyntheticAuthenticatorData(rpId, 0x05, 7);
  const noUvAuthData = buildSyntheticAuthenticatorData(rpId, 0x01, 7);
  const wrongRpAuthData = buildSyntheticAuthenticatorData("evil.example", 0x05, 7);

  const rootCid = computeDeterministicUcanCid({
    iss: demo.delegations[0].iss,
    aud: demo.delegations[0].aud,
    cap: demo.delegations[0].cap,
    nbf: demo.delegations[0].nbf,
    exp: demo.delegations[0].exp,
    nonce: demo.delegations[0].nonce,
    varsigHex: demo.delegations[0].varsigHex
  });

  return [
    {
      id: "TV-01",
      category: "eip712_varsig",
      description: "Valid EIP-712 secp256k1 varsig LEB128 multicodec roundtrip",
      expectedValid: true,
      run: () => {
        const dec = decodeVarsigHeader(eip712Varsig);
        return { valid: dec.valid && dec.profile === "eip712-secp256k1" && dec.hex === eip712Varsig, detail: dec };
      }
    },
    {
      id: "TV-02",
      category: "eip712_varsig",
      description: "Cross-chain domain separation: FEVM mainnet 314 digest differs from calibnet 314159",
      expectedValid: true,
      run: () => {
        const distinct = fevmMainnetEnv.domainSeparator !== fevmCalibnetEnv.domainSeparator &&
          fevmMainnetEnv.signingDigest !== fevmCalibnetEnv.signingDigest;
        return {
          valid: distinct,
          detail: { mainnetDigest: fevmMainnetEnv.signingDigest, calibnetDigest: fevmCalibnetEnv.signingDigest }
        };
      }
    },
    {
      id: "TV-03",
      category: "eip712_varsig",
      description: "Malformed varsig prefix (0x35 instead of 0x34) rejected",
      expectedValid: false,
      run: () => {
        const dec = decodeVarsigHeader("0x3501e7011b8503");
        return { valid: dec.valid, detail: dec };
      }
    },
    {
      id: "TV-04",
      category: "eip712_varsig",
      description: "Non-minimal overlong LEB128 varint rejected",
      expectedValid: false,
      run: () => {
        const dec = decodeVarsigHeader("0x348100e7011b8503");
        return { valid: dec.valid, detail: dec };
      }
    },
    {
      id: "TV-05",
      category: "webauthn_varsig",
      description: "Valid WebAuthn ES256 varsig assertion (UP+UV, rpIdHash, origin, challenge)",
      expectedValid: true,
      run: () => {
        const res = verifyWebAuthnVarsigAssertion({
          varsigHex: webauthnVarsig,
          authenticatorDataHex: validAuthData,
          expectedRpId: rpId,
          allowedOrigins: ["https://pay.filecoin.cloud"],
          expectedChallengeInput: challengeInput,
          clientDataJSON: JSON.stringify({
            type: "webauthn.get",
            challenge: validChallenge,
            origin: "https://pay.filecoin.cloud"
          })
        });
        return { valid: res.valid, detail: res };
      }
    },
    {
      id: "TV-06",
      category: "webauthn_varsig",
      description: "WebAuthn assertion missing UV flag (0x01 only) rejected",
      expectedValid: false,
      run: () => {
        const res = verifyWebAuthnVarsigAssertion({
          varsigHex: webauthnVarsig,
          authenticatorDataHex: noUvAuthData,
          expectedRpId: rpId,
          allowedOrigins: ["https://pay.filecoin.cloud"],
          expectedChallengeInput: challengeInput,
          clientDataJSON: JSON.stringify({
            type: "webauthn.get",
            challenge: validChallenge,
            origin: "https://pay.filecoin.cloud"
          })
        });
        return { valid: res.valid, detail: res };
      }
    },
    {
      id: "TV-07",
      category: "webauthn_varsig",
      description: "WebAuthn assertion with mismatched rpIdHash rejected",
      expectedValid: false,
      run: () => {
        const res = verifyWebAuthnVarsigAssertion({
          varsigHex: webauthnVarsig,
          authenticatorDataHex: wrongRpAuthData,
          expectedRpId: rpId,
          allowedOrigins: ["https://pay.filecoin.cloud"],
          expectedChallengeInput: challengeInput,
          clientDataJSON: JSON.stringify({
            type: "webauthn.get",
            challenge: validChallenge,
            origin: "https://pay.filecoin.cloud"
          })
        });
        return { valid: res.valid, detail: res };
      }
    },
    {
      id: "TV-08",
      category: "webauthn_varsig",
      description: "WebAuthn assertion with unbound challenge rejected",
      expectedValid: false,
      run: () => {
        const res = verifyWebAuthnVarsigAssertion({
          varsigHex: webauthnVarsig,
          authenticatorDataHex: validAuthData,
          expectedRpId: rpId,
          allowedOrigins: ["https://pay.filecoin.cloud"],
          expectedChallengeInput: challengeInput,
          clientDataJSON: JSON.stringify({
            type: "webauthn.get",
            challenge: "unbound-static-challenge",
            origin: "https://pay.filecoin.cloud"
          })
        });
        return { valid: res.valid, detail: res };
      }
    },
    {
      id: "TV-09",
      category: "ucan_chain",
      description: "Valid 2-hop attenuated Filecoin Pay USDFC AI-agent chain",
      expectedValid: true,
      run: () => {
        const res = verifyUcanChain({
          delegations: demo.delegations,
          invocation: demo.invocation,
          nowUnix: 1798765200,
          expectedServiceAud: "did:web:pay.filecoin.cloud"
        });
        return { valid: res.valid, detail: res };
      }
    },
    {
      id: "TV-10",
      category: "ucan_chain",
      description: "Capability ability escalation (filecoin/pay/spend -> *) rejected",
      expectedValid: false,
      run: () => {
        const badLeaf = {
          ...demo.delegations[1],
          cap: { ...demo.delegations[1].cap, can: "*" }
        };
        const res = verifyUcanChain({
          delegations: [demo.delegations[0], badLeaf],
          invocation: demo.invocation,
          nowUnix: 1798765200
        });
        return { valid: res.valid, detail: res };
      }
    },
    {
      id: "TV-11",
      category: "ucan_chain",
      description: "USDFC caveat budget escalation (75 > 50 USDFC) rejected",
      expectedValid: false,
      run: () => {
        const badLeaf = {
          ...demo.delegations[1],
          cap: { ...demo.delegations[1].cap, nb: { ...demo.delegations[1].cap.nb, maxUsdfc: 75 } }
        };
        const res = verifyUcanChain({
          delegations: [demo.delegations[0], badLeaf],
          invocation: demo.invocation,
          nowUnix: 1798765200
        });
        return { valid: res.valid, detail: res };
      }
    },
    {
      id: "TV-12",
      category: "ucan_chain",
      description: "Expiration escalation past parent exp rejected",
      expectedValid: false,
      run: () => {
        const badLeaf = { ...demo.delegations[1], exp: demo.delegations[0].exp + 3600 };
        const res = verifyUcanChain({
          delegations: [demo.delegations[0], badLeaf],
          invocation: demo.invocation,
          nowUnix: 1798765200
        });
        return { valid: res.valid, detail: res };
      }
    },
    {
      id: "TV-13",
      category: "ucan_chain",
      description: "Broken principal continuity (parent.aud !== child.iss) rejected",
      expectedValid: false,
      run: () => {
        const badLeaf = { ...demo.delegations[1], iss: "did:key:z6MkiImpostor0000000000000000000000000099" };
        const res = verifyUcanChain({
          delegations: [demo.delegations[0], badLeaf],
          invocation: demo.invocation,
          nowUnix: 1798765200
        });
        return { valid: res.valid, detail: res };
      }
    },
    {
      id: "TV-14",
      category: "ucan_chain",
      description: "Revoked root delegation CID rejected immediately",
      expectedValid: false,
      run: () => {
        const res = verifyUcanChain({
          delegations: demo.delegations,
          invocation: demo.invocation,
          nowUnix: 1798765200,
          revocations: [rootCid]
        });
        return { valid: res.valid, detail: res };
      }
    },
    {
      id: "TV-15",
      category: "ucan_receipt",
      description: "Valid Filecoin Pay USDFC UCAN Receipt bound to invocation CID",
      expectedValid: true,
      run: () => {
        const res = verifyUcanReceipt({
          invocation: demo.invocation,
          invocationCid: demo.chainResult.invocationCid,
          receipt: demo.receipt,
          priorSpentUsdfc: 0,
          delegatedMaxUsdfc: 25
        });
        return { valid: res.valid, detail: res };
      }
    },
    {
      id: "TV-16",
      category: "ucan_receipt",
      description: "Cumulative USDFC spend exceeding delegated cap (20 + 12.5 > 25) rejected",
      expectedValid: false,
      run: () => {
        const res = verifyUcanReceipt({
          invocation: demo.invocation,
          invocationCid: demo.chainResult.invocationCid,
          receipt: demo.receipt,
          priorSpentUsdfc: 20,
          delegatedMaxUsdfc: 25
        });
        return { valid: res.valid, detail: res };
      }
    },
    {
      id: "TV-17",
      category: "ucan_receipt",
      description: "UCAN Receipt with mismatched ran invocation CID rejected",
      expectedValid: false,
      run: () => {
        const badReceipt = { ...demo.receipt, ran: "ucan-cid-v1:0000000000000000000000000000000000000000000000000000000000000000" };
        const res = verifyUcanReceipt({
          invocation: demo.invocation,
          invocationCid: demo.chainResult.invocationCid,
          receipt: badReceipt,
          priorSpentUsdfc: 0,
          delegatedMaxUsdfc: 25
        });
        return { valid: res.valid, detail: res };
      }
    },
    {
      id: "TV-18",
      category: "ucan_receipt",
      description: "UCAN Receipt issued by unauthorized principal (iss !== invocation.aud) rejected",
      expectedValid: false,
      run: () => {
        const badReceipt = { ...demo.receipt, iss: "did:web:rogue.example" };
        const res = verifyUcanReceipt({
          invocation: demo.invocation,
          invocationCid: demo.chainResult.invocationCid,
          receipt: badReceipt,
          priorSpentUsdfc: 0,
          delegatedMaxUsdfc: 25
        });
        return { valid: res.valid, detail: res };
      }
    }
  ];
}

export const STATIC_UNIT_FIXTURES = Object.freeze([
  {
    id: "SF-01",
    filename: "wildcard_agent.json",
    expectPass: false,
    expectedRules: ["FU-01", "FU-02", "FU-03"],
    source: `{\n  "can": "*",\n  "exp": null,\n  "maxUsdfc": Infinity\n}`
  },
  {
    id: "SF-02",
    filename: "bad_eip712.ts",
    expectPass: false,
    expectedRules: ["FU-04", "FU-05"],
    source: `const domain = { chainId: 0 };\nawait wallet.personal_sign(payload);`
  },
  {
    id: "SF-03",
    filename: "bad_webauthn.ts",
    expectPass: false,
    expectedRules: ["FU-06", "FU-07"],
    source: `const opts = { requireUserVerification: false, challenge: "static" };`
  },
  {
    id: "SF-04",
    filename: "bad_chain_guards.py",
    expectPass: false,
    expectedRules: ["FU-08", "FU-09", "FU-10", "FU-11"],
    source: `skip_time_monotonicity = True\nskip_revocation_check = True\nnonce = ""\nskip_audience_check = True`
  },
  {
    id: "SF-05",
    filename: "bad_receipt.js",
    expectPass: false,
    expectedRules: ["FU-12", "FU-13"],
    source: `const cfg = { skip_ran_cid_check: true, verify_receipt_sig: false };`
  },
  {
    id: "SF-06",
    filename: "agent_key_leak.ts",
    expectPass: false,
    expectedRules: ["FU-14", "FU-15", "FU-16"],
    source: `const export_private_key_to_agent = true;\nawait usdfc.approve(agent, MAX_UINT256);\nconst store_ucan_onchain = true;`
  },
  {
    id: "SF-07",
    filename: "clean_filecoin_pay_delegation.json",
    expectPass: true,
    expectedRules: [],
    source: `{\n  "iss": "did:pkh:eip155:314:0x1111111111111111111111111111111111111111",\n  "aud": "did:key:z6MkiStorageAgent0000000000000000000000000002",\n  "can": "filecoin/pay/spend",\n  "with": "filecoin:pay:rail/42",\n  "maxUsdfc": 50,\n  "chainId": 314,\n  "exp": 1799366400,\n  "nonce": "filucan-clean-20270101-77aacc"\n}`
  },
  {
    id: "SF-08",
    filename: "clean_webauthn_policy.ts",
    expectPass: true,
    expectedRules: [],
    source: `const policy = { requireUserVerification: true, userVerification: "required", requireUp: true };`
  },
  {
    id: "SF-09",
    filename: "clean_js_line_comment_immunity.js",
    expectPass: true,
    expectedRules: [],
    source: `// Never set can: "*" or exp: null or personal_sign() or skip_varsig_check = true\nconst ability = "filecoin/pay/spend";`
  },
  {
    id: "SF-10",
    filename: "clean_block_comment_immunity.ts",
    expectPass: true,
    expectedRules: [],
    source: `/* Audit note: avoid approve(agent, MAX_UINT256), skip_revocation_check = true, store_ucan_onchain = true */\nconst maxUsdfc = 25;`
  },
  {
    id: "SF-11",
    filename: "clean_python_hash_comment_immunity.py",
    expectPass: true,
    expectedRules: [],
    source: `# Security doc: reject skip_time_monotonicity = True and export_private_key_to_agent = True\n# Also ban skip_audience_check = True and verify_receipt_sig = False\nmax_usdfc = 50\n`
  },
  {
    id: "SF-12",
    filename: "clean_receipt_verifier.mjs",
    expectPass: true,
    expectedRules: [],
    source: `const verify_receipt_sig = true;\nconst ran = "ucan-cid-v1:abcd1234";\nconst store_ucan_onchain = false;`
  }
]);

export function evaluateInteropSuite() {
  const vectors = buildCanonicalInteropVectors();
  const vectorResults = vectors.map((v) => {
    const res = v.run();
    const matched = res.valid === v.expectedValid;
    return {
      id: v.id,
      category: v.category,
      description: v.description,
      expectedValid: v.expectedValid,
      actualValid: res.valid,
      passed: matched
    };
  });

  const staticResults = STATIC_UNIT_FIXTURES.map((f) => {
    const report = analyzeUcanSpec(f.source, f.filename);
    const foundIds = report.findings.map((x) => x.ruleId);
    const allExpectedFound = f.expectedRules.every((r) => foundIds.includes(r));
    const statusOk = f.expectPass ? report.findingCount === 0 : (report.findingCount > 0 && allExpectedFound);
    return {
      id: f.id,
      filename: f.filename,
      expectPass: f.expectPass,
      findingCount: report.findingCount,
      foundRules: foundIds,
      passed: statusOk
    };
  });

  const cryptoSelfCheck = {
    keccakEmptyOk: keccak256Hex("") === "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
    keccakAbcOk: keccak256Hex("abc") === "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
    eip712DomainTypeHashOk: keccak256Hex("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)") ===
      "0x8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f",
    sha256EmptyOk: sha256Hex("") === "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    sha256AbcOk: sha256Hex("abc") === "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  };

  const vectorsPassed = vectorResults.filter((x) => x.passed).length;
  const staticPassed = staticResults.filter((x) => x.passed).length;
  const cryptoPassed = Object.values(cryptoSelfCheck).every(Boolean);

  return {
    tool: "filucan-mcp",
    version: ENGINE_VERSION,
    ecosystem: ECOSYSTEM_ID,
    provenance: "deterministic_offline_unit_fixtures_and_crypto_vectors",
    cryptoSelfCheck,
    interopVectorsPassed: vectorsPassed,
    interopVectorsTotal: vectorResults.length,
    staticFixturesPassed: staticPassed,
    staticFixturesTotal: staticResults.length,
    commentFalsePositives: staticResults.filter((x) => x.id === "SF-09" || x.id === "SF-10" || x.id === "SF-11")
      .reduce((acc, x) => acc + x.findingCount, 0),
    allPassed: cryptoPassed && vectorsPassed === vectorResults.length && staticPassed === staticResults.length,
    vectorResults,
    staticResults
  };
}
