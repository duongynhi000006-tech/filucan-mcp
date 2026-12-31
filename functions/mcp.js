// SPDX-License-Identifier: MIT
import {
  ECOSYSTEM_ID,
  ENGINE_VERSION,
  FILUCAN_RULES,
  MAX_SOURCE_BYTES,
  analyzeUcanSpec,
  buildDemoFilecoinPayAgentFlow,
  encodeEip712VarsigEnvelope,
  toSarifReport,
  utf8ByteLength,
  verifyUcanChain,
  verifyUcanReceipt
} from "../lib/filucan_engine.mjs";
import { evaluateInteropSuite } from "../lib/ucan_interop_vectors.mjs";

const MCP_PROTOCOL_VERSION = "2024-11-05";

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff"
};

const DEMO_SPEC = `# Demo UCAN / Filecoin Pay AI-Agent Configuration
can = "*"
exp = None
maxUsdfc = Infinity
skip_varsig_check = True
requireUserVerification = False
skip_revocation_check = True
skip_ran_cid_check = True
`;

const TOOLS = [
  {
    name: "analyze_ucan_spec",
    description: "Run all 16 deterministic UCAN, EIP-712 varsig, WebAuthn ES256, UCAN Receipt, and Filecoin Pay USDFC static audit rules (FU-01..FU-16) with string-aware //, /* */, and # comment stripping.",
    inputSchema: {
      type: "object",
      properties: {
        source: { type: "string", description: "UCAN config, JSON delegation/receipt, or verifier source code (max 64 KiB). Omit to analyze built-in demo snippet." },
        filename: { type: "string", description: "Optional virtual filename for report attribution." }
      }
    }
  },
  {
    name: "encode_eip712_varsig",
    description: "Compute pure Web-Standard Keccak-256 EIP-712 domainSeparator, structHash, signing digest (0x1901), deterministic CID, and canonical LEB128 varsig multicodec prefix for a UCANDelegation or UCANInvocation.",
    inputSchema: {
      type: "object",
      properties: {
        kind: { type: "string", enum: ["delegation", "invocation"], description: "Envelope type (default delegation)." },
        domain: { type: "object", description: "EIP-712 domain { name, version, chainId, verifyingContract } (defaults to Filecoin mainnet chainId 314)." },
        message: { type: "object", description: "UCANDelegation or UCANInvocation typed-data fields." }
      }
    }
  },
  {
    name: "verify_ucan_chain",
    description: "Verify a multi-hop UCAN delegation chain, AI-agent invocation, and optional UCAN Receipt across all 10 capability-attenuation, temporal, principal, varsig, WebAuthn, nonce, revocation, and Filecoin Pay USDFC spend invariants. Omit input to execute the built-in Filecoin Pay USDFC demo flow.",
    inputSchema: {
      type: "object",
      properties: {
        delegations: { type: "array", description: "Ordered list of UCAN delegations from wallet owner to agent." },
        invocation: { type: "object", description: "Agent invocation object." },
        receipt: { type: "object", description: "Optional UCAN Receipt emitted by the receiving service." },
        revocations: { type: "array", description: "Optional list of revoked CIDs." },
        seenNonces: { type: "array", description: "Optional list of already-consumed invocation nonces." },
        nowUnix: { type: "integer", description: "Verification Unix timestamp in seconds." },
        priorSpentUsdfc: { type: "number", description: "Cumulative USDFC already settled under this delegation." },
        expectedServiceAud: { type: "string", description: "Expected service audience DID." }
      }
    }
  },
  {
    name: "export_interop_vectors",
    description: "Execute and return the 18-vector cross-language (JS/Rust/Go) EIP-712, WebAuthn, UCAN attenuation, and Receipt interop test suite plus 12 static unit fixtures (offline unit fixtures, not live mainnet transactions).",
    inputSchema: { type: "object", properties: {} }
  },
  {
    name: "generate_sarif_report",
    description: "Analyze a UCAN specification and emit an OASIS SARIF 2.1.0 report for reproducible CI verification.",
    inputSchema: {
      type: "object",
      properties: {
        source: { type: "string", description: "UCAN config or verifier source code (max 64 KiB)." },
        filename: { type: "string", description: "Virtual artifact path for SARIF locations." }
      }
    }
  }
];

function jsonResp(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: JSON_HEADERS });
}

function rpcOk(id, result) {
  return jsonResp({ jsonrpc: "2.0", id: id ?? null, result }, 200);
}

function rpcErr(id, code, message, status = 200) {
  return jsonResp({ jsonrpc: "2.0", id: id ?? null, error: { code, message } }, status);
}

export function onRequestGet() {
  return new Response(
    JSON.stringify({ ok: false, error: "METHOD_NOT_ALLOWED", hint: "Send JSON-RPC 2.0 POST requests to /mcp." }),
    { status: 405, headers: { ...JSON_HEADERS, Allow: "POST" } }
  );
}

export async function onRequestPost(context) {
  const req = context.request;
  const raw = await req.text();
  if (utf8ByteLength(raw) > MAX_SOURCE_BYTES) {
    return rpcErr(null, -32600, "PAYLOAD_TOO_LARGE", 413);
  }

  let msg;
  try {
    msg = JSON.parse(raw);
  } catch (err) {
    return rpcErr(null, -32700, `PARSE_ERROR:${err?.message || "invalid_json"}`, 400);
  }

  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return rpcErr(msg?.id ?? null, -32600, "INVALID_REQUEST", 400);
  }

  const id = msg.id ?? null;
  const method = msg.method;
  const params = msg.params ?? {};

  if (method === "initialize") {
    return rpcOk(id, {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: { tools: {} },
      serverInfo: {
        name: "filucan-mcp",
        version: ENGINE_VERSION,
        ecosystem: ECOSYSTEM_ID,
        rulesCount: FILUCAN_RULES.length
      }
    });
  }

  if (method === "notifications/initialized" || method === "ping") {
    return rpcOk(id, { ok: true });
  }

  if (method === "tools/list") {
    return rpcOk(id, { tools: TOOLS });
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments ?? {};
    try {
      let data;
      if (name === "analyze_ucan_spec") {
        const src = typeof args.source === "string" && args.source.length > 0 ? args.source : DEMO_SPEC;
        const fn = typeof args.filename === "string" && args.filename.length > 0 ? args.filename : "demo_ucan_spec.py";
        data = analyzeUcanSpec(src, fn);
      } else if (name === "encode_eip712_varsig") {
        data = encodeEip712VarsigEnvelope(args);
      } else if (name === "verify_ucan_chain") {
        if (!Array.isArray(args.delegations) && !args.invocation) {
          data = buildDemoFilecoinPayAgentFlow();
        } else {
          const chainResult = verifyUcanChain(args);
          let receiptResult = null;
          if (args.receipt) {
            const leafMax = args.delegations?.[args.delegations.length - 1]?.cap?.nb?.maxUsdfc ?? Infinity;
            receiptResult = verifyUcanReceipt({
              invocation: args.invocation,
              invocationCid: chainResult.invocationCid,
              receipt: args.receipt,
              priorSpentUsdfc: args.priorSpentUsdfc ?? 0,
              delegatedMaxUsdfc: leafMax
            });
          }
          data = { chainResult, receiptResult };
        }
      } else if (name === "export_interop_vectors") {
        data = evaluateInteropSuite();
      } else if (name === "generate_sarif_report") {
        const src = typeof args.source === "string" && args.source.length > 0 ? args.source : DEMO_SPEC;
        const fn = typeof args.filename === "string" && args.filename.length > 0 ? args.filename : "demo_ucan_spec.py";
        data = toSarifReport(analyzeUcanSpec(src, fn));
      } else {
        return rpcErr(id, -32601, `UNKNOWN_TOOL:${name}`, 200);
      }

      return rpcOk(id, {
        content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
        structuredContent: data,
        isError: false
      });
    } catch (err) {
      return rpcOk(id, {
        content: [{ type: "text", text: JSON.stringify({ error: err?.message || String(err) }) }],
        isError: true
      });
    }
  }

  return rpcErr(id, -32601, `METHOD_NOT_FOUND:${method}`, 200);
}
