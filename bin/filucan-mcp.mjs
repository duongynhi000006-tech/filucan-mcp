#!/usr/bin/env node
// SPDX-License-Identifier: MIT
import fs from "node:fs";
import readline from "node:readline";
import {
  analyzeUcanSpec,
  buildDemoFilecoinPayAgentFlow,
  encodeEip712VarsigEnvelope,
  toSarifReport,
  verifyUcanChain,
  verifyUcanReceipt
} from "../lib/filucan_engine.mjs";
import { evaluateInteropSuite } from "../lib/ucan_interop_vectors.mjs";
import { onRequestPost } from "../functions/mcp.js";

async function runStdioMcp() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const fakeReq = new Request("http://localhost/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: trimmed
    });
    const resp = await onRequestPost({ request: fakeReq });
    const body = await resp.text();
    process.stdout.write(`${body}\n`);
  }
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0] || "--help";

  if (cmd === "stdio") {
    await runStdioMcp();
    return;
  }

  if (cmd === "analyze") {
    const filePath = args[1];
    if (!filePath) {
      process.stderr.write("Usage: filucan-mcp analyze <file>\n");
      process.exitCode = 2;
      return;
    }
    const source = fs.readFileSync(filePath, "utf8");
    const report = analyzeUcanSpec(source, filePath);
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    process.exitCode = report.findingCount === 0 ? 0 : 1;
    return;
  }

  if (cmd === "sarif") {
    const filePath = args[1];
    if (!filePath) {
      process.stderr.write("Usage: filucan-mcp sarif <file>\n");
      process.exitCode = 2;
      return;
    }
    const source = fs.readFileSync(filePath, "utf8");
    const sarif = toSarifReport(analyzeUcanSpec(source, filePath));
    process.stdout.write(`${JSON.stringify(sarif, null, 2)}\n`);
    process.exitCode = 0;
    return;
  }

  if (cmd === "varsig") {
    const kind = args[1] === "invocation" ? "invocation" : "delegation";
    const env = encodeEip712VarsigEnvelope({ kind });
    process.stdout.write(`${JSON.stringify(env, null, 2)}\n`);
    process.exitCode = 0;
    return;
  }

  if (cmd === "verify-chain") {
    const filePath = args[1];
    if (!filePath) {
      const demo = buildDemoFilecoinPayAgentFlow();
      process.stdout.write(`${JSON.stringify(demo, null, 2)}\n`);
      process.exitCode = demo.chainResult.valid && demo.receiptResult.valid ? 0 : 1;
      return;
    }
    const payload = JSON.parse(fs.readFileSync(filePath, "utf8"));
    const chainResult = verifyUcanChain(payload);
    const receiptResult = payload.receipt
      ? verifyUcanReceipt({
          invocation: payload.invocation,
          invocationCid: chainResult.invocationCid,
          receipt: payload.receipt,
          priorSpentUsdfc: payload.priorSpentUsdfc ?? 0,
          delegatedMaxUsdfc: payload.delegations?.[payload.delegations.length - 1]?.cap?.nb?.maxUsdfc ?? Infinity
        })
      : null;
    process.stdout.write(`${JSON.stringify({ chainResult, receiptResult }, null, 2)}\n`);
    const ok = chainResult.valid && (!receiptResult || receiptResult.valid);
    process.exitCode = ok ? 0 : 1;
    return;
  }

  if (cmd === "vectors") {
    const suite = evaluateInteropSuite();
    process.stdout.write(`${JSON.stringify(suite, null, 2)}\n`);
    process.exitCode = suite.allPassed ? 0 : 1;
    return;
  }

  process.stdout.write(
    [
      "FilUCAN-MCP v1.0.0 — Filecoin ProPGF R&D RFP 3 UCAN / EIP-712 / WebAuthn / Receipt Verifier",
      "Commands:",
      "  filucan-mcp analyze <file>       Run 16 static UCAN/varsig/receipt rules (FU-01..FU-16)",
      "  filucan-mcp sarif <file>         Emit OASIS SARIF 2.1.0 JSON report",
      "  filucan-mcp varsig [delegation|invocation]  Encode EIP-712 varsig envelope + Keccak-256 digest",
      "  filucan-mcp verify-chain [json]  Verify delegation chain + Filecoin Pay USDFC receipt (default: demo flow)",
      "  filucan-mcp vectors              Run 18 cross-language interop vectors + 12 static unit fixtures",
      "  filucan-mcp stdio                Start JSON-RPC 2.0 MCP server over stdin/stdout"
    ].join("\n") + "\n"
  );
  process.exitCode = 0;
}

main().catch((err) => {
  process.stderr.write(`${err?.stack || err}\n`);
  process.exitCode = 1;
});
