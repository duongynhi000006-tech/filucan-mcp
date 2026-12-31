// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { checkCloudflareHeadersSyntax, checkWorkersPurity } from "../scripts/verify_filucan_integrity.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(STAGE_ROOT, "bin", "filucan-mcp.mjs");

test("CLI varsig, verify-chain, and vectors subcommands execute cleanly", () => {
  for (const args of [["varsig", "delegation"], ["verify-chain"], ["vectors"]]) {
    const res = spawnSync(process.execPath, [CLI_PATH, ...args], { encoding: "utf8" });
    assert.equal(res.status, 0, `CLI ${args.join(" ")} failed: ${res.stderr}`);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed && typeof parsed === "object");
  }
});

test("Cloudflare Pages _headers syntax validator rejects block comments and accepts stage _headers", () => {
  const actual = fs.readFileSync(path.join(STAGE_ROOT, "public", "_headers"), "utf8");
  assert.equal(checkCloudflareHeadersSyntax(actual).ok, true);

  const badBlock = "/* comment */\n/*\n  X-Content-Type-Options: nosniff\n";
  assert.equal(checkCloudflareHeadersSyntax(badBlock).ok, false);
});

test("Workers purity validator confirms 0 node: imports and 0 Buffer references in lib/ and functions/", () => {
  const res = checkWorkersPurity(STAGE_ROOT);
  assert.equal(res.ok, true, res.errors.join(", "));
});

test("Exported JSON interop test vector file matches 18-vector schema", () => {
  const vecPath = path.join(STAGE_ROOT, "specs", "ucan_interop_test_vectors_v1.json");
  const data = JSON.parse(fs.readFileSync(vecPath, "utf8"));
  assert.equal(data.schemaVersion, "1.0.0");
  assert.equal(data.vectors.length, 18);
  assert.equal(data.summary.interopVectorsPassed, 18);
  assert.equal(data.summary.allPassed, true);
});

test("Filecoin ProPGF 1505 portal payload satisfies exact live form constraints", () => {
  const payload = JSON.parse(
    fs.readFileSync(path.join(STAGE_ROOT, "docs", "filpgf_1505_portal_payload.json"), "utf8")
  );
  assert.equal(payload.programId, "1505");
  assert.equal(
    payload.fields.field_1794992165408_8k4cbgt[0],
    "RFP 3: Bridging UCAN to Mainstream Web3, On-Chain Execution and AI Agents"
  );
  const words = payload.fields.field_1794992165409_w32znxi.trim().split(/\s+/).length;
  assert.ok(words <= 400, `Project Approach word count ${words} exceeds 400`);
  assert.equal(payload.fields.field_1794991548981_52fpdz4.length, 3);
  const total = payload.fields.field_1794991548981_52fpdz4.reduce((a, m) => a + Number(m.funding), 0);
  assert.equal(total, 30000);
});

test("1-Page Proposal PDF is pure ASCII (0 bytes > 0x7F) and single page", () => {
  const buf = fs.readFileSync(path.join(STAGE_ROOT, "public", "FilUCAN_Filecoin_RFP3_1Page_Proposal.pdf"));
  for (let i = 0; i < buf.length; i++) {
    assert.ok(buf[i] <= 0x7f, `Non-ASCII byte at ${i}: 0x${buf[i].toString(16)}`);
  }
  const text = buf.toString("ascii");
  assert.ok(text.startsWith("%PDF-1.4"));
  assert.ok(text.includes("/Count 1"));
  assert.ok(text.trimEnd().endsWith("%%EOF"));
});
