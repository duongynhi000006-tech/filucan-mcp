#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Stage 1 integrity, Cloudflare Pages Workers purity, _headers syntax, PDF ASCII & portal schema verifier.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");

const FORBIDDEN_TOP = new Set([".git", ".wrangler", "wrangler.toml", "node_modules", ".env"]);

function walkRelativeFiles(dir, base = dir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (FORBIDDEN_TOP.has(entry.name)) {
      throw new Error(`FORBIDDEN_ARTIFACT_PRESENT:${entry.name}`);
    }
    const full = path.join(dir, entry.name);
    const rel = path.relative(base, full).replace(/\\/g, "/");
    if (entry.isDirectory()) {
      walkRelativeFiles(full, base, acc);
    } else if (entry.isFile()) {
      acc.push(rel);
    } else {
      throw new Error(`NON_REGULAR_FILE:${rel}`);
    }
  }
  return acc.sort();
}

function sha256File(fullPath) {
  return crypto.createHash("sha256").update(fs.readFileSync(fullPath)).digest("hex");
}

export function checkCloudflareHeadersSyntax(content) {
  const errors = [];
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed) continue;
    // Block comments /* ... */ are NOT valid comments in Cloudflare Pages _headers!
    // Only route pattern "/*" alone on a line is valid.
    if (trimmed.includes("*/") || (trimmed.startsWith("/*") && trimmed !== "/*")) {
      errors.push(`LINE_${i + 1}_BLOCK_COMMENT_FORBIDDEN:${trimmed}`);
    }
    if (trimmed.startsWith("//")) {
      errors.push(`LINE_${i + 1}_SLASH_COMMENT_FORBIDDEN:${trimmed}`);
    }
  }
  if (!content.includes("default-src 'none'")) {
    errors.push("MISSING_STRICT_CSP_DEFAULT_SRC_NONE");
  }
  if (!content.includes("/FilUCAN_Filecoin_RFP3_1Page_Proposal.pdf")) {
    errors.push("MISSING_PDF_HEADER_ROUTE");
  }
  if (!content.includes("Content-Type: application/pdf")) {
    errors.push("MISSING_PDF_CONTENT_TYPE");
  }
  return { ok: errors.length === 0, errors };
}

export function checkWorkersPurity(stageRoot = STAGE_ROOT) {
  const errors = [];
  const checkDirs = ["lib", "functions"];
  for (const sub of checkDirs) {
    const dir = path.join(stageRoot, sub);
    for (const entry of fs.readdirSync(dir)) {
      const full = path.join(dir, entry);
      if (!fs.statSync(full).isFile()) continue;
      const text = fs.readFileSync(full, "utf8");
      if (/from\s+["']node:/.test(text) || /require\s*\(\s*["']node:/.test(text)) {
        errors.push(`NODE_BUILTIN_IMPORT_IN_${sub}/${entry}`);
      }
      if (/\bBuffer\b/.test(text)) {
        errors.push(`BUFFER_GLOBAL_IN_${sub}/${entry}`);
      }
    }
  }
  return { ok: errors.length === 0, errors };
}

function main() {
  const files = walkRelativeFiles(STAGE_ROOT);
  const nonSumFiles = files.filter((f) => f !== "SHA256SUMS.txt");

  // 1. Workers runtime purity
  const purity = checkWorkersPurity(STAGE_ROOT);
  if (!purity.ok) throw new Error(`WORKERS_PURITY_FAILED:${purity.errors.join(",")}`);

  // 2. Cloudflare Pages _headers syntax
  const headersText = fs.readFileSync(path.join(STAGE_ROOT, "public", "_headers"), "utf8");
  const headersCheck = checkCloudflareHeadersSyntax(headersText);
  if (!headersCheck.ok) throw new Error(`HEADERS_SYNTAX_FAILED:${headersCheck.errors.join(",")}`);

  // 3. Static HTML zero-script / zero-DOM-sink check
  const htmlText = fs.readFileSync(path.join(STAGE_ROOT, "public", "index.html"), "utf8");
  if (/<script\b/i.test(htmlText) || /\bon[a-z]+\s*=/i.test(htmlText) || /\b(?:innerHTML|eval\(|document\.write)\b/.test(htmlText)) {
    throw new Error("INDEX_HTML_UNSAFE_SCRIPT_OR_SINK");
  }

  // 4. Pure-ASCII 1-page PDF check
  const pdfBuf = fs.readFileSync(path.join(STAGE_ROOT, "public", "FilUCAN_Filecoin_RFP3_1Page_Proposal.pdf"));
  let nonAscii = 0;
  for (let i = 0; i < pdfBuf.length; i++) {
    if (pdfBuf[i] > 0x7f) nonAscii++;
  }
  const pdfAscii = pdfBuf.toString("ascii");
  if (nonAscii !== 0 || !pdfAscii.startsWith("%PDF-1.4") || !pdfAscii.includes("/Count 1") || !pdfAscii.trimEnd().endsWith("%%EOF")) {
    throw new Error(`PDF_CHECK_FAILED:nonAscii=${nonAscii}:bytes=${pdfBuf.length}`);
  }

  // 5. Portal payload schema checks
  const payload = JSON.parse(fs.readFileSync(path.join(STAGE_ROOT, "docs", "filpgf_1505_portal_payload.json"), "utf8"));
  const approachWords = payload.fields.field_1794992165409_w32znxi.trim().split(/\s+/).length;
  if (approachWords > 400) {
    throw new Error(`APPROACH_WORD_LIMIT_EXCEEDED:${approachWords}>400`);
  }
  const milestones = payload.fields.field_1794991548981_52fpdz4;
  const milestoneSum = milestones.reduce((s, m) => s + Number(m.funding), 0);
  if (milestones.length < 2 || milestoneSum !== Number(payload.fields.field_1794991548981_xusaf89)) {
    throw new Error(`MILESTONE_BUDGET_MISMATCH:count=${milestones.length}:sum=${milestoneSum}`);
  }

  // 6. SHA256SUMS exact parity
  const sumsPath = path.join(STAGE_ROOT, "SHA256SUMS.txt");
  const sumLines = fs.readFileSync(sumsPath, "utf8").trim().split(/\r?\n/).filter(Boolean);
  const recorded = new Map();
  for (const line of sumLines) {
    const m = line.match(/^([0-9a-f]{64})\s{2}(.+)$/);
    if (!m) throw new Error(`MALFORMED_SHA256SUMS_LINE:${line}`);
    recorded.set(m[2], m[1]);
  }
  if (recorded.size !== nonSumFiles.length) {
    throw new Error(`SHA256SUMS_COUNT_MISMATCH:recorded=${recorded.size}:actual=${nonSumFiles.length}`);
  }
  for (const rel of nonSumFiles) {
    const expected = recorded.get(rel);
    if (!expected) throw new Error(`MISSING_FROM_SHA256SUMS:${rel}`);
    const actual = sha256File(path.join(STAGE_ROOT, rel));
    if (actual !== expected) throw new Error(`SHA256_MISMATCH:${rel}:${actual}!=${expected}`);
  }

  const sumsSha = sha256File(sumsPath);
  const totalBytes = files.reduce((acc, rel) => acc + fs.statSync(path.join(STAGE_ROOT, rel)).size, 0);
  console.log(JSON.stringify({
    ok: true,
    stage: path.basename(STAGE_ROOT),
    fileCount: files.length,
    verifiedNonSumFiles: nonSumFiles.length,
    totalBytes,
    sha256SumsSha: sumsSha,
    pdfBytes: pdfBuf.length,
    pdfNonAsciiBytes: nonAscii,
    approachWordCount: approachWords,
    milestoneSumUsdc: milestoneSum,
    workersPure: true,
    headersValid: true
  }, null, 2));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
