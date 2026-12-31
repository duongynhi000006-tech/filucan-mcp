#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Deterministic Pure-ASCII 1-Page Executive Proposal PDF Generator for Filecoin ProPGF R&D RFP 3.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");
const PDF_OUT = path.join(STAGE_ROOT, "public", "FilUCAN_Filecoin_RFP3_1Page_Proposal.pdf");

function assertPureAscii(text, label) {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code > 127 || (code < 32 && code !== 10 && code !== 13 && code !== 9)) {
      throw new Error(`NON_ASCII_IN_${label}:index=${i}:code=${code}`);
    }
  }
}

function pdfEscape(str) {
  assertPureAscii(str, "PDF_LINE");
  return str.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

function wrapText(text, maxChars) {
  const words = text.split(/\s+/).filter(Boolean);
  const lines = [];
  let cur = "";
  for (const w of words) {
    if (!cur) {
      cur = w;
    } else if (cur.length + 1 + w.length <= maxChars) {
      cur += " " + w;
    } else {
      lines.push(cur);
      cur = w;
    }
  }
  if (cur) lines.push(cur);
  return lines;
}

function buildPdfBuffer() {
  const ops = [];
  const marginX = 46;
  const pageW = 612;
  const contentW = pageW - marginX * 2;

  // Top dark-navy banner
  ops.push("0.043 0.086 0.165 rg");
  ops.push("0 714 612 78 re f");
  // Cyan accent bar
  ops.push("0.220 0.741 0.973 rg");
  ops.push("0 711 612 3 re f");

  // Header text
  ops.push("1 1 1 rg");
  ops.push("BT /F2 15 Tf 46 761 Td (" + pdfEscape("FilUCAN-MCP v1.0.0: EIP-712 / WebAuthn Varsig & UCAN Receipt Suite") + ") Tj ET");
  ops.push("0.78 0.88 0.98 rg");
  ops.push("BT /F1 9.2 Tf 46 744 Td (" + pdfEscape("Filecoin Public Goods Funding (ProPGF) R&D RFP 3: Bridging UCAN to Mainstream Web3, On-Chain Execution & AI Agents") + ") Tj ET");
  ops.push("0.55 0.85 0.98 rg");
  ops.push("BT /F1 8.5 Tf 46 727 Td (" + pdfEscape("Applicant: Nguyen Quang Huy (Solo, Vietnam) | Ask: $30,000 USDC (16w) | Phase-1 Option: $15,000 USDC (8w) | MIT License") + ") Tj ET");

  let y = 694;

  function drawSectionHeader(title) {
    if (y < 690) y -= 6;
    ops.push("0.06 0.20 0.38 rg");
    ops.push(`BT /F2 10.2 Tf ${marginX} ${y} Td (${pdfEscape(title)}) Tj ET`);
    y -= 4;
    ops.push("0.78 0.84 0.92 RG 0.6 w");
    ops.push(`${marginX} ${y} m ${marginX + contentW} ${y} l S`);
    y -= 12;
  }

  function drawParagraph(text, fontSize = 8.4, lineH = 10.8, maxChars = 106) {
    ops.push("0.12 0.16 0.22 rg");
    const lines = wrapText(text, maxChars);
    for (const line of lines) {
      ops.push(`BT /F1 ${fontSize} Tf ${marginX} ${y} Td (${pdfEscape(line)}) Tj ET`);
      y -= lineH;
    }
    y -= 3;
  }

  function drawBullet(lead, body, fontSize = 8.2, lineH = 10.4, maxChars = 101) {
    const wrapped = wrapText(`${lead} ${body}`, maxChars);
    ops.push("0.12 0.16 0.22 rg");
    for (let i = 0; i < wrapped.length; i++) {
      const prefix = i === 0 ? "- " : "  ";
      ops.push(`BT /F1 ${fontSize} Tf ${marginX + 6} ${y} Td (${pdfEscape(prefix + wrapped[i])}) Tj ET`);
      y -= lineH;
    }
    y -= 1.5;
  }

  // Section 1
  drawSectionHeader("1. Problem Gap & Direct Alignment With Filecoin R&D RFP 3");
  drawParagraph(
    "AI agents paying for Filecoin Onchain Cloud storage and Filecoin Pay USDFC rails today rely on raw private keys or unlimited ERC-20 approvals. UCAN provides attenuable, revocable, time-bound delegation, but mainstream adoption is blocked by three concrete gaps named in RFP 3: (1) wallet readability via an EIP-712 varsig codec, (2) an incomplete UCAN Receipt specification for end-to-end execution auditing, and (3) cross-language implementation drift across JS, Rust, and Go libraries. FilUCAN-MCP closes all three gaps with 100% off-chain verification and zero on-chain UCAN storage."
  );

  // Section 2
  drawSectionHeader("2. Working Prototype Already Shipped (MIT, Zero-Dependency Web Standard)");
  drawBullet(
    "Live Artifact & Repo:",
    "https://github.com/duongynhi000006-tech/filucan-mcp | Live MCP & Docs: https://filucan-mcp.pages.dev (POST /mcp, GET /health, 5 JSON-RPC 2.0 tools, pure Web-Standard Cloudflare Pages Workers runtime with zero external npm dependencies)."
  );
  drawBullet(
    "EIP-712 & WebAuthn Varsig Codec:",
    "Pure-JS Keccak-256 and SHA-256 with canonical unsigned LEB128 multicodec varsig framing (0x3401e7011b8503 for eip712-secp256k1 across FEVM chainId 314 / 314159; 0x34018024128104 for webauthn-es256 enforcing UP+UV, rpIdHash, origin, and challenge CID binding)."
  );
  drawBullet(
    "10-Invariant UCAN Lattice & Receipt Engine:",
    "Deterministically verifies principal continuity, finite nbf/exp monotonicity, resource/action attenuation, USDFC spend ceilings, railId/payee bounds, nonces, revocations, and UCAN Receipts (ran CID binding, issuer authority, exclusive ok/error union, cumulative spend cap)."
  );
  drawBullet(
    "18 Cross-Language Interop Vectors + 16 Static Rules:",
    "Machine-readable JSON test vectors (TV-01..TV-18) plus 16 static UCAN/varsig audit rules (FU-01..FU-16) with SARIF 2.1.0 output and comment-stripping immunity. Provenance: all current checks are deterministic offline unit fixtures and cryptographic test vectors, not live mainnet transactions."
  );

  // Section 3
  drawSectionHeader("3. Explicit Scope Boundaries & Cross-Language Delivery Plan");
  drawBullet(
    "In Scope (RFP 3 Exact Match):",
    "EIP-712 varsig codec & typed-data schemas; WebAuthn ES256 varsig support; finalised UCAN Receipt spec; >=40 cross-language JSON interop vectors validated against JS, Rust (rs-ucan), and Go (go-ucan) adapters; editorial PRs to UCAN core spec; off-chain Filecoin Pay USDFC AI-agent reference demo."
  );
  drawBullet(
    "Strictly Out of Scope:",
    "No production wallet or agent framework product; no new signature schemes beyond EIP-712 and WebAuthn; no on-chain Solidity UCAN verifier contracts and zero on-chain storage of delegations, invocations, or receipts."
  );

  // Section 4: Milestone & Vietnam-COL Budget Table
  drawSectionHeader("4. Milestones & Vietnam-COL Itemized Budget ($30,000 USDC Full | $15,000 USDC Phase-1 Option)");
  const rows = [
    ["M1 (W1-W5)", "160h @ $62.50/h", "$10,000 USDC", "Final EIP-712 & WebAuthn varsig multicodec spec, typed-data schemas, reference codec + CLI/MCP."],
    ["M2 (W6-W11)", "160h @ $62.50/h", "$10,000 USDC", "Final UCAN Receipt spec + >=40 cross-language interop vectors verified across JS, Rust & Go CI."],
    ["M3 (W12-W16)", "160h @ $62.50/h", "$10,000 USDC", "End-to-end Filecoin Pay USDFC AI-agent demo flow, UCAN editorial PRs, docs & v1.0.0 release."],
    ["Phase-1 Alt", "240h @ $62.50/h", "$15,000 USDC", "Optional 8-week modular track: EIP-712/WebAuthn varsig + 24 JS/Rust/Go vectors + USDFC flow."]
  ];

  // Table header
  ops.push("0.92 0.95 0.99 rg");
  ops.push(`${marginX} ${y - 3} ${contentW} 14 re f`);
  ops.push("0.06 0.20 0.38 rg");
  ops.push(`BT /F2 8.0 Tf ${marginX + 4} ${y + 1} Td (${pdfEscape("Milestone")}) Tj ET`);
  ops.push(`BT /F2 8.0 Tf ${marginX + 74} ${y + 1} Td (${pdfEscape("Effort Rate")}) Tj ET`);
  ops.push(`BT /F2 8.0 Tf ${marginX + 158} ${y + 1} Td (${pdfEscape("Amount")}) Tj ET`);
  ops.push(`BT /F2 8.0 Tf ${marginX + 228} ${y + 1} Td (${pdfEscape("Verifiable Public Deliverables (Invoice Upon Review)")}) Tj ET`);
  y -= 15;

  for (const [m, rate, amt, desc] of rows) {
    const descLines = wrapText(desc, 64);
    ops.push("0.12 0.16 0.22 rg");
    ops.push(`BT /F2 7.8 Tf ${marginX + 4} ${y} Td (${pdfEscape(m)}) Tj ET`);
    ops.push(`BT /F1 7.8 Tf ${marginX + 74} ${y} Td (${pdfEscape(rate)}) Tj ET`);
    ops.push(`BT /F2 7.8 Tf ${marginX + 158} ${y} Td (${pdfEscape(amt)}) Tj ET`);
    for (let i = 0; i < descLines.length; i++) {
      ops.push(`BT /F1 7.8 Tf ${marginX + 228} ${y - i * 9.5} Td (${pdfEscape(descLines[i])}) Tj ET`);
    }
    const rowH = Math.max(13, descLines.length * 9.5 + 4);
    ops.push("0.86 0.90 0.95 RG 0.4 w");
    ops.push(`${marginX} ${y - rowH + 8} m ${marginX + contentW} ${y - rowH + 8} l S`);
    y -= rowH;
  }

  y -= 4;
  // Section 5: Impact & Applicant Track Record
  drawSectionHeader("5. Filecoin Ecosystem Impact & Solo Execution Profile");
  drawParagraph(
    "Impacted Teams: Filecoin Onchain Cloud (FOC), Filecoin Pay / USDFC integrations, Synapse SDK developers, Storacha/UCAN library maintainers (JS, Rust, Go), and autonomous agent builders needing bounded payment permissions. Applicant: Nguyen Quang Huy (Vietnam, 100% FTE solo commitment, $0 prior Protocol Labs / Filecoin ProPGF funding, KYC & milestone-invoice ready). Contact: duongynhi000005@gmail.com | GitHub: @duongynhi000006-tech.",
    8.2,
    10.4,
    108
  );

  const finalY = Number(y.toFixed(2));
  if (finalY < 58) {
    throw new Error(`PDF_MARGIN_OVERFLOW:finalY=${finalY}<58`);
  }

  // Footer hairline & note
  ops.push("0.78 0.84 0.92 RG 0.6 w");
  ops.push(`${marginX} 38 m ${marginX + contentW} 38 l S`);
  ops.push("0.38 0.45 0.55 rg");
  ops.push(`BT /F1 7.6 Tf ${marginX} 26 Td (${pdfEscape("FilUCAN-MCP v1.0.0 | Filecoin ProPGF R&D RFP 3 Proposal | MIT Open Source | Pure-ASCII 1-Page Executive Brief")}) Tj ET`);
  ops.push(`BT /F1 7.6 Tf ${marginX + contentW - 44} 26 Td (${pdfEscape("Page 1 / 1")}) Tj ET`);

  const streamContent = ops.join("\n") + "\n";
  assertPureAscii(streamContent, "PDF_STREAM");

  const objects = [];
  objects.push("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
  objects.push("2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
  objects.push(
    "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] " +
      "/Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>\nendobj\n"
  );
  objects.push("4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n");
  objects.push("5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n");
  objects.push(`6 0 obj\n<< /Length ${Buffer.byteLength(streamContent, "ascii")} >>\nstream\n${streamContent}endstream\nendobj\n`);

  let pdf = "%PDF-1.4\n";
  const offsets = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(pdf, "ascii"));
    pdf += obj;
  }
  const xrefOffset = Buffer.byteLength(pdf, "ascii");
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += "0000000000 65535 f \n";
  for (let i = 1; i <= objects.length; i++) {
    pdf += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;

  const buf = Buffer.from(pdf, "ascii");
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] > 0x7f) {
      throw new Error(`NON_ASCII_BYTE_IN_PDF:offset=${i}:val=${buf[i]}`);
    }
  }
  return { buf, finalY };
}

const { buf, finalY } = buildPdfBuffer();
fs.mkdirSync(path.dirname(PDF_OUT), { recursive: true });
fs.writeFileSync(PDF_OUT, buf);
const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
console.log(JSON.stringify({ ok: true, out: PDF_OUT, bytes: buf.length, finalY, nonAsciiBytes: 0, sha256 }));
