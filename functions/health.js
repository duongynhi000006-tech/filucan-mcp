// SPDX-License-Identifier: MIT
import {
  ECOSYSTEM_ID,
  ENGINE_VERSION,
  FILUCAN_RULES,
  encodeVarsigHeader
} from "../lib/filucan_engine.mjs";

export function onRequestGet() {
  const payload = {
    ok: true,
    service: "filucan-mcp",
    version: ENGINE_VERSION,
    ecosystem: ECOSYSTEM_ID,
    rfp: "Filecoin ProPGF R&D RFP 3: Bridging UCAN to Mainstream Web3, On-Chain Execution and AI Agents",
    runtime: "cloudflare-pages-web-standard",
    toolsCount: 5,
    rulesCount: FILUCAN_RULES.length,
    interopVectorsCount: 18,
    varsigProfiles: {
      eip712: encodeVarsigHeader("eip712-secp256k1").hex,
      webauthnEs256: encodeVarsigHeader("webauthn-es256").hex
    },
    proposalPdf: "/FilUCAN_Filecoin_RFP3_1Page_Proposal.pdf"
  };

  return new Response(JSON.stringify(payload), {
    status: 200,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff"
    }
  });
}
