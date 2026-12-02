/**
 * RegTech Pro — Shared Zero-Dependency Monetization & Certification Helper (Node 20+)
 *
 * Used across the 4 EU RegTech GitHub Actions:
 *   - battery-dpp-check
 *   - accessikit-eaa-rgaa
 *   - ai-act-art50-guard
 *   - cra-sbom-guard
 *
 * Strictly non-blocking & MIT-safe:
 *   - Without `api-key`: 0 network calls, local MIT report & exit codes 100% preserved.
 *   - With `api-key`: calls POST /v1/regtech/certify for SHA-256 + HMAC-SHA256 signed JSON,
 *     SARIF 2.1.0, printable A4 HTML/PDF report (plus live CVE/SPDX enrichment up to 10 packages/scan on cra-sbom-guard).
 *   - On HTTP 402 / non-2xx / network timeout: logs a non-blocking ::warning:: and falls back cleanly.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const DEFAULT_API_BASE =
  "https://eu-public-intelligence-worker.eu-us-opendata-worker.workers.dev";

/**
 * Emit GitHub Actions PR annotations (::error / ::warning / ::notice).
 * Free MIT mode emits up to Top 3 critical findings + a single notice CTA; certified mode emits all.
 */
export function emitPrAnnotations(actionSlug, findings = [], isPro = false, options = {}) {
  const apiBase = String(options.apiBase || DEFAULT_API_BASE).replace(/\/+$/, "");
  const quiet = Boolean(options.quiet);
  const log = typeof options.log === "function" ? options.log : console.log;
  const list = Array.isArray(findings) ? findings : [];
  const maxAnnotations = isPro ? list.length : 3;
  const shown = list.slice(0, maxAnnotations);
  const lines = [];

  for (const f of shown) {
    const level = /CRITICAL|ERROR|HIGH/i.test(String(f.severity || "ERROR")) ? "error" : "warning";
    const fileProp = f.file ? ` file=${String(f.file).replace(/[:,%\r\n]/g, "_")}` : "";
    const lineProp = Number.isInteger(f.line) && f.line > 0 ? `,line=${f.line}` : "";
    const msg = `[${actionSlug}][${f.ruleId || "rule"}] ${String(f.message || "").replace(/[\r\n]+/g, " ")}`;
    lines.push(`::${level}${fileProp}${lineProp}::${msg}`);
  }

  if (!isPro && list.length > 3) {
    const remaining = list.length - 3;
    const buyUrl = `${apiBase}/v1/regtech/buy?action=${encodeURIComponent(actionSlug)}&source=ci_annotation`;
    const enrichSuffix =
      actionSlug === "cra-sbom-guard" ? " & live CVE/SPDX enrichment (up to 10 packages/scan)" : "";
    lines.push(
      `::notice::[${actionSlug}] +${remaining} additional compliance finding(s) detected. Unlock SHA-256 certified audit report (PDF/JSON/SARIF 2.1.0)${enrichSuffix} (29 EUR one-shot / 500 scans): ${buyUrl}`
    );
  }

  if (!quiet) {
    for (const line of lines) log(line);
  }
  return lines;
}

/**
 * Render the Markdown block appended to $GITHUB_STEP_SUMMARY (free MIT CTA or certified SHA-256 attestation).
 */
export function renderMonetizationSummaryBlock({
  actionSlug,
  findings = [],
  certificate = null,
  apiBase = DEFAULT_API_BASE,
}) {
  const lines = [];
  const cleanBase = String(apiBase || DEFAULT_API_BASE).replace(/\/+$/, "");
  const buyUrl = `${cleanBase}/v1/regtech/buy?action=${encodeURIComponent(actionSlug)}&source=step_summary`;

  if (certificate && certificate.verified) {
    lines.push("### Certified Audit Attestation (RegTech Pro — SHA-256 + HMAC-SHA256)");
    lines.push("");
    lines.push("| Field | Value |");
    lines.push("|---|---|");
    lines.push(`| **Certificate ID** | \`${certificate.certificateId}\` |`);
    lines.push(`| **Timestamp (UTC)** | \`${certificate.issuedAt}\` |`);
    lines.push(`| **Payload SHA-256** | \`${certificate.payloadSha256}\` |`);
    lines.push(`| **Signature (HMAC-SHA256)** | \`${certificate.signaturePreview}\` |`);
    lines.push(`| **Plan** | \`${certificate.plan}\` (quota: \`${certificate.cap}\` scans) |`);
    if (certificate.enrichmentSummary) {
      const label =
        actionSlug === "cra-sbom-guard" ? "Live Enrichment (Worker #3)" : "Verification";
      lines.push(`| **${label}** | ${certificate.enrichmentSummary} |`);
    }
    lines.push("");
    return lines.join("\n");
  }

  const list = Array.isArray(findings) ? findings : [];
  const top3 = list.slice(0, 3);
  const hiddenCount = Math.max(0, list.length - top3.length);
  lines.push("### Top 3 Critical Compliance Gaps (Free MIT Mode)");
  lines.push("");
  if (top3.length === 0) {
    lines.push("No blocking violation detected in local quick check.");
  } else {
    lines.push("| # | File | Rule | Ref | Finding |");
    lines.push("|---:|---|---|---|---|");
    top3.forEach((f, idx) => {
      const safeMsg = String(f.message || "-").replace(/\|/g, "\\|").replace(/[\r\n]+/g, " ");
      lines.push(
        `| ${idx + 1} | \`${f.file || "-"}\` | \`${f.ruleId || "-"}\` | ${f.ref || "-"} | ${safeMsg} |`
      );
    });
  }
  lines.push("");
  lines.push("> **Need an audit-ready compliance package (ENISA / ARCOM / DGCCRF / EU Customs)?**");
  if (hiddenCount > 0) {
    lines.push(`> **+${hiddenCount} additional finding(s)** + full remediation table & SARIF 2.1.0 available in certified mode.`);
  }
  const enrichPhrase =
    actionSlug === "cra-sbom-guard"
      ? " + live OSV.dev / OpenSSF deps.dev SPDX enrichment (up to 10 packages/scan)"
      : "";
  lines.push(
    `> Unlock **timestamped SHA-256 + HMAC-SHA256 certified report (PDF/JSON/SARIF 2.1.0)**${enrichPhrase} (**29 EUR one-shot for 500 CI scans across all 4 EU RegTech Actions, valid 12 months, no subscription** — official Stripe B2B invoice with SIREN/VAT, TVA non applicable art. 293 B CGI): [**Get CI API Key ->**](${buyUrl})`
  );
  lines.push("> Store the key as `REGTECH_API_KEY` and pass `api-key: ${{ secrets.REGTECH_API_KEY }}`.");
  lines.push("");
  return lines.join("\n");
}

/**
 * Call Worker #3 POST /v1/regtech/certify when apiKey is supplied.
 * Strictly non-blocking: returns { verified: false, sarifPath: "", auditSha256: "" } on empty key, 402, non-2xx, or network error.
 */
export async function requestCertifiedAudit({
  actionSlug,
  toolVersion,
  report,
  findings = [],
  packages = [],
  apiKey = "",
  apiBase = DEFAULT_API_BASE,
  sarifOutput = "regtech-audit.sarif",
  outputDir = "",
  timeoutMs = 15000,
  quiet = false,
}) {
  const cleanKey = String(apiKey || "").trim();
  if (!cleanKey) {
    return {
      verified: false,
      certificate: null,
      sarifPath: "",
      auditSha256: "",
      certJsonPath: "",
      htmlPath: "",
      status: 0,
    };
  }

  const cleanBase = String(apiBase || DEFAULT_API_BASE).replace(/\/+$/, "");
  const endpoint = `${cleanBase}/v1/regtech/certify`;
  const payloadHash = crypto.createHash("sha256").update(JSON.stringify(report || {})).digest("hex");

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let res;
  try {
    res = await fetch(endpoint, {
      method: "POST",
      signal: controller.signal,
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Authorization: `Bearer ${cleanKey}`,
      },
      body: JSON.stringify({
        action: actionSlug,
        toolVersion,
        clientPayloadSha256: payloadHash,
        repository: process.env.GITHUB_REPOSITORY || "local",
        commitSha: process.env.GITHUB_SHA || "local",
        summary: (report && report.summary) || {},
        findings: (Array.isArray(findings) ? findings : []).slice(0, 200),
        packages: (Array.isArray(packages) ? packages : []).slice(0, 25),
      }),
    });
  } catch (err) {
    if (!quiet) {
      console.log(
        `::warning::[${actionSlug}] Certification endpoint unreachable (${err instanceof Error ? err.message : String(err)}); falling back to local MIT output.`
      );
    }
    return {
      verified: false,
      certificate: null,
      sarifPath: "",
      auditSha256: "",
      certJsonPath: "",
      htmlPath: "",
      status: 0,
      error: err instanceof Error ? err.message : String(err),
    };
  } finally {
    clearTimeout(timer);
  }

  if (res.status === 402) {
    const body = await res.json().catch(() => ({}));
    const checkoutUrl =
      body.checkout_url || `${cleanBase}/v1/regtech/buy?action=${encodeURIComponent(actionSlug)}&source=ci_402`;
    if (!quiet) {
      console.log(
        `::warning::[${actionSlug}] API key invalid or expired (HTTP 402). Get or renew your 500-scan pack at ${checkoutUrl}`
      );
    }
    return {
      verified: false,
      certificate: null,
      sarifPath: "",
      auditSha256: "",
      certJsonPath: "",
      htmlPath: "",
      status: 402,
      checkoutUrl,
    };
  }

  if (!res.ok) {
    if (!quiet) {
      console.log(
        `::warning::[${actionSlug}] Certification service returned HTTP ${res.status}; falling back to local MIT output.`
      );
    }
    return {
      verified: false,
      certificate: null,
      sarifPath: "",
      auditSha256: "",
      certJsonPath: "",
      htmlPath: "",
      status: res.status,
    };
  }

  const data = await res.json();
  const resolvedSarif = path.resolve(sarifOutput || `${actionSlug}.sarif`);
  const baseOutDir = outputDir ? path.resolve(outputDir) : path.dirname(resolvedSarif);
  fs.mkdirSync(baseOutDir, { recursive: true });

  const certJsonPath = path.join(baseOutDir, `${actionSlug}-certified-audit.json`);
  const htmlPath = path.join(baseOutDir, `${actionSlug}-certified-audit.html`);

  fs.writeFileSync(certJsonPath, JSON.stringify(data.certificate, null, 2) + "\n", "utf8");
  let writtenSarifPath = "";
  if (data.sarif) {
    fs.mkdirSync(path.dirname(resolvedSarif), { recursive: true });
    fs.writeFileSync(resolvedSarif, JSON.stringify(data.sarif, null, 2) + "\n", "utf8");
    writtenSarifPath = resolvedSarif;
  }
  if (data.printableHtml) {
    fs.writeFileSync(htmlPath, data.printableHtml, "utf8");
  }

  return {
    verified: true,
    certificate: data.certificate,
    auditSha256: (data.certificate && data.certificate.payloadSha256) || "",
    sarifPath: writtenSarifPath,
    certJsonPath,
    htmlPath,
    status: 200,
  };
}
