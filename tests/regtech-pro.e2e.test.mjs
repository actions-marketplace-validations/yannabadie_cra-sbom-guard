import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

function runCli(args, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, { env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => { stdout += d.toString("utf8"); });
    child.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
    child.on("error", reject);
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const ENTRY = path.join(REPO_ROOT, "src", "scan.mjs");
const E2E_HMAC_SECRET = "placeholder_e2e_hmac_secret_cra_sbom";

function signTestKey(sid = "cs_test_crasbom001") {
  const now = Math.floor(Date.now() / 1000);
  const payload = { v: 1, sid, plan: "pack500", cap: 500, act: "all", iat: now - 10, exp: now + 3600 };
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sigB64 = crypto
    .createHmac("sha256", E2E_HMAC_SECRET)
    .update(`regtech_live.${payloadB64}`)
    .digest("base64url");
  return `regtech_live_${payloadB64}.${sigB64}`;
}

function startMockEndpoints() {
  const validKey = signTestKey();
  const certifyRequests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");

      if (req.url === "/mock/kev.json") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            catalogVersion: "2026.12.02-mock",
            dateReleased: "2026-12-02",
            vulnerabilities: [
              {
                cveID: "CVE-2021-44228",
                vendorProject: "Apache",
                product: "Log4j",
                vulnerabilityName: "Log4Shell",
                dateAdded: "2021-12-10",
                dueDate: "2021-12-24",
                requiredAction: "Patch immediately",
              },
            ],
          })
        );
        return;
      }

      if (req.url === "/mock/osv/querybatch" && req.method === "POST") {
        const body = rawBody ? JSON.parse(rawBody) : { queries: [] };
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            results: (body.queries || []).map((q) =>
              q.package?.name === "lodash" ? { vulns: [{ id: "GHSA-lodash-mock-1" }] } : { vulns: [] }
            ),
          })
        );
        return;
      }

      if (req.url && req.url.startsWith("/mock/osv/vulns/")) {
        const id = decodeURIComponent(req.url.slice("/mock/osv/vulns/".length));
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            id,
            aliases: ["CVE-2021-23337"],
            summary: "Command injection in lodash template",
            database_specific: { severity: "HIGH" },
            affected: [{ ranges: [{ events: [{ fixed: "4.17.21" }] }] }],
          })
        );
        return;
      }

      if (req.url === "/v1/regtech/certify" && req.method === "POST") {
        const body = rawBody ? JSON.parse(rawBody) : {};
        certifyRequests.push({ auth: req.headers.authorization || "", body });

        if (req.headers.authorization !== `Bearer ${validKey}`) {
          res.writeHead(402, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              error: "payment_required",
              checkout_url: `http://127.0.0.1:${server.address().port}/v1/regtech/buy?action=cra-sbom-guard&source=ci_402`,
            })
          );
          return;
        }
        const issuedAt = new Date().toISOString();
        const enrichedPackages = (body.packages || []).map((p) => ({
          ecosystem: p.ecosystem,
          packageName: p.name,
          version: p.version,
          licenses: ["MIT"],
          vulnerabilityCount: p.name === "lodash" ? 1 : 0,
          craArt14Flag: p.name === "lodash",
        }));
        const canonicalBody = JSON.stringify({
          action: body.action,
          issuedAt,
          findingsCount: (body.findings || []).length,
          enrichedCount: enrichedPackages.length,
        });
        const payloadSha256 = crypto.createHash("sha256").update(canonicalBody).digest("hex");
        const signature = crypto.createHmac("sha256", E2E_HMAC_SECRET).update(canonicalBody).digest("hex");
        const certificate = {
          verified: true,
          certificateId: `cert_${payloadSha256.slice(0, 16)}`,
          action: body.action,
          issuedAt,
          payloadSha256,
          signatureAlgorithm: "HMAC-SHA256",
          signature,
          signaturePreview: `${signature.slice(0, 16)}...`,
          plan: "pack500",
          cap: 500,
          enrichmentSummary: `${enrichedPackages.length} package(s) enriched via /v1/oss-cra-security`,
          findings: body.findings || [],
          enrichedPackages,
        };
        const sarif = {
          $schema: "https://json.schemastore.org/sarif-2.1.0.json",
          version: "2.1.0",
          runs: [
            {
              tool: { driver: { name: body.action, version: body.toolVersion || "1.1.0" } },
              results: (body.findings || []).map((f) => ({
                ruleId: f.ruleId || "CRA-OSV",
                level: "error",
                message: { text: f.message || "Vuln" },
              })),
            },
          ],
        };
        const printableHtml = `<!doctype html><html><body><h1>${certificate.certificateId}</h1></body></html>`;
        res.writeHead(200, { "Content-Type": "application/json", "X-RegTech-Cert-SHA256": payloadSha256 });
        res.end(JSON.stringify({ certificate, sarif, printableHtml }));
        return;
      }

      res.writeHead(404);
      res.end();
    });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${port}`, validKey, certifyRequests });
    });
  });
}

function parseGithubOutputs(filePath) {
  const out = {};
  for (const line of fs.readFileSync(filePath, "utf8").split(/\r?\n/)) {
    const idx = line.indexOf("=");
    if (idx > 0) out[line.slice(0, idx)] = line.slice(idx + 1);
  }
  return out;
}

test("E2E cra-sbom-guard v1.1.0: (1) free MIT mode, (2) certified mode with SARIF/JSON/HTML + package enrichment, (3) non-blocking HTTP 402 fallback", async () => {
  const mock = await startMockEndpoints();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cra-e2e-"));

  try {
    const projectDir = path.join(tmpDir, "proj");
    fs.mkdirSync(projectDir, { recursive: true });
    fs.writeFileSync(
      path.join(projectDir, "package.json"),
      JSON.stringify({ name: "demo-cra", version: "1.0.0", dependencies: { lodash: "4.17.20" } })
    );

    const mockFeedEnv = {
      CRA_CISA_KEV_URL: `${mock.baseUrl}/mock/kev.json`,
      CRA_OSV_BATCH_URL: `${mock.baseUrl}/mock/osv/querybatch`,
      CRA_OSV_VULN_URL: `${mock.baseUrl}/mock/osv/vulns/`,
    };

    // (1) Free MIT mode without api-key
    const out1 = path.join(tmpDir, "out1.txt");
    const sum1 = path.join(tmpDir, "sum1.md");
    const sbom1 = path.join(tmpDir, "run1", "sbom.cdx.json");
    const rep1 = path.join(tmpDir, "run1", "cra-report.json");
    fs.writeFileSync(out1, "");
    fs.writeFileSync(sum1, "");

    const res1 = await runCli(
      [ENTRY, projectDir, "--sbom", sbom1, "--report", rep1, "--api-endpoint", mock.baseUrl],
      { ...process.env, ...mockFeedEnv, GITHUB_OUTPUT: out1, GITHUB_STEP_SUMMARY: sum1 }
    );
    assert.equal(res1.status, 0);
    assert.equal(mock.certifyRequests.length, 0);
    assert.ok(fs.existsSync(sbom1));
    assert.ok(fs.existsSync(rep1));
    const parsedOut1 = parseGithubOutputs(out1);
    assert.equal(parsedOut1["audit-sha256"], "");
    assert.equal(parsedOut1["sarif-path"], "");
    assert.equal(parsedOut1["components-count"], "1");
    assert.equal(parsedOut1["vuln-count"], "1");
    const sum1Text = fs.readFileSync(sum1, "utf8");
    assert.ok(sum1Text.includes("/v1/regtech/buy?action=cra-sbom-guard&source=step_summary"));
    assert.ok(sum1Text.includes("up to 10 packages/scan"));

    // (2) Certified mode with valid regtech_live_... key + package enrichment
    const out2 = path.join(tmpDir, "out2.txt");
    const sum2 = path.join(tmpDir, "sum2.md");
    const sbom2 = path.join(tmpDir, "run2", "sbom.cdx.json");
    const rep2 = path.join(tmpDir, "run2", "cra-report.json");
    const sarif2 = path.join(tmpDir, "run2", "cra.sarif");
    fs.writeFileSync(out2, "");
    fs.writeFileSync(sum2, "");

    const res2 = await runCli(
      [
        ENTRY,
        projectDir,
        "--sbom",
        sbom2,
        "--report",
        rep2,
        "--api-key",
        mock.validKey,
        "--sarif",
        sarif2,
        "--api-endpoint",
        mock.baseUrl,
      ],
      { ...process.env, ...mockFeedEnv, GITHUB_OUTPUT: out2, GITHUB_STEP_SUMMARY: sum2 }
    );
    assert.equal(res2.status, 0);
    assert.equal(mock.certifyRequests.length, 1);
    assert.equal(mock.certifyRequests[0].body.packages.length, 1);
    assert.equal(mock.certifyRequests[0].body.packages[0].name, "lodash");
    assert.ok(fs.existsSync(sarif2));
    const certJsonPath = path.join(tmpDir, "run2", "cra-sbom-guard-certified-audit.json");
    assert.ok(fs.existsSync(certJsonPath));
    assert.ok(fs.existsSync(path.join(tmpDir, "run2", "cra-sbom-guard-certified-audit.html")));
    const certObj = JSON.parse(fs.readFileSync(certJsonPath, "utf8"));
    assert.equal(certObj.enrichedPackages.length, 1);
    const sarifObj = JSON.parse(fs.readFileSync(sarif2, "utf8"));
    assert.equal(sarifObj.version, "2.1.0");
    assert.equal(sarifObj.runs[0].tool.driver.name, "cra-sbom-guard");
    const parsedOut2 = parseGithubOutputs(out2);
    assert.match(parsedOut2["audit-sha256"], /^[a-f0-9]{64}$/);
    assert.equal(parsedOut2["sarif-path"], sarif2);

    // (3) Non-blocking HTTP 402 fallback
    const out3 = path.join(tmpDir, "out3.txt");
    const sum3 = path.join(tmpDir, "sum3.md");
    const sbom3 = path.join(tmpDir, "run3", "sbom.cdx.json");
    const rep3 = path.join(tmpDir, "run3", "cra-report.json");
    const sarif3 = path.join(tmpDir, "run3", "cra.sarif");
    fs.writeFileSync(out3, "");
    fs.writeFileSync(sum3, "");

    const res3 = await runCli(
      [
        ENTRY,
        projectDir,
        "--sbom",
        sbom3,
        "--report",
        rep3,
        "--api-key",
        "regtech_live_bad.sig",
        "--sarif",
        sarif3,
        "--api-endpoint",
        mock.baseUrl,
      ],
      { ...process.env, ...mockFeedEnv, GITHUB_OUTPUT: out3, GITHUB_STEP_SUMMARY: sum3 }
    );
    assert.equal(res3.status, 0);
    assert.ok(fs.existsSync(sbom3));
    assert.ok(fs.existsSync(rep3));
    assert.equal(fs.existsSync(sarif3), false);
    assert.ok(res3.stdout.includes("HTTP 402"));
    const parsedOut3 = parseGithubOutputs(out3);
    assert.equal(parsedOut3["audit-sha256"], "");
    assert.equal(parsedOut3["sarif-path"], "");
  } finally {
    await new Promise((r) => mock.server.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
