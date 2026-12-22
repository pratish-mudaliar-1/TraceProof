import { test, expect, type BrowserContext, type Page } from "@playwright/test";
import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const PORT = 8199;
const BASE_URL = `http://127.0.0.1:${PORT}`;
const ROOT_DIR = path.resolve(process.cwd(), "..");
const PYTHON_EXE =
  process.platform === "win32"
    ? path.join(ROOT_DIR, ".venv", "Scripts", "python.exe")
    : path.join(ROOT_DIR, ".venv", "bin", "python");

const PASSWORDS = {
  analyst: "E2EAnalyst!2026",
  reviewer: "E2EReviewer!2026",
  auditor: "E2EAuditor!2026",
};

let tmpDir = "";
let dbPath = "";
let keysDir = "";
let shotsDir = "";
let serverProc: ChildProcess | null = null;

async function waitForHealth() {
  for (let i = 0; i < 60; i++) {
    try {
      const resp = await fetch(`${BASE_URL}/api/v1/health`);
      if (resp.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error("E2E server did not become healthy in time");
}

async function startServer() {
  serverProc = spawn(
    PYTHON_EXE,
    [
      path.join(ROOT_DIR, "tests", "e2e_server.py"),
      "--db",
      dbPath,
      "--keys",
      keysDir,
      "--port",
      String(PORT),
    ],
    {
      cwd: ROOT_DIR,
      stdio: "pipe",
    }
  );
  await waitForHealth();
}

async function stopServer() {
  if (!serverProc) return;
  const proc = serverProc;
  serverProc = null;
  proc.kill();
  await new Promise((r) => setTimeout(r, 600));
}

async function signIn(page: Page, username: keyof typeof PASSWORDS) {
  await page.goto(BASE_URL);
  await expect(page.getByText("SIMULATION • LOCAL DATA")).toBeVisible();
  await page.getByPlaceholder(/Username/i).fill(username);
  await page.getByPlaceholder(/Password/i).fill(PASSWORDS[username]);
  await page.getByTestId("btn-login").click();
  await expect(page.getByTestId("auth-role")).toContainText(username);
}

async function assertNoOverflow(page: Page) {
  const overflow = await page.evaluate(() => {
    return document.documentElement.scrollWidth > window.innerWidth + 1;
  });
  expect(overflow).toBeFalsy();
}

test.describe("TraceProof Dual-Context E2E", () => {
  test.beforeAll(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "traceproof-e2e-"));
    dbPath = path.join(tmpDir, "e2e.db");
    keysDir = path.join(tmpDir, "keys");
    shotsDir = path.join(ROOT_DIR, "runtime", "screenshots");
    fs.mkdirSync(shotsDir, { recursive: true });
    await startServer();
  });

  test.afterAll(async () => {
    await stopServer();
    if (tmpDir && fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test("full dual-browser analyst + reviewer lifecycle, restart persistence, and report verification", async ({
    browser,
  }) => {
    const errors: string[] = [];
    const analystCtx: BrowserContext = await browser.newContext({
      viewport: { width: 1366, height: 768 },
    });
    const reviewerCtx: BrowserContext = await browser.newContext({
      viewport: { width: 1366, height: 768 },
    });

    const analystPage = await analystCtx.newPage();
    const reviewerPage = await reviewerCtx.newPage();
    let ignoreNetworkDropErrors = false;
    for (const p of [analystPage, reviewerPage]) {
      p.on("console", (msg) => {
        if (msg.type() === "error") {
          const txt = msg.text();
          if (
            ignoreNetworkDropErrors &&
            (txt.includes("ERR_FAILED") || txt.includes("ERR_CONNECTION_REFUSED") || txt.includes("WebSocket"))
          ) {
            return;
          }
          errors.push(`console.error: ${txt}`);
        }
      });
      p.on("pageerror", (err) => errors.push(`pageerror: ${err.message}`));
    }

    await signIn(analystPage, "analyst");
    await signIn(reviewerPage, "reviewer");

    // 1. Default run starts in Clean Normal Baseline: pressing Play streams normal events with ZERO threats
    await analystPage.getByRole("button", { name: "20×" }).click();
    await analystPage.getByTestId("btn-play").click();
    await expect(async () => {
      const cnt = Number(await analystPage.getByTestId("kpi-accepted").textContent());
      expect(cnt).toBeGreaterThanOrEqual(4);
    }).toPass({ timeout: 10_000 });
    await expect(analystPage.getByTestId("kpi-cases")).toContainText("0");
    await expect(analystPage.getByTestId("kpi-quarantined")).toContainText("0");
    await expect(analystPage.getByTestId("human-decision-banner")).toHaveCount(0);

    // 1b. Open Attack Studio, verify comparison matrix, and inject Full 3-Stage Exfiltration Chain live!
    await analystPage.getByTestId("btn-open-attack-studio").click();
    await expect(analystPage.getByText(/Normal Operations Active/i)).toBeVisible();
    await expect(analystPage.getByText(/Threat Comparison Matrix/i)).toBeVisible();
    await analystPage.getByTestId("btn-inject-full_attack_chain").click();
    await expect(analystPage.getByTestId("threat-injection-result")).toBeVisible();

    await analystPage.getByLabel("Workspace sections").getByRole("link", { name: /Overview/i }).click();
    await expect(analystPage.getByTestId("human-decision-banner")).toBeVisible();
    await expect(analystPage.getByTestId("kpi-quarantined")).toContainText("0");
    await expect(analystPage.getByTestId("incident-graph")).toHaveAttribute("data-approved", "false");
    // Click an actor/session node and an edge in the graph to confirm full click-to-inspect works
    await analystPage.locator('.react-flow__node[data-id="session:S501"]').click();
    await expect(analystPage.getByTestId("graph-inspector-panel")).toContainText("SESSION: S501");
    await analystPage.locator(".react-flow__edge").first().click({ force: true });
    await expect(analystPage.getByTestId("graph-inspector-panel")).toContainText("Graph Link:");
    await assertNoOverflow(analystPage);

    // Keep streaming background telemetry past injected events when Play is active
    await expect(async () => {
      const cnt = Number(await analystPage.getByTestId("kpi-accepted").textContent());
      expect(cnt).toBeGreaterThan(7);
    }).toPass({ timeout: 10_000 });
    await analystPage.getByTestId("btn-pause").click();

    await analystPage.screenshot({
      path: path.join(shotsDir, "01-overview-1366x768.png"),
      fullPage: true,
    });

    // Zero effects before review: check Recovery resources
    await analystPage.getByRole("link", { name: /Recovery/i }).click();
    await expect(analystPage.getByTestId("resource-S501")).toContainText("active");
    await expect(analystPage.getByTestId("resource-WS-07")).toContainText("active");

    // Verify Evidence -> Inspect drawer & ML-DSA-65 reverify works visibly
    await analystPage.getByRole("link", { name: /Evidence/i }).click();
    await analystPage.locator('[data-testid^="btn-inspect-packet-"]').first().click();
    await expect(analystPage.getByTestId("packet-detail-drawer")).toBeVisible();
    await analystPage.getByTestId("btn-reverify-packet").click();
    await expect(analystPage.getByTestId("reverify-result")).toContainText("VALID");
    await analystPage.getByTestId("btn-close-packet-drawer").click();
    await expect(analystPage.getByTestId("packet-detail-drawer")).toHaveCount(0);

    // 2. Banner "Review Evidence & Propose" navigates to Incidents & brings proposal form into view
    await analystPage.getByTestId("btn-banner-review-propose").click();
    await expect(analystPage).toHaveURL(/\/incidents/);
    await expect(analystPage.getByTestId("btn-submit-proposal")).toBeVisible();
    await assertNoOverflow(analystPage);
    await analystPage.screenshot({
      path: path.join(shotsDir, "02-incidents-1366x768.png"),
      fullPage: true,
    });
    await analystPage.getByTestId("btn-submit-proposal").click();
    await expect(analystPage.getByText(/Submitted containment proposal/i)).toBeVisible();

    // 3. Reviewer sees pending request, REJECTS first -> follow-up ALLOWED
    await reviewerPage.getByRole("link", { name: /Approvals/i }).click();
    await expect(reviewerPage.getByTestId("approval-countdown")).toBeVisible();
    await assertNoOverflow(reviewerPage);
    await reviewerPage.screenshot({
      path: path.join(shotsDir, "03-approvals-pending-1366x768.png"),
      fullPage: true,
    });
    await reviewerPage
      .getByTestId("reviewer-reason-input")
      .fill("Reject branch check before containment");
    await reviewerPage
      .getByTestId("reviewer-password-input")
      .fill(PASSWORDS.reviewer);
    await reviewerPage.getByTestId("btn-reject").click();
    await expect(reviewerPage.getByText(/Committed decision 'rejected'/i)).toBeVisible();

    await analystPage.getByLabel("Workspace sections").getByRole("link", { name: /Recovery/i }).click();
    await analystPage.getByTestId("btn-followup-check").click();
    await expect(analystPage.getByTestId("followup-result").last()).toContainText("ALLOWED");

    // 4. Analyst resubmits containment -> Reviewer APPROVES -> follow-up DENIED
    await analystPage.getByLabel("Workspace sections").getByRole("link", { name: /Incidents/i }).click();
    await analystPage.getByTestId("btn-submit-proposal").click();
    await expect(analystPage.getByText(/Submitted containment proposal/i)).toBeVisible();

    await reviewerPage.reload();
    await reviewerPage.getByLabel("Workspace sections").getByRole("link", { name: /Approvals/i }).click();
    await reviewerPage
      .getByTestId("reviewer-reason-input")
      .first()
      .fill("Confirmed 3-stage evidence; approve containment");
    await reviewerPage
      .getByTestId("reviewer-password-input")
      .first()
      .fill(PASSWORDS.reviewer);
    await reviewerPage.getByTestId("btn-approve").first().click();
    await expect(reviewerPage.getByText(/Committed decision 'approved'/i)).toBeVisible();

    await analystPage.getByLabel("Workspace sections").getByRole("link", { name: /Recovery/i }).click();
    await expect(analystPage.getByTestId("resource-S501")).toContainText("revoked");
    await expect(analystPage.getByTestId("resource-WS-07")).toContainText("isolated");
    await analystPage.getByTestId("btn-followup-check").click();
    await expect(analystPage.getByTestId("followup-result").last()).toContainText("DENIED");

    // Original events remain visible after containment & graph turns approved/teal
    await analystPage.getByLabel("Workspace sections").getByRole("link", { name: /Incidents/i }).click();
    await expect(analystPage.getByText(/role_change/i).first()).toBeVisible();
    await expect(analystPage.getByTestId("incident-graph")).toHaveAttribute("data-approved", "true");

    // Disconnected client recovery: abort snapshot temporarily -> OFFLINE, then restore -> recovers
    ignoreNetworkDropErrors = true;
    await analystPage.route("**/api/v1/runs/*/snapshot", (route) => route.abort());
    await expect(analystPage.getByTestId("conn-state")).toContainText("OFFLINE");
    await expect(analystPage.getByTestId("btn-play")).toBeDisabled();
    await analystPage.unroute("**/api/v1/runs/*/snapshot");
    await expect(analystPage.getByTestId("conn-state")).not.toContainText("OFFLINE");

    // 5. Server restart preserves containment!
    await stopServer();
    await startServer();
    ignoreNetworkDropErrors = false;
    await analystPage.reload();
    await reviewerPage.reload();
    await analystPage.getByLabel("Workspace sections").getByRole("link", { name: /Recovery/i }).click();
    await expect(analystPage.getByTestId("resource-S501")).toContainText("revoked");
    await expect(analystPage.getByTestId("resource-WS-07")).toContainText("isolated");

    // 6. Health check -> monitoring -> clean interval -> separate recovery approval -> S502 allowed, S501 stays revoked
    await analystPage.getByTestId("btn-health-check").click();
    await expect(analystPage.getByText(/Action 'health_check' completed/i)).toBeVisible();
    await analystPage.getByTestId("btn-advance-clean").click();
    await expect(analystPage.getByTestId("btn-propose-recovery")).toBeVisible();
    await analystPage.getByTestId("btn-propose-recovery").click();
    await expect(analystPage.getByText(/Submitted separate recovery proposal/i)).toBeVisible();

    await reviewerPage.getByLabel("Workspace sections").getByRole("link", { name: /Approvals/i }).click();
    await reviewerPage
      .getByTestId("reviewer-reason-input")
      .first()
      .fill("Health check & clean interval verified; approve recovery");
    await reviewerPage
      .getByTestId("reviewer-password-input")
      .first()
      .fill(PASSWORDS.reviewer);
    await reviewerPage.getByTestId("btn-approve").first().click();
    await expect(reviewerPage.getByText(/Committed decision 'approved'/i)).toBeVisible();

    await analystPage.getByLabel("Workspace sections").getByRole("link", { name: /Recovery/i }).click();
    await expect(analystPage.getByTestId("resource-WS-07")).toContainText("active");
    await expect(analystPage.getByTestId("resource-S502")).toContainText("active");
    await expect(analystPage.getByTestId("resource-S501")).toContainText("revoked");
    await analystPage.screenshot({
      path: path.join(shotsDir, "04-recovery-1366x768.png"),
      fullPage: true,
    });

    // Resolve incident
    await analystPage.getByTestId("btn-resolve-incident").click();
    await expect(analystPage.getByText(/resolved with preserved/i)).toBeVisible();

    // 7. Export, download, verify report & audit chain AFTER restart
    await analystPage.getByRole("link", { name: /Audit & Reports/i }).click();
    await analystPage.getByTestId("btn-verify-audit").click();
    await expect(analystPage.getByTestId("audit-verify-result")).toContainText("VALID");

    await analystPage.getByTestId("btn-export-report").click();
    const downloadLink = analystPage.locator('[data-testid^="download-report-"]').first();
    await expect(downloadLink).toBeVisible();
    const [download] = await Promise.all([
      analystPage.waitForEvent("download"),
      downloadLink.click(),
    ]);
    const downloadedPath = path.join(tmpDir, "exported-report.zip");
    await download.saveAs(downloadedPath);

    await analystPage.getByLabel(/Report ZIP file/i).setInputFiles(downloadedPath);
    await analystPage.getByTestId("btn-verify-bundle").click();
    await expect(analystPage.getByTestId("bundle-verify-result")).toContainText("VERIFIED");
    await analystPage.screenshot({
      path: path.join(shotsDir, "05-audit-reports-1366x768.png"),
      fullPage: true,
    });

    // 8. Narrow viewport layout check (390x844)
    await analystPage.setViewportSize({ width: 390, height: 844 });
    await analystPage.getByRole("link", { name: /Overview/i }).click();
    await assertNoOverflow(analystPage);
    await analystPage.screenshot({
      path: path.join(shotsDir, "06-overview-narrow-390x844.png"),
      fullPage: true,
    });

    await analystCtx.close();
    await reviewerCtx.close();
    expect(errors).toEqual([]);
  });
});
