// Browser smoke test: logs in, visits every page, exercises key actions,
// records console errors / failed API calls and saves screenshots.
// Usage: node ui-check.mjs [baseUrl]
import { chromium } from "playwright";
import { mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

const BASE = process.argv[2] ?? "http://localhost:5173";
const OUT = fileURLToPath(new URL("./screenshots/", import.meta.url));
mkdirSync(OUT, { recursive: true });

// Use bundled Chromium when installed, otherwise an installed Edge/Chrome (BROWSER_CHANNEL=msedge|chrome).
const channel = process.env.BROWSER_CHANNEL;
const browser = await chromium.launch(channel ? { channel } : {});
const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
const problems = [];
page.on("console", (m) => m.type() === "error" && problems.push(`console: ${m.text()}`));
page.on("pageerror", (e) => problems.push(`pageerror: ${e.message}`));
page.on("response", (r) => {
  if (r.url().includes("/api/") && r.status() >= 500) problems.push(`HTTP ${r.status()} ${r.url()}`);
});

const shot = (name) => page.screenshot({ path: `${OUT}${name}.png`, fullPage: true });
const step = async (name, fn) => {
  try {
    await fn();
    console.log(`[PASS] ${name}`);
  } catch (e) {
    problems.push(`${name}: ${e.message.split("\n")[0]}`);
    console.log(`[FAIL] ${name}: ${e.message.split("\n")[0]}`);
    await shot(`fail-${name.replace(/\W+/g, "_")}`);
  }
};

await step("login", async () => {
  await page.goto(`${BASE}/login`);
  await shot("01-login");
  await page.getByText("Tier 1 Analyst").click();
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByText("Security Operations Dashboard").waitFor({ timeout: 15000 });
});

await step("dashboard", async () => {
  await page.getByText("Authentication trends").waitFor();
  await page.waitForTimeout(1200);
  await shot("02-dashboard");
});

await step("live operations", async () => {
  await page.getByRole("link", { name: "Live Operations" }).click();
  await page.getByText("Stream connected").waitFor({ timeout: 15000 });
  await page.getByText("Incoming alerts").waitFor();
  await page.waitForTimeout(1500);
  await shot("02b-live");
});

await step("alerts list + filters", async () => {
  await page.getByRole("link", { name: "SIEM Alerts" }).click();
  await page.getByText("Wazuh SIEM integration").waitFor();
  await page.locator("tbody tr").first().waitFor();
  await page.getByPlaceholder(/Search description/).fill("sshd");
  await page.getByRole("button", { name: "Search", exact: true }).click();
  await page.waitForTimeout(800);
  await shot("03-alerts");
});

await step("alert detail + raw log", async () => {
  await page.locator("tbody tr").first().click();
  await page.getByRole("tab", { name: "Raw log" }).waitFor();
  await page.getByRole("tab", { name: "Raw log" }).click();
  await shot("04-alert-detail");
  await page.keyboard.press("Escape");
});

await step("auth analysis", async () => {
  await page.getByRole("button", { name: "Analyse" }).click();
  await page.getByText(/overall:/).waitFor({ timeout: 20000 });
});

await step("cases list", async () => {
  await page.getByRole("link", { name: "Case Management" }).click();
  await page.locator("tbody tr").first().waitFor();
  await shot("05-cases");
});

await step("case workspace tabs", async () => {
  await page.locator("tbody tr a").first().click();
  await page.getByText("LangGraph investigation pipeline").waitFor();
  for (const tab of ["Overview", "Authentication", "MITRE ATT&CK", "Threat intel", "Knowledge", "Evidence", "Notes & history"]) {
    const t = page.getByRole("tab", { name: new RegExp(tab.replace("&", "&")) });
    if (await t.count()) {
      await t.first().click();
      await page.waitForTimeout(400);
      await shot(`06-case-${tab.replace(/\W+/g, "_").toLowerCase()}`);
    }
  }
});

await step("report viewer", async () => {
  await page.getByRole("link", { name: "Reports" }).click();
  await page.locator("tbody tr a").nth(1).click();
  await page.getByText("Executive summary").waitFor();
  await shot("07-report");
  const [dl] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Download PDF" }).click()]);
  if (!(await dl.suggestedFilename()).endsWith(".pdf")) throw new Error("PDF download name");
});

await step("knowledge base search", async () => {
  await page.getByRole("link", { name: "Knowledge Base" }).click();
  await page.getByPlaceholder(/password spraying/).fill("account compromise after brute force");
  await page.getByRole("button", { name: "Search" }).click();
  await page.getByText(/%$/).first().waitFor({ timeout: 30000 });
  await shot("08-knowledge");
});

await step("settings", async () => {
  await page.getByRole("link", { name: "Settings" }).click();
  await page.getByRole("tab", { name: "Ollama / LLM" }).click();
  await page.getByRole("button", { name: "Test connection" }).click();
  await page.getByText("Test result").waitFor({ timeout: 20000 });
  await shot("09-settings");
});

await step("assistant page", async () => {
  await page.getByRole("link", { name: "AI Assistant" }).click();
  await page.locator("button:has(.font-mono)").first().click();
  await page.getByPlaceholder("Ask a question about this case…").waitFor();
  await shot("10-assistant");
});

await step("mobile layout", async () => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("button", { name: "Toggle menu" }).click();
  await page.getByRole("link", { name: "Dashboard" }).click();
  await page.waitForTimeout(800);
  await shot("11-mobile-dashboard");
});

const summary = problems.length
  ? `\nPROBLEMS (${problems.length}):\n- ${problems.join("\n- ")}`
  : "\nNo console errors or server errors.";
console.log(summary);
process.on("unhandledRejection", () => {});
await browser.close().catch(() => {});
process.exit(problems.length ? 1 : 0);
