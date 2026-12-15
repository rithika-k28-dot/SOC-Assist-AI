// Opens one route after login and prints console/page errors. Usage: node debug-page.mjs <path>
import { chromium } from "playwright";

const BASE = process.env.BASE ?? "http://localhost:5173";
const browser = await chromium.launch(process.env.BROWSER_CHANNEL ? { channel: process.env.BROWSER_CHANNEL } : {});
const page = await browser.newPage();
page.on("console", (m) => m.type() === "error" && console.log("console:", m.text().slice(0, 600)));
page.on("pageerror", (e) => console.log("pageerror:", e.message, "\n", (e.stack ?? "").slice(0, 800)));
await page.goto(`${BASE}/login`);
await page.getByText("Tier 1 Analyst").click();
await page.getByRole("button", { name: "Sign in" }).click();
await page.getByText("Security Operations Dashboard").waitFor();
await page.goto(`${BASE}/${(process.argv[2] ?? "").replace(/^\/+/, "")}`);
await page.waitForTimeout(4000);
console.log("body text:", (await page.locator("body").innerText()).slice(0, 300).replace(/\n/g, " | "));
await browser.close();
