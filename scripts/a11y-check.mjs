import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import axe from "axe-core";
import { chromium } from "playwright-core";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const buildDir = path.join(rootDir, "build");

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".ico": "image/x-icon",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
};

const A11Y_RULES = ["select-name", "button-name", "label"];
const THEMES = ["swiss-dark", "swiss-light"];

function parseArgs(argv) {
  const opts = { screenshotsDir: null };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--screenshots" && argv[i + 1]) {
      opts.screenshotsDir = path.resolve(argv[i + 1]);
      i += 1;
    }
  }
  return opts;
}

function findChromeExecutable() {
  const candidates = [
    process.env.CHROME_PATH,
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  ].filter(Boolean);

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }

  const cacheDirs = [path.join(os.homedir(), ".cache", "ms-playwright"), "/opt/ms-playwright"];
  for (const cacheDir of cacheDirs) {
    if (!fs.existsSync(cacheDir)) continue;
    for (const entry of fs.readdirSync(cacheDir)) {
      if (!entry.startsWith("chromium")) continue;
      const possibleBins = [
        path.join(cacheDir, entry, "chrome-linux", "chrome"),
        path.join(cacheDir, entry, "chrome-linux64", "chrome"),
        path.join(cacheDir, entry, "chrome-headless-shell-linux64", "chrome-headless-shell"),
      ];
      for (const bin of possibleBins) {
        if (fs.existsSync(bin)) return bin;
      }
    }
  }

  return undefined;
}

function startStaticServer(dir) {
  return new Promise((resolve, reject) => {
    if (!fs.existsSync(path.join(dir, "index.html"))) {
      reject(new Error(`Missing ${path.join(dir, "index.html")}. Run "npm run build" first.`));
      return;
    }

    const server = http.createServer((req, res) => {
      const reqPath = (req.url || "/").split("?")[0];
      const safePath = path.normalize(reqPath).replace(/^(\.\.[/\\])+/, "");
      let filePath = path.join(dir, safePath === "/" ? "index.html" : safePath);

      if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        filePath = path.join(dir, "index.html");
      }

      const ext = path.extname(filePath).toLowerCase();
      res.writeHead(200, { "Content-Type": MIME_TYPES[ext] || "application/octet-stream" });
      fs.createReadStream(filePath).pipe(res);
    });

    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      resolve({ server, port: address.port });
    });
  });
}

async function runAxeCheck(page) {
  await page.evaluate((source) => {
    if (!window.axe) {
      window.eval(source);
    }
  }, axe.source);

  return page.evaluate(async (rules) => {
    const result = await window.axe.run(document, {
      runOnly: {
        type: "rule",
        values: rules,
      },
    });
    return result.violations.map((v) => ({
      id: v.id,
      impact: v.impact,
      help: v.help,
      nodes: v.nodes.map((n) => ({
        html: n.html,
        target: n.target,
        failureSummary: n.failureSummary,
      })),
    }));
  }, A11Y_RULES);
}

async function verifyVisibleLabelFocus(page, expectedLabels) {
  const failures = [];
  for (const labelText of expectedLabels) {
    const result = await page.evaluate((text) => {
      const labels = Array.from(document.querySelectorAll("label"));
      const match = labels.find((el) => (el.textContent || "").trim() === text);
      if (!match) {
        return { ok: false, reason: `Label "${text}" not found` };
      }
      const forId = match.getAttribute("for");
      if (!forId) {
        return { ok: false, reason: `Label "${text}" missing htmlFor attribute` };
      }
      const control = document.getElementById(forId);
      if (!control) {
        return { ok: false, reason: `Control #${forId} for label "${text}" not found` };
      }
      match.click();
      const focused = document.activeElement === control;
      return focused
        ? { ok: true }
        : { ok: false, reason: `Clicking label "${text}" did not focus #${forId}` };
    }, labelText);

    if (!result.ok) {
      failures.push(result.reason);
    }
  }
  return failures;
}

const SCENARIOS = [
  {
    route: "/#audit",
    slug: "audit",
    prepare: async (page) => {
      await page.getByRole("button", { name: /01\/AUDIT/i }).click();
    },
    verifyLabels: ["Timeout:", "Category:", "Sort:"],
  },
  {
    route: "/#ports",
    slug: "ports",
    prepare: async (page) => {
      await page.getByRole("button", { name: /02\/PORTS/i }).click();
      await page.getByRole("button", { name: "Custom", exact: true }).click();
    },
    verifyLabels: ["Timeout:", "Ports:"],
  },
  {
    route: "/#paths",
    slug: "paths",
    prepare: async (page) => {
      await page.getByRole("button", { name: /04\/PATHS/i }).click();
      await page.getByRole("button", { name: /Edit Paths/i }).click();
    },
    verifyLabels: ["Target:", "Wordlist:", "Timeout:"],
  },
  {
    route: "/#watchdog",
    slug: "watchdog",
    prepare: async (page) => {
      await page.getByRole("button", { name: /06\/WATCHDOG/i }).click();
      await page.getByRole("button", { name: /Add Target/i }).click();
    },
    verifyLabels: [],
  },
  {
    route: "/#settings",
    slug: "settings-params",
    prepare: async (page) => {
      await page.getByRole("button", { name: /08\/SETTINGS/i }).click();
      await page.getByRole("button", { name: /01\/PARAMETERS/i }).click();
    },
    verifyLabels: [],
  },
  {
    route: "/#settings (watchdog)",
    slug: "settings-watchdog",
    prepare: async (page) => {
      await page.getByRole("button", { name: /08\/SETTINGS/i }).click();
      await page.getByRole("button", { name: /03\/WATCHDOG/i }).click();
    },
    verifyLabels: [],
  },
  {
    route: "/#settings (wordlists)",
    slug: "settings-wordlists",
    prepare: async (page) => {
      await page.getByRole("button", { name: /08\/SETTINGS/i }).click();
      await page.getByRole("button", { name: /04\/WORDLISTS/i }).click();
      await page.getByRole("button", { name: /CUSTOM \(/i }).click();
    },
    verifyLabels: [],
  },
  {
    route: "/#shortcuts-modal",
    slug: "shortcuts-modal",
    prepare: async (page) => {
      await page.getByRole("button", { name: /\? Help/i }).click();
      await page.locator('[role="dialog"]').waitFor({ state: "visible" });
    },
    cleanup: async (page) => {
      await page.getByRole("button", { name: "Close keyboard shortcuts dialog" }).click();
    },
    verifyLabels: [],
  },
];

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.screenshotsDir) {
    fs.mkdirSync(opts.screenshotsDir, { recursive: true });
  }

  const { server, port } = await startStaticServer(buildDir);
  const baseUrl = `http://127.0.0.1:${port}/`;
  const executablePath = findChromeExecutable();

  let browser;
  const allFailures = [];

  try {
    browser = await chromium.launch({
      headless: true,
      executablePath,
      args: ["--no-sandbox", "--disable-setuid-sandbox"],
    });

    for (const theme of THEMES) {
      const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
      await context.addInitScript((t) => {
        window.localStorage.setItem("vulnradar_theme", t);
      }, theme);

      const page = await context.newPage();
      await page.goto(baseUrl, { waitUntil: "networkidle" });
      await page.evaluate((t) => {
        document.documentElement.setAttribute("data-theme", t);
        document.documentElement.classList.toggle("dark", t === "swiss-dark");
      }, theme);

      for (const scenario of SCENARIOS) {
        await scenario.prepare(page);
        await page.waitForTimeout(100);

        const violations = await runAxeCheck(page);
        const focusFailures = await verifyVisibleLabelFocus(page, scenario.verifyLabels);

        if (opts.screenshotsDir) {
          const outFile = path.join(opts.screenshotsDir, `${scenario.slug}-${theme}.png`);
          await page.screenshot({ path: outFile });
        }

        if (violations.length > 0 || focusFailures.length > 0) {
          allFailures.push({
            theme,
            route: scenario.route,
            violations,
            focusFailures,
          });
        }

        console.log(
          `[${theme}] ${scenario.route}: ${violations.length} axe violations, ${focusFailures.length} label-focus issues`
        );

        if (scenario.cleanup) {
          await scenario.cleanup(page);
        }
      }

      await context.close();
    }
  } finally {
    if (browser) await browser.close();
    server.close();
  }

  if (allFailures.length > 0) {
    console.error("\nAccessibility check FAILED:");
    for (const failure of allFailures) {
      console.error(`\n--- ${failure.theme} | ${failure.route} ---`);
      for (const v of failure.violations) {
        console.error(`  Rule [${v.id}] (${v.impact}): ${v.help}`);
        for (const n of v.nodes) {
          console.error(`    Target: ${n.target.join(" ")}`);
          console.error(`    HTML: ${n.html}`);
        }
      }
      for (const f of failure.focusFailures) {
        console.error(`  Label Focus: ${f}`);
      }
    }
    process.exit(1);
  }

  console.log(
    "\nAll axe-core checks (select-name, button-name, label) passed across all routes and themes!"
  );
}

main().catch((err) => {
  console.error("a11y-check crashed:", err);
  process.exit(1);
});
