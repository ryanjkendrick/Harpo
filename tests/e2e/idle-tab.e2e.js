// A sign-in ends after Auth:SessionHours without activity, also in a tab that stays open. The tab keeps a
// connection and renews its sign-in by itself, which must not count, or an unattended computer would stay
// signed in for good. Somebody at work on one page, which sends no ordinary requests, must stay in.
// Starts and removes a site of its own. Needs Docker and an image: HARPO_IMAGE, by default harpo:latest.
const { execFileSync } = require("child_process");
const puppeteer = require("puppeteer");

const PORT = process.env.IDLE_PORT || "8098";
const BASE = `http://localhost:${PORT}`;
const NAME = `harpo-idle-${process.pid}`;
const HOURS = 0.034; // two minutes: Harpo notes activity once a minute, so much shorter would show nothing
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const docker = (...args) => execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
const results = [];
function check(name, ok, detail = "") {
    results.push(ok);
    console.log(`${ok ? "PASS" : "FAIL"}  ${name}${!ok && detail ? "  [" + detail + "]" : ""}`);
}

(async () => {
    let browser;
    try {
        docker("run", "-d", "--name", NAME, "-p", `127.0.0.1:${PORT}:8080`, "-e", "Harpo__SiteId=idle", "-e", "Harpo__MasterKey=idle-test-key",
            "-e", "Auth__Mode=Development", "-e", `Auth__SessionHours=${HOURS}`, ...["alice", "bob"].flatMap((name, i) =>
                ["-e", `Auth__DevUsers__${i}__Username=${name}`, "-e", `Auth__DevUsers__${i}__Password=${name}`]), process.env.HARPO_IMAGE || "harpo:latest");
        for (let i = 0; i < 120 && !(await fetch(`${BASE}/healthz`).then((r) => r.ok, () => false)); i++) {
            await sleep(500);
        }
        browser = await puppeteer.launch({ headless: "new" });
        const signIn = async (username) => {
            const page = await (await browser.createBrowserContext()).newPage();
            page.renewals = 0;
            page.on("requestfinished", (r) => { if (new URL(r.url()).pathname === "/_blazor/refresh") { page.renewals++; } });
            await page.goto(`${BASE}/login`, { waitUntil: "networkidle2" });
            await page.type('input[name="Model.Username"]', username);
            await page.type('input[name="Model.Password"]', username);
            await Promise.all([page.waitForNavigation({ waitUntil: "networkidle2" }), page.evaluate(() => document.querySelector('button[type="submit"]').click())]);
            return page;
        };
        const at = (page) => new URL(page.url()).pathname;
        const idle = await signIn("alice");
        const busy = await signIn("bob");
        check("both sign in", at(idle) === "/" && at(busy) === "/", `${idle.url()} ${busy.url()}`);

        // The idle one may take the two minutes, 30 seconds to notice, and a moment. The other searches, on the same page.
        const start = Date.now();
        let ended = 0;
        while (Date.now() - start < 185000) {
            await busy.evaluate((text) => {
                const search = document.querySelector(".vault-toolbar .search");
                if (search) {
                    search.value = text;
                    search.dispatchEvent(new Event("input", { bubbles: true }));
                }
            }, `search ${Date.now()}`);
            if (!ended && at(idle) === "/login") {
                ended = Math.round((Date.now() - start) / 1000);
            }
            await sleep(5000);
        }
        check("the unused tab renewed its sign-in by itself, so that this shows something", idle.renewals > 0, `renewals: ${idle.renewals}`);
        check("the unused tab is signed out all the same", ended > 0 && ended < 170, `after ${ended} s, now at ${idle.url()}`);
        check("somebody at work on one page is not", at(busy) === "/" && !!(await busy.$(".vault-toolbar .search")), busy.url());
    } catch (err) {
        check("suite ran to completion", false, err.message);
    } finally {
        await browser?.close();
        try { docker("rm", "-f", "-v", NAME); } catch { /* it did not start */ }
    }
    const passed = results.filter(Boolean).length;
    console.log(`\n${passed}/${results.length} checks passed`);
    process.exit(passed === results.length ? 0 : 1);
})();
