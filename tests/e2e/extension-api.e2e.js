// Harpo's side of the browser extension, with a real browser and no extension: this suite takes the part of one.
// It opens Harpo's page as an extension would, catches what is sent to the extension's address, and asks for
// passwords with the token. Also what the token must not open, and what a cookie must not open.
// Starts and removes a site of its own. Needs Docker and an image: HARPO_IMAGE, by default harpo:latest.
const { execFileSync } = require("child_process");
const crypto = require("crypto");
const puppeteer = require("puppeteer");

const PORT = process.env.EXTENSION_PORT || "8095";
const BASE = `http://localhost:${PORT}`;
const NAME = `harpo-extension-${process.pid}`;
const ID = "abcdefghijklmnopabcdefghijklmnop";
const ADDRESS = `https://${ID}.chromiumapp.org/harpo`;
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
        docker("run", "-d", "--name", NAME, "-p", `127.0.0.1:${PORT}:8080`, "-e", "Harpo__SiteId=ext", "-e", "Harpo__MasterKey=extension-test-key",
            "-e", "Auth__Mode=Development", "-e", `Harpo__Extension__AllowedIds=${ID}`, "-e", "Auth__DevUsers__0__IsSiteAdmin=true",
            ...["alice", "bob"].flatMap((name, i) => ["-e", `Auth__DevUsers__${i}__Username=${name}`, "-e", `Auth__DevUsers__${i}__Password=${name}`]),
            process.env.HARPO_IMAGE || "harpo:latest");
        for (let i = 0; i < 120 && !(await fetch(`${BASE}/healthz`).then((r) => r.ok, () => false)); i++) {
            await sleep(500);
        }
        browser = await puppeteer.launch({ headless: "new" });

        const newPage = async () => {
            const page = await (await browser.createBrowserContext()).newPage();
            // Only the browser's own window for this ever sees these addresses. Nothing answers there.
            await page.setRequestInterception(true);
            page.on("request", (r) => {
                if (new URL(r.url()).hostname.endsWith(".chromiumapp.org")) {
                    page.sent = r.isNavigationRequest() ? new URL(r.url()) : page.sent; // not the one for an icon
                    r.respond({ status: 200, contentType: "text/plain", body: "received" });
                } else {
                    r.continue();
                }
            });
            page.on("console", (m) => { if (/Content Security Policy/i.test(m.text())) { page.blocked = m.text(); } });
            return page;
        };
        const press = (page, selector) => Promise.all([
            page.waitForNavigation({ waitUntil: "networkidle2" }), page.evaluate((s) => document.querySelector(s).click(), selector)]);
        const fillSignIn = async (page, username) => {
            await page.type('input[name="Model.Username"]', username);
            await page.type('input[name="Model.Password"]', username);
            await press(page, 'button[type="submit"]');
        };
        const at = (page) => new URL(page.url()).pathname;
        const text = (page) => page.evaluate(() => document.body.innerText);
        const connectUrl = (challenge, more = {}) => `${BASE}/connect-extension?${new URLSearchParams({
            response_type: "code", redirect_uri: ADDRESS, code_challenge: challenge, code_challenge_method: "S256", state: "a b&c=d", ...more })}`;
        const newSecret = () => {
            const verifier = crypto.randomBytes(32).toString("base64url");
            return { verifier, challenge: crypto.createHash("sha256").update(verifier).digest("base64url") };
        };
        const ask = async (what, body, headers = {}) => {
            const r = await fetch(`${BASE}/api/extension/${what}`, { method: "POST", headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify(body) });
            return { status: r.status, body: await r.json().catch(() => null) };
        };
        const bearer = (token) => ({ Authorization: `Bearer ${token}` });
        const connect = async (page) => {
            const { verifier, challenge } = newSecret();
            await page.goto(connectUrl(challenge), { waitUntil: "networkidle2" });
            await press(page, ".connect-extension button[type=submit]");
            return (await ask("connect", { code: page.sent.searchParams.get("code"), verifier, redirectUri: ADDRESS })).body?.token;
        };

        // ---- connecting ----
        const about = await (await fetch(`${BASE}/api/extension`)).json();
        check("a Harpo says what it is", about.harpo === true && about.enabled === true && about.version === 1, JSON.stringify(about));

        const page = await newPage();
        const first = newSecret();
        await page.goto(connectUrl(first.challenge), { waitUntil: "networkidle2" });
        check("somebody who is not signed in signs in first", at(page) === "/login", page.url());
        await fillSignIn(page, "alice");
        check("and is asked then, with nothing sent before", at(page) === "/connect-extension" && !page.sent && (await text(page)).includes("Connect the Harpo extension in this browser?"), page.url());
        check("the page says who is signed in", (await text(page)).includes("You are signed in as alice."));
        await press(page, ".connect-extension button[type=submit]");
        const sent = page.sent;
        check("a click sends a code to the extension, and nothing blocks it", !!sent && sent.href.startsWith(`${ADDRESS}?code=`) && !page.blocked, page.blocked || page.url());
        check("with the state as it was", sent?.searchParams.get("state") === "a b&c=d", sent?.href);
        const code = sent?.searchParams.get("code");
        const wrong = await ask("connect", { code: "A".repeat(43), verifier: first.verifier, redirectUri: ADDRESS });
        check("a code that was made up is refused", wrong.status === 400, String(wrong.status));
        const connected = await ask("connect", { code, verifier: first.verifier, redirectUri: ADDRESS });
        const token = connected.body?.token;
        check("the code becomes a token", connected.status === 200 && token?.length === 43 && connected.body.username === "alice" && connected.body.site === "ext", JSON.stringify(connected.status));
        check("once", (await ask("connect", { code, verifier: first.verifier, redirectUri: ADDRESS })).status === 400);

        page.sent = undefined;
        await page.goto(connectUrl(first.challenge), { waitUntil: "networkidle2" });
        await press(page, ".connect-extension a.btn-ghost");
        check("Cancel says so to the extension", page.sent?.searchParams.get("error") === "access_denied" && !page.sent.searchParams.has("code"), page.sent?.href);

        for (const [name, more] of [
            ["another extension", { redirect_uri: `https://${"b".repeat(32)}.chromiumapp.org/` }], ["a website", { redirect_uri: "https://evil.test/" }],
            ["a request without a secret", { code_challenge: "" }], ["a request with a plain secret", { code_challenge_method: "plain" }]]) {
            page.sent = undefined;
            await page.goto(connectUrl(first.challenge, more), { waitUntil: "networkidle2" });
            const policy = await page.evaluate(async () => (await fetch(location.href)).headers.get("content-security-policy"));
            check(`${name} gets no button`, !(await page.$(".connect-extension button[type=submit]")) && !page.sent && (await text(page)).includes("cannot be connected")
                && /form-action 'self';/.test(policy), `${page.url()} ${policy}`);
        }

        // ---- an entry ----
        await page.goto(`${BASE}/`, { waitUntil: "networkidle2" });
        const cookies = (await page.browserContext().cookies()).map((c) => `${c.name}=${c.value}`).join("; ");
        const vault = await page.evaluate(() => [...document.querySelectorAll('a[href*="/vault/"], a[href^="vault/"]')][0]?.getAttribute("href"));
        await page.goto(new URL(vault || "/", BASE).href, { waitUntil: "networkidle2" });
        for (let i = 0; i < 12 && !(await page.$(".modal-panel")); i++) { // until the page is connected
            await page.evaluate(() => [...document.querySelectorAll(".vault-toolbar .btn-primary")].find((b) => b.innerText.includes("New password"))?.click());
            await page.waitForSelector(".modal-panel", { timeout: 1500 }).catch(() => { });
        }
        await page.evaluate((values) => {
            for (const [selector, value] of values) {
                const el = document.querySelector(`.modal-panel ${selector}`);
                el.value = value;
                ["input", "change"].forEach((e) => el.dispatchEvent(new Event(e, { bubbles: true })));
            }
        }, [["form > label:nth-of-type(1) input", "Shop"], ['input[placeholder="https://…"]', "example.com"], ['input[placeholder^="Account this"]', "ann"], [".password-row input", "correct horse"]]);
        await sleep(500);
        await page.evaluate(() => document.querySelector(".modal-panel form").requestSubmit());
        await page.waitForFunction(() => !document.querySelector(".modal-panel"), { timeout: 15000 });

        const found = await ask("entries", { website: "https://www.example.com" }, bearer(token));
        const entry = found.body?.entries?.[0];
        check("the extension finds an entry for a website", found.body?.entries?.length === 1 && entry.name === "Shop" && entry.username === "ann" && entry.match === "same", JSON.stringify(found));
        const filled = await ask("password", { id: entry?.id, website: "https://www.example.com" }, bearer(token));
        check("and its password there", filled.body?.password === "correct horse", String(filled.status));
        const elsewhere = await ask("password", { id: entry?.id, website: "https://evil.test", similar: true }, bearer(token));
        check("but not on another website", elsewhere.status === 409 && !JSON.stringify(elsewhere.body).includes("horse"), JSON.stringify(elsewhere));

        // ---- the token opens nothing else, and a cookie nothing here ----
        const open = [];
        for (const path of ["/", "/account", "/account/codes", "/groups", "/health", "/admin", "/connect-extension", new URL(vault || "/", BASE).pathname,
            "/api/offline/snapshot", "/api/icons/00000000-0000-0000-0000-000000000000", "/api/export", "/api/export/all", "/_blazor/negotiate"]) {
            for (const method of ["GET", "POST"]) {
                const r = await fetch(BASE + path, { method, redirect: "manual", headers: { ...bearer(token), "X-Harpo-Offline": "1" } });
                const body = r.status < 300 ? await r.text() : "";
                if (r.status < 300) {
                    open.push(`${method} ${path} ${r.status} ${body.slice(0, 60)}`);
                }
            }
        }
        check("the token opens no other address of Harpo's", open.length === 0, open.join(" | "));
        const byCookie = await Promise.all(["entries", "search", "password", "code", "disconnect"].map((what) =>
            ask(what, { id: entry?.id, term: "shop", website: "https://example.com" }, { Cookie: cookies }).then((r) => r.status)));
        check("a cookie opens nothing here", cookies.includes(".harpo.auth=") && byCookie.every((s) => s === 401), byCookie.join());
        const crossSite = await fetch(`${BASE}/api/extension/entries`, { method: "OPTIONS", headers: {
            Origin: "https://evil.test", "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "authorization,content-type" } });
        check("other websites get no permission to ask", !crossSite.headers.has("access-control-allow-origin"), String(crossSite.status));

        // ---- the audit log, and Your account ----
        await page.goto(`${BASE}/admin`, { waitUntil: "networkidle2" });
        await page.waitForFunction(() => document.body.innerText.includes("extension.connect"), { timeout: 10000 }).catch(() => { });
        const log = await text(page);
        check("the audit log has the connection and the website", log.includes("extension.connect") && log.includes("filled in at https://www.example.com, with the browser extension"));

        const other = await newPage();
        await other.goto(`${BASE}/login`, { waitUntil: "networkidle2" });
        await fillSignIn(other, "alice");
        const otherToken = await connect(other);
        await page.goto(`${BASE}/account`, { waitUntil: "networkidle2" });
        const listed = await page.evaluate(() => [...document.querySelectorAll("#extension li")].map((l) => l.innerText));
        check("Your account lists both browsers, and which one this is", listed.length === 2 && listed.filter((l) => l.includes("this browser")).length === 1, listed.join(" | "));
        const stale = await newPage(); // the same page in another tab, from before
        await stale.browserContext().setCookie(...(await page.browserContext().cookies()));
        await stale.goto(`${BASE}/account`, { waitUntil: "networkidle2" });
        const disconnectOther = '#extension li:not([data-x]) button';
        const mark = (p) => p.evaluate(() => [...document.querySelectorAll("#extension li")].filter((l) => l.innerText.includes("this browser")).forEach((l) => l.setAttribute("data-x", "")));
        await mark(page);
        await mark(stale);
        await press(page, disconnectOther);
        check("Disconnect ends that one", (await ask("search", { term: "shop" }, bearer(otherToken))).status === 401 && (await ask("search", { term: "shop" }, bearer(token))).status === 200
            && (await page.$$("#extension li")).length === 1);
        await press(stale, disconnectOther);
        check("and pressing it again on an old page does no harm", at(stale) === "/account" && (await stale.$$("#extension li")).length === 1, (await text(stale)).slice(0, 200));

        await press(page, 'form[action*="logout"] button');
        check("signing out disconnects the extension", (await ask("search", { term: "shop" }, bearer(token))).status === 401, page.url());

        // ---- switched off ----
        docker("rm", "-f", "-v", NAME);
        docker("run", "-d", "--name", NAME, "-p", `127.0.0.1:${PORT}:8080`, "-e", "Harpo__SiteId=ext", "-e", "Harpo__MasterKey=extension-test-key", "-e", "Auth__Mode=Development",
            "-e", "Harpo__Extension__Enabled=false", "-e", "Auth__DevUsers__0__Username=alice", "-e", "Auth__DevUsers__0__Password=alice", process.env.HARPO_IMAGE || "harpo:latest");
        for (let i = 0; i < 120 && !(await fetch(`${BASE}/healthz`).then((r) => r.ok, () => false)); i++) {
            await sleep(500);
        }
        const off = await newPage();
        await off.goto(connectUrl(first.challenge), { waitUntil: "networkidle2" });
        await fillSignIn(off, "alice");
        check("switched off, nobody can connect it", (await text(off)).includes("switched off on this site") && !(await off.$(".connect-extension button[type=submit]")) && (await ask("search", {})).status === 404
            && (await (await fetch(`${BASE}/api/extension`)).json()).enabled === false, off.url());
    } catch (err) {
        check("suite ran to completion", false, err.stack);
    } finally {
        await browser?.close();
        try { docker("rm", "-f", "-v", NAME); } catch { /* it did not start */ }
    }
    const passed = results.filter(Boolean).length;
    console.log(`\n${passed}/${results.length} checks passed`);
    process.exit(passed === results.length ? 0 : 1);
})();
