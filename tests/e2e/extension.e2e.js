// The browser extension (extension/) in a real Chrome, with a real Harpo and a few websites of the suite's own:
// connecting it, finding entries, filling in and copying, and where it must not fill in anything.
// Starts and removes a site of its own. Needs Docker and an image: HARPO_IMAGE, by default harpo:latest.
const { execFileSync } = require("child_process");
const { createHmac } = require("crypto");
const http = require("http");
const path = require("path");
const puppeteer = require("puppeteer");
const copyExtension = require("./extension-copy");

const PORT = process.env.EXTENSION_PORT || "8097";
const HARPO = `http://localhost:${PORT}`;
const NAME = `harpo-extension-chrome-${process.pid}`;
const SHOTS = process.env.HARPO_SHOTS; // a folder for pictures of the extension's window
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const docker = (...args) => execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
const results = [];
function check(name, ok, detail = "") {
    results.push(ok);
    console.log(`${ok ? "PASS" : "FAIL"}  ${name}${!ok && detail ? "  [" + detail + "]" : ""}`);
}
async function until(probe, ms = 10000) {
    for (const end = Date.now() + ms; Date.now() < end; await sleep(100)) {
        const value = await Promise.resolve().then(probe).catch(() => null);
        if (value) {
            return value;
        }
    }
    return null;
}
function appCode(key) {
    const bits = [...key.replace(/\s/g, "")].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
    const hash = createHmac("sha1", Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)))).update(counter).digest();
    return String((hash.readUInt32BE(hash[19] & 15) & 0x7fffffff) % 1e6).padStart(6, "0");
}

const extensionCopy = copyExtension(["http://localhost/*", "https://localhost/*"]);
const ID = extensionCopy.id;

// ---- the websites ----
const FORM = `<form onsubmit="return false"><input name="user" autocomplete="username"><input type="password" name="pass"><button>Sign in</button></form>`;
const PAGES = {
    "/form": FORM,
    "/search-first": `<input type="search" name="q"><form id="newsletter"><input type="email" name="news"></form>${FORM}`,
    "/first": `<form action="/second"><label>E-mail <input name="who"></label><button>Next</button></form>`,
    "/second": `<form onsubmit="return false"><input type="password" name="pass"></form>`,
    "/traps": `<div style="display:none"><input name="a"><input type="password" name="b"></div><div style="visibility:hidden"><input name="i"><input type="password" name="j"></div><div style="opacity:0"><input name="c"><input type="password" name="d"></div>
        <div style="position:absolute;left:-5000px"><input name="e"><input type="password" name="f"></div><div style="height:0;overflow:hidden"><input name="g"><input type="password" name="h"></div>`,
    "/other-frame": `<p>Sign in below</p><iframe id="f" src="http://other.test:SITES/form"></iframe>`,
    "/own-frame": `<p>Sign in below</p><iframe id="f" src="/form"></iframe>`,
    "/sandboxed": `<iframe id="f" sandbox="allow-scripts" src="/form"></iframe>`,
    "/code": `<input name="zip" placeholder="Postal code"><input name="otp" autocomplete="one-time-code" inputmode="numeric">`,
    "/boxes": Array.from({ length: 6 }, (_, i) => `<input maxlength="1" name="n${i}">`).join(""),
    "/dialog": `<style>body{margin:0;height:0;overflow:hidden}</style><div style="height:0;overflow:hidden"><div style="position:fixed;top:40px;left:40px">${FORM}</div></div>`,
    "/component": `<div id="host"></div><script>const r = host.attachShadow({ mode: "closed" }); r.innerHTML = ${JSON.stringify(FORM)}; window.inside = () => [...r.querySelectorAll("input")].map((i) => i.value);</script>`,
    "/new": `<form><input name="user" autocomplete="username"><input type="password" autocomplete="new-password" name="p1"><input type="password" autocomplete="new-password" name="p2"></form>`,
    "/nothing": "<p>Nothing to sign in to.</p>",
};
const COUNT = `<script>window.events = []; for (const e of ["input", "change", "submit", "click"]) addEventListener(e, (x) => events.push(e + ":" + (x.target.name ?? "")), true);</script>`;

(async () => {
    let browser;
    const websites = http.createServer((request, response) => {
        const body = PAGES[new URL(request.url, "http://x").pathname];
        response.writeHead(body ? 200 : 404, { "Content-Type": "text/html" });
        response.end(body && `<!doctype html><title>Shop</title>${COUNT}${body.replaceAll("SITES", websites.address().port)}`);
    });
    try {
        await new Promise((done) => websites.listen(0, "127.0.0.1", done));
        const SITES = websites.address().port;
        const site = (host, page = "") => `http://${host}:${SITES}${page}`;
        docker("run", "-d", "--name", NAME, "-p", `127.0.0.1:${PORT}:8080`, ...["Harpo__SiteId=ext", "Harpo__MasterKey=extension-test-key", "Auth__Mode=Development", `Harpo__Extension__AllowedIds=${ID}`,
            ...["alice", "bob"].flatMap((name, i) => [`Auth__DevUsers__${i}__Username=${name}`, `Auth__DevUsers__${i}__Password=${name}`]), "Auth__DevUsers__0__IsSiteAdmin=true"].flatMap((s) => ["-e", s]),
            process.env.HARPO_IMAGE || "harpo:latest");
        await until(() => fetch(`${HARPO}/healthz`).then((r) => r.ok), 60000);

        browser = await puppeteer.launch({ headless: true, pipe: true, enableExtensions: [extensionCopy.folder], args: ["--host-resolver-rules=MAP *.test 127.0.0.1"] });
        const extension = await until(async () => (await browser.extensions()).get(ID));
        const own = extensionCopy.pages;
        const press = (page, selector) => Promise.all([page.waitForNavigation({ waitUntil: "networkidle2" }), page.evaluate((s) => document.querySelector(s).click(), selector)]);
        const text = (page) => page.evaluate(() => document.body.innerText);
        const picture = async (page, name) => { if (SHOTS) { await page.screenshot({ path: path.join(SHOTS, `extension-${name}.png`) }); } };

        // ---- setting it up ----
        const settingsTarget = await until(async () => browser.targets().find((t) => t.url() === `${own}options.html`));
        check("the settings open when it is installed", !!settingsTarget);
        const settings = await settingsTarget.asPage();
        const typeAddress = async (address) => {
            await settings.waitForSelector("#address-form:not([hidden])");
            await settings.$eval("#address", (e, v) => { e.value = v; }, address);
            await settings.click("#address-form button");
        };
        const problemOf = (page) => until(() => page.$eval("#message.problem:not([hidden])", (e) => e.textContent));
        const problems = [];
        for (const [typed, expected] of [["http://harpo.example.com", "https://"], ["not an address", "not an address"], ["https://ann:secret@harpo.example.com", "Leave out"], [`localhost:${SITES}`, "does not answer"], [site("localhost"), "no Harpo"]]) {
            await typeAddress(typed);
            const said = await problemOf(settings);
            problems.push(said?.includes(expected) ? "" : `${typed}: ${said}`);
        }
        check("addresses without https, or without a Harpo, are refused", problems.every((p) => !p), problems.filter(Boolean).join(" | "));
        await picture(settings, "settings");

        // Harpo's own window, with whatever way to sign in there is.
        const authWindow = () => until(async () => {
            const target = browser.targets().find((t) => t.url().startsWith(HARPO) && ["page", "webview", "other"].includes(t.type()) && !t.mine);
            return target && (await target.page() ?? await target.asPage());
        });
        const signIn = async (page, username, codeOf) => {
            await page.waitForSelector('input[name="Model.Username"]');
            await page.type('input[name="Model.Username"]', username);
            await page.type('input[name="Model.Password"]', username);
            await press(page, 'button[type="submit"]');
            if (codeOf) {
                await page.type(".login-card input:not([type=hidden])", codeOf());
                await press(page, '.login-card button[type="submit"]');
            }
        };
        const agree = (page) => page.waitForSelector(".connect-extension button[type=submit]").then((b) => b.evaluate((e) => e.click()));

        await typeAddress(`localhost:${PORT}`);
        await problemOf(settings); // https is what is meant when nothing is said
        await typeAddress(HARPO);
        const first = await authWindow();
        await signIn(first, "alice");
        await agree(first);
        check("it is connected after signing in and one click", !!await until(() => settings.$eval("#state", (e) => /Connected to http:\/\/localhost:\d+ as alice\./.test(e.textContent))), await text(settings));
        await picture(settings, "connected");

        // ---- entries, made on Harpo's pages ----
        const harpo = await browser.newPage();
        harpo.target().mine = true;
        await harpo.goto(HARPO, { waitUntil: "networkidle2" });
        const vault = await harpo.evaluate(() => document.querySelector('a[href*="/vault/"]').getAttribute("href"));
        await harpo.goto(new URL(vault, HARPO).href, { waitUntil: "networkidle2" });
        const add = async (name, url, username, password, totp = "") => {
            for (let i = 0; i < 12 && !(await harpo.$(".modal-panel")); i++) { // until the page is connected
                await harpo.evaluate(() => [...document.querySelectorAll(".vault-toolbar .btn-primary")].find((b) => b.innerText.includes("New password"))?.click());
                await harpo.waitForSelector(".modal-panel", { timeout: 1500 }).catch(() => { });
            }
            await harpo.evaluate((values) => {
                const totp = [...document.querySelectorAll(".modal-panel label")].find((l) => l.textContent.includes("2FA secret"))?.querySelector("input");
                for (const [selector, value] of values) {
                    const el = selector === "totp" ? totp : document.querySelector(`.modal-panel ${selector}`);
                    el.value = value;
                    ["input", "change"].forEach((e) => el.dispatchEvent(new Event(e, { bubbles: true })));
                }
            }, [["form > label:nth-of-type(1) input", name], ['input[placeholder="https://…"]', url], ['input[placeholder^="Account this"]', username], [".password-row input", password], ["totp", totp]]);
            await sleep(400);
            await harpo.evaluate(() => document.querySelector(".modal-panel form").requestSubmit());
            await harpo.waitForFunction(() => !document.querySelector(".modal-panel"), { timeout: 15000 });
        };
        const SECRET = "JBSWY3DPEHPK3PXP";
        await add("Shop", site("shop.test", "/login"), "ann", "correct horse", SECRET);
        await add("<b>Odd</b> & \"name\"", `https://shop.test:${SITES}`, "eve", "never filled in");
        await add("Elsewhere", "https://elsewhere.example", "kim", "for a desktop program");

        // ---- the window ----
        const web = await browser.newPage();
        web.target().mine = true;
        const open = async (address) => {
            if (address) {
                await web.goto(address, { waitUntil: "load" });
            }
            await web.bringToFront();
            await web.triggerExtensionAction(extension);
            const target = await until(() => browser.targets().find((t) => t.url() === `${own}popup.html`));
            const popup = await target.asPage();
            await popup.waitForFunction(() => document.querySelector("#found li, #connect:not([hidden]), #message.problem:not([hidden])") || document.querySelector("#website")?.textContent.includes("not a website"), { timeout: 10000 });
            popup.requests = [];
            popup.on("request", (r) => { if (r.url().startsWith(HARPO)) { popup.requests.push(r.url().split("/").pop()); } });
            return popup;
        };
        const isClosed = () => until(() => !browser.targets().some((t) => t.url() === `${own}popup.html`), 5000);
        const close = async (popup) => { await popup.close().catch(() => { }); await isClosed(); };
        const click = (popup, label, list = "#found") => popup.evaluate((label, list) => {
            const b = [...document.querySelectorAll(`${list} button`)].find((b) => b.textContent === label && b.offsetParent);
            b.click();
        }, label, list);
        const values = (frame = web) => frame.evaluate(() => Object.fromEntries([...document.querySelectorAll("input")].map((i) => [i.name, i.value])));
        const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

        let popup = await open(site("shop.test", "/form"));
        let list = await popup.$$eval("#found li", (l) => l.map((e) => e.innerText));
        check("the window lists what is saved for the website, and names it", list.length === 2 && list.some((l) => l.includes("Shop") && l.includes("ann")) && (await text(popup)).includes(`shop.test:${SITES}`), list.join(" | "));
        check("names are shown as they are, not as HTML", list.some((l) => l.includes('<b>Odd</b> & "name"')) && !(await popup.$("#found b")));
        check("an entry for https is not filled in on a page without", list.some((l) => l.includes("not encrypted") && !l.includes("Fill")));
        check("nothing has been put into the page yet", same(await values(), { user: "", pass: "" }) && await web.evaluate(() => events.length === 0 && !globalThis.harpoPage));
        check("and no password was asked for", !popup.requests.includes("password"));
        const link = await popup.$eval("#found a", (a) => a.href);
        check("the name leads to the entry in Harpo", link.startsWith(`${HARPO}${vault}?q=`), link);
        await picture(popup, "entries");
        await click(popup, "Fill");
        await isClosed();
        check("Fill puts in the username and password, and closes the window", same(await values(), { user: "ann", pass: "correct horse" }), JSON.stringify(await values()));
        const events = await web.evaluate(() => events);
        check("the page hears of it as if somebody had typed, and nothing is sent", ["input:user", "change:user", "input:pass", "change:pass"].every((e) => events.includes(e)) && !events.some((e) => /submit|click/.test(e)), events.join());

        popup = await open(site("shop.test", "/search-first"));
        await click(popup, "Fill");
        await isClosed();
        check("a search and a newsletter on the same page stay empty", same(await values(), { q: "", news: "", user: "ann", pass: "correct horse" }), JSON.stringify(await values()));

        // ---- the username first ----
        popup = await open(site("shop.test", "/first"));
        await click(popup, "Fill");
        await isClosed();
        check("where only the username is asked for, it is filled in, and the password stays in Harpo", (await values()).who === "ann" && !popup.requests.includes("password"), `${JSON.stringify(await values())} ${popup.requests}`);
        await Promise.all([web.waitForNavigation(), web.click("button")]);
        popup = await open();
        await click(popup, "Fill");
        await isClosed();
        check("and on the next page the password", (await values()).pass === "correct horse", JSON.stringify(await values()));

        // ---- a similar address ----
        popup = await open(site("login.shop.test", "/form"));
        await click(popup, "Fill");
        const question = await popup.$eval(".question:not([hidden])", (e) => e.innerText);
        check("a similar address is asked about, with both names", question.includes(`shop.test:${SITES}, and you are at login.shop.test:${SITES}`) && same(await values(), { user: "", pass: "" }) && !popup.requests.includes("password"), question);
        await picture(popup, "similar");
        check("and Enter pressed twice is not a yes", await popup.evaluate(() => document.activeElement.textContent) === "Cancel");
        await click(popup, "Cancel");
        check("Cancel leaves it at that", same(await values(), { user: "", pass: "" }) && !popup.requests.includes("password"));
        await click(popup, "Fill");
        await click(popup, "Fill in here");
        await isClosed();
        check("and after a yes it is filled in", (await values()).pass === "correct horse");

        // ---- other websites ----
        popup = await open(site("other.test", "/form"));
        check("another website gets nothing offered", (await text(popup)).includes("Nothing is saved for this website.") && !(await popup.$("#found button")));
        await popup.type("#search", "desktop");
        await sleep(600);
        await popup.$eval("#search", (e) => { e.value = ""; });
        await popup.type("#search", "elsewhere");
        await popup.waitForFunction(() => document.querySelector("#hits .name"));
        const hits = await popup.$$eval("#hits li", (l) => l.map((e) => e.innerText));
        check("the search finds it, only to copy", hits.length === 1 && hits[0].includes("Elsewhere") && hits[0].includes("Saved for elsewhere.example") && hits[0].includes("Copy password") && !/^Fill/m.test(hits[0]), hits.join(" | "));
        await popup.evaluate(() => { navigator.clipboard.writeText = async (t) => { window.copied = t; }; });
        await click(popup, "Copy password", "#hits");
        check("Copy puts the password on the clipboard and says so", !!await until(() => popup.evaluate(() => window.copied === "for a desktop program" && document.querySelector("#message").textContent === "Password copied.")), await text(popup));
        await picture(popup, "search");
        await close(popup);

        // ---- frames and hidden fields ----
        const frame = async () => (await (await web.$("#f")).contentFrame());
        const refused = async (popup) => (await problemOf(popup)) ?? "closed";
        popup = await open(site("shop.test", "/other-frame"));
        await click(popup, "Fill");
        let said = await refused(popup);
        check("a form of another website in a frame stays empty", said.includes("no sign-in form") && same(await values(await frame()), { user: "", pass: "" }) && !popup.requests.includes("password"), said);
        await close(popup);
        popup = await open(site("shop.test", "/own-frame"));
        await click(popup, "Fill");
        await isClosed();
        check("one of the same website is filled in", same(await values(await frame()), { user: "ann", pass: "correct horse" }));
        popup = await open(site("shop.test", "/sandboxed"));
        await click(popup, "Fill");
        said = await refused(popup);
        check("and one that the website itself does not trust is not", said.includes("no sign-in form") && !popup.requests.includes("password"), said);
        await close(popup);
        popup = await open(site("shop.test", "/traps"));
        await click(popup, "Fill");
        said = await refused(popup);
        check("fields that nobody can see stay empty", said.includes("no sign-in form") && Object.values(await values()).every((v) => v === "") && !popup.requests.includes("password"), `${said} ${JSON.stringify(await values())}`);
        await close(popup);
        popup = await open(site("shop.test", "/dialog"));
        await click(popup, "Fill");
        await isClosed();
        check("but a dialog above the page is filled in", same(await values(), { user: "ann", pass: "correct horse" }), JSON.stringify(await values()));
        popup = await open(site("shop.test", "/component"));
        await click(popup, "Fill");
        await isClosed();
        check("a form inside a component is filled in", same(await web.evaluate(() => inside()), ["ann", "correct horse"]));
        popup = await open(site("shop.test", "/new"));
        await click(popup, "Fill");
        said = await refused(popup);
        check("where somebody chooses a new password, nothing is filled in", said.includes("no sign-in form") && !popup.requests.includes("password"), said);
        await close(popup);

        // ---- one-time codes ----
        for (const [name, page, read] of [["a one-time code goes into its field, and not into the one for the postal code", "/code", (v) => v.zip === "" && v.otp], ["and into six boxes, one digit each", "/boxes", (v) => Object.values(v).join("")]]) {
            popup = await open(site("shop.test", page));
            const before = appCode(SECRET);
            await click(popup, "Fill code");
            await isClosed();
            const got = read(await values());
            check(name, got === before || got === appCode(SECRET), JSON.stringify(await values()));
        }

        // ---- a page that moves away ----
        popup = await open(site("shop.test", "/form"));
        await web.goto(site("other.test", "/form"));
        if (browser.targets().some((t) => t.url() === `${own}popup.html`)) {
            await click(popup, "Fill");
            said = await refused(popup);
            check("a page that has moved to another website gets nothing", said.includes("cannot reach this page") && same(await values(), { user: "", pass: "" }) && !popup.requests.includes("password"), said);
            await close(popup);
        } else {
            check("a page that has moved to another website gets nothing", same(await values(), { user: "", pass: "" }));
        }
        for (const [where, host] of [["another website", "other.test"], ["another page of the same website", "shop.test"]]) {
            popup = await open(site("shop.test", "/form"));
            await popup.evaluate(() => { // Harpo's answer comes only when the page has moved
                const real = window.fetch;
                window.fetch = async (...args) => { window.asked = true; await new Promise((go) => { window.go = go; }); return real(...args); };
            });
            await click(popup, "Fill");
            await popup.waitForFunction(() => window.asked);
            await web.goto(site(host, "/form"));
            await popup.evaluate(() => window.go());
            said = await refused(popup);
            check(`nor does one that moves to ${where} while Harpo is asked`, /cannot reach this page|page has changed/.test(said) && same(await values(), { user: "", pass: "" }), `${said} ${JSON.stringify(await values())}`);
            await close(popup);
        }

        popup = await open(site("shop.test", "/form"));
        const [{ result: elsewhere }] = await popup.evaluate(async () => {
            const target = { tabId: (await chrome.tabs.query({ active: true, currentWindow: true }))[0].id };
            await chrome.scripting.executeScript({ target, files: ["page.js"] });
            return chrome.scripting.executeScript({ target, func: () => globalThis.harpoPage.fill("https://shop.test", { username: "ann", password: "for https" }) });
        });
        check("and the page itself refuses what is meant for another address", elsewhere.moved === true && same(await values(), { user: "", pass: "" }), JSON.stringify(elsewhere));
        await close(popup);

        // ---- what a website could try ----
        const tried = await web.evaluate(async (id) => ({
            message: await new Promise((done) => { try { chrome.runtime.sendMessage(id, { type: "connect" }, () => done(chrome.runtime.lastError ? "refused" : "taken")); } catch { done("refused"); } }),
            page: await fetch(`chrome-extension://${id}/popup.html`).then(() => "readable", () => "refused"),
        }), ID);
        check("a website can neither talk to the extension nor load its pages", tried.message === "refused" && tried.page === "refused", JSON.stringify(tried));
        const kept = await settings.evaluate(async () => ({ disk: await chrome.storage.local.get(), memory: Object.keys((await chrome.storage.session.get("session")).session) }));
        check("only the address is on the disk, and the sign-in in memory", same(kept.disk, { address: HARPO }) && kept.memory.includes("token"), JSON.stringify(kept));

        // ---- signing out ----
        await harpo.goto(HARPO, { waitUntil: "networkidle2" });
        await press(harpo, 'form[action*="logout"] button');
        popup = await open(site("shop.test", "/form"));
        check("signing out of Harpo ends it", (await text(popup)).includes("Your sign-in to Harpo has ended.") && !(await popup.$("#found button")) && await settings.evaluate(async () => !(await chrome.storage.session.get("session")).session), await text(popup));
        await picture(popup, "ended");

        // ---- connecting from the window, as somebody with one-time codes ----
        const setUp = await (await browser.createBrowserContext()).newPage();
        await setUp.goto(`${HARPO}/login`, { waitUntil: "networkidle2" });
        setUp.target().mine = true;
        await signIn(setUp, "bob");
        await setUp.goto(`${HARPO}/account/codes`, { waitUntil: "networkidle2" });
        const codeKey = await setUp.$eval(".code-key", (e) => e.textContent);
        await setUp.type('input[name="SetUp.Code"]', appCode(codeKey));
        await setUp.type('input[name="SetUp.Password"]', "bob");
        await press(setUp, '#set-up button[type="submit"]');
        await popup.click("#connect-button").catch(() => { });
        const second = await authWindow();
        // Each code is good once: the next one.
        const used = appCode(codeKey);
        await until(() => appCode(codeKey) !== used, 31000);
        await signIn(second, "bob", () => appCode(codeKey));
        await agree(second);
        check("connecting works with a one-time code", !!await until(() => settings.evaluate(async () => (await chrome.storage.session.get("session")).session?.username === "bob")));
        await close(popup);
        popup = await open(site("shop.test", "/form"));
        check("and shows the vaults of whoever is signed in now", (await text(popup)).includes("bob") && (await text(popup)).includes("Nothing is saved for this website."), await text(popup));
        await close(popup);

        await settings.bringToFront();
        await settings.reload();
        await settings.waitForSelector("#disconnect:not([hidden])");
        const token = await settings.evaluate(async () => (await chrome.storage.session.get("session")).session.token);
        await settings.click("#disconnect");
        await settings.waitForSelector("#connect:not([hidden])");
        const after = await fetch(`${HARPO}/api/extension/search`, { method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` }, body: '{"term":"a"}' });
        check("Disconnect ends the connection at Harpo, too", after.status === 401, String(after.status));
        popup = await open("about:blank");
        check("without a connection the window offers to connect", (await text(popup)).includes("Connect the extension to Harpo."), await text(popup));
    } catch (err) {
        check("suite ran to completion", false, err.stack);
    } finally {
        await browser?.close();
        websites.close();
        websites.closeAllConnections();
        extensionCopy.remove();
        try { docker("rm", "-f", "-v", NAME); } catch { /* it did not start */ }
    }
    const passed = results.filter(Boolean).length;
    console.log(`\n${passed}/${results.length} checks passed`);
    process.exit(passed === results.length ? 0 : 1);
})();
