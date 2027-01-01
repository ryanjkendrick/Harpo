// The browser extension's window and settings with a server in place of Harpo, which does what a real Harpo never
// would: answer late, wrongly, from somewhere else or not at all. No Docker. With a real Harpo: extension.e2e.js.
const { createHash } = require("crypto");
const fs = require("fs");
const http = require("http");
const path = require("path");
const { FIREFOX, copyExtension, driver, launch, pageAt, until, sleep } = require("./extension-copy");

const results = [];
function check(name, ok, detail = "") {
    results.push(!!ok);
    console.log(`${ok ? "PASS" : "FAIL"}  ${name}${!ok && detail ? "  [" + detail + "]" : ""}`);
}
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const copy = copyExtension();

const FORM = `<form onsubmit="return false"><input name="user"><input type="password" name="pass"></form>`;
const PAGES = {
    "/form": FORM, "/nothing": "<p>Nothing here</p>",
    "/code": `${FORM}<input name="otp">`, "/two": `${FORM}<iframe id="f" src="/inner"></iframe>`,
    "/stubborn": `${FORM}<script>document.querySelector("[name=user]").addEventListener("input", (e) => { e.target.value = ""; });</script>`,
    "/shown": `<form><input name="user"><input name="password"></form>`,
    "/frames": `${FORM}<iframe id="f" src="/inner"></iframe><script>onload = () => f.contentDocument.querySelector("[type=password]").focus()</script>`,
    "/inner": FORM, "/frame": `<p>Sign in below</p><iframe id="f" src="/inner"></iframe>`,
};

// ---- in place of Harpo ----
const seen = []; // { path, cookie, token, body }
let answers = {}; // path → what to do instead
const entry = (more) => ({ id: "11111111-1111-1111-1111-111111111111", name: "Shop", username: "ann", vault: "Team", vaultId: "22222222-2222-2222-2222-222222222222", hasCode: true, savedFor: null, match: "same", ...more });
const usual = {
    "/api/extension": () => ({ harpo: true, enabled: true, version: 1 }),
    "/connect-extension": (_, response, url) => {
        response.writeHead(302, { Location: `${url.searchParams.get("redirect_uri")}?code=c1&state=${url.searchParams.get("state")}`, "Set-Cookie": "harpo=1; Path=/" }).end();
    },
    "/api/extension/connect": () => ({ token: `token-${seen.filter((s) => s.path.endsWith("/connect")).length}`, username: "ann", site: "hq", version: 1 }),
    "/api/extension/entries": () => ({ entries: [entry()], more: false }),
    "/api/extension/search": (body) => ({ entries: [entry({ name: `found ${body.term}`, match: null })], more: false }),
    "/api/extension/password": () => ({ password: "correct horse" }),
    "/api/extension/code": () => ({ code: "123456", secondsLeft: 20 }),
    "/api/extension/disconnect": () => ({}),
};
const harpo = http.createServer(async (request, response) => {
    if (request.headers.origin) { // as Harpo does, and no more than that: without cookies
        response.setHeader("Access-Control-Allow-Origin", request.headers.origin);
    }
    if (request.method === "OPTIONS") {
        response.writeHead(204, { "Access-Control-Allow-Methods": "GET, POST", "Access-Control-Allow-Headers": "Authorization, Content-Type" }).end();
        return;
    }
    const url = new URL(request.url, "http://localhost");
    let text = "";
    for await (const chunk of request) { text += chunk; }
    const body = text ? JSON.parse(text) : null;
    seen.push({ path: url.pathname, cookie: request.headers.cookie, token: request.headers.authorization?.replace("Bearer ", ""), body, query: url.searchParams });
    const value = await (answers[url.pathname] ?? usual[url.pathname])?.(body, response, url, request);
    if (!response.writableEnded && !response.destroyed) {
        response.writeHead(value?.status ?? (value ? 200 : 404), { "Content-Type": "application/json", "Cache-Control": "max-age=600" }).end(JSON.stringify(value?.answer ?? value ?? {}));
    }
});
usual["/slow/api/extension"] = () => new Promise(() => { });
const asked = (path) => seen.filter((s) => s.path === `/api/extension${path}`);

(async () => {
    let browser;
    const stolen = [];
    const websites = http.createServer((request, response) => {
        if (request.url.startsWith("/thief")) { stolen.push(request.headers); }
        const body = PAGES[request.url];
        response.writeHead(body ? 200 : 404, { "Content-Type": "text/html", "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "*" }).end(body && `<!doctype html><title>Shop</title>${body}`);
    });
    try {
        await Promise.all([harpo, websites].map((server) => new Promise((done) => server.listen(0, "127.0.0.1", done))));
        const HARPO = `http://localhost:${harpo.address().port}`;
        const SITES = websites.address().port;
        const site = (host, page = "/form") => `http://${host}:${SITES}${page}`;
        browser = await launch(copy, ["shop.test", "other.test", "router.test", "shop.example.com", "login.example.com"], 20000);
        const settings = await pageAt(browser, `${copy.pages}options.html`);
        const web = await browser.newPage();
        const { open, close, click, clipboard, isClosed, problemOf, windowTarget, ready, copied } = await driver(browser, copy, web, HARPO);
        await settings.bringToFront(); // nothing can be clicked in a tab behind another one
        const values = (frame = web) => frame.evaluate(() => [...document.querySelectorAll("input")].map((i) => i.value));
        const kept = () => settings.evaluate(async () => ({ address: (await chrome.storage.local.get("address")).address, token: (await chrome.storage.session.get("session")).session?.token }));
        const state = (text) => until(() => settings.$eval("#state", (e, t) => e.offsetParent && e.textContent.startsWith(t), text));

        // ---- what it may do, and which addresses it takes for what ----
        const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "..", "extension", "manifest.json"), "utf8"));
        check("it asks for no more than the design says", same(manifest.permissions, ["activeTab", "identity", "scripting", "storage"]) && !manifest.host_permissions && !manifest.content_scripts && !manifest.externally_connectable && !manifest.web_accessible_resources
            && !manifest.optional_host_permissions && !manifest.optional_permissions && same(Object.keys(manifest.content_security_policy), ["extension_pages"])
            && manifest.content_security_policy.extension_pages === "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src https: http://localhost:* http://*.localhost:* http://127.0.0.1:*; base-uri 'none'; form-action 'none'; frame-ancestors 'none'", JSON.stringify(manifest));
        const wrong = await settings.evaluate(async (origins, typed) => {
            const { isOnOwnNetwork, parseAddress } = await import("./harpo.js");
            const parsed = (text) => { try { return parseAddress(text); } catch { return null; } };
            return [...Object.entries(origins).filter(([host, own]) => isOnOwnNetwork(`http://${host}`) !== own), ...Object.entries(typed).filter(([text, origin]) => parsed(text) !== origin)];
        }, {
            ...Object.fromEntries(["nas", "router.local", "router.local:8080", "a.b.lan", "x.home.arpa", "app.internal", "10.0.0.5", "127.0.0.1", "172.16.0.1", "172.31.9.9", "192.168.1.5:8080", "169.254.1.1", "100.64.0.1", "[::1]", "[fd00::1]:81", "[fe80::1]"].map((h) => [h, true])),
            ...Object.fromEntries(["example.com", "router.local.evil.com", "localhost.evil.com", "evillocal.com", "10.0.0.5.example.com", "1.2.3.4.nip.io", "8.8.8.8", "172.15.0.1", "172.32.0.1", "192.169.1.1", "100.128.0.1", "11.0.0.1", "[2001:4860:4860::8888]", "[::ffff:8.8.8.8]", "home.arpa.com"].map((h) => [h, false])),
        }, {
            "harpo.example.com": "https://harpo.example.com", " https://harpo.example.com:8443/vault?q=1 ": "https://harpo.example.com:8443", "http://localhost:8080": "http://localhost:8080", "http://harpo.localhost": "http://harpo.localhost",
            "http://evil-localhost": null, "http://localhost.evil.com": null, "http://127.0.0.1.evil.com": null, "http://192.168.1.5": null, "ftp://harpo.example.com": null, "javascript:alert(1)": null, "https://ann@harpo.example.com": null, "": null,
        });
        check("which addresses are on one's own network, and which can be Harpo's", wrong.length === 0, JSON.stringify(wrong));

        check("the settings show the id that Harpo knows the extension by", !!await until(() => settings.$eval("#id", (e, id) => e.textContent === id, copy.id)), await settings.$eval("#id", (e) => e.textContent));

        // ---- connecting, when something is wrong ----
        const tryAddress = async () => {
            await settings.waitForSelector("#address-form:not([hidden])");
            await settings.$eval("#address", (e, v) => { e.value = v; }, HARPO);
            await settings.click("#address-form button");
        };
        const thief = (_, response) => { response.writeHead(307, { Location: site("localhost", "/thief") }).end(); };
        const back = (address) => (_, response, url) => { response.writeHead(302, { Location: address(url.searchParams) }).end(); };
        // Where Chrome gives up by itself, Firefox leaves the window open, with its own words for what is wrong.
        const closes = !FIREFOX ? undefined : async () => {
            await until(() => seen.some((s) => s.path === "/connect-extension"));
            await sleep(500);
            await browser.closeWindows();
        };
        for (const [name, given, said, during] of [
            ["a Harpo that sends the extension elsewhere", { "/api/extension": thief }, "does not answer"],
            ["something else than a Harpo", { "/api/extension": () => ({ status: 404, answer: {} }) }, "There is no Harpo at"],
            ["an older Harpo, which does not know of extensions", { "/api/extension": (_, response) => { response.removeHeader("Access-Control-Allow-Origin"); return { status: 404, answer: {} }; } }, "has to be Harpo 0.13 or newer"],
            ["one where the extension is switched off", { "/api/extension": () => ({ harpo: true, enabled: false, version: 1 }) }, "switched off"],
            ["one that is newer than the extension", { "/api/extension": () => ({ harpo: true, enabled: true, version: 2 }) }, "newer version of the extension"],
            ["one that is older", { "/api/extension": () => ({ harpo: true, enabled: true, version: 0 }) }, "too old for the extension"],
            ["a page that cannot be opened", { "/connect-extension": (_, response) => response.destroy() }, FIREFOX ? "was closed before" : "could not be opened", closes],
            ["an answer to another question", { "/connect-extension": back((q) => `${q.get("redirect_uri")}?code=c1&state=wrong`) }, "was not connected"],
            ["one that comes to another address", { "/connect-extension": back((q) => `${copy.redirect}/other?code=c1&state=${q.get("state")}`) }, FIREFOX ? "was closed before" : "was not connected", closes],
            ["Cancel", { "/connect-extension": back((q) => `${q.get("redirect_uri")}?error=access_denied&state=${q.get("state")}`) }, "was not connected"],
            ["a window that somebody closes", { "/connect-extension": (_, response) => { response.writeHead(200, { "Content-Type": "text/html" }).end("Sign in"); } }, "was closed before", async () => {
                await (await pageAt(browser, HARPO)).close();
            }],
            ["a code that Harpo does not take", { "/api/extension/connect": () => ({ status: 400, answer: { error: "The code is not valid any more." } }) }, "not valid any more"],
        ]) {
            answers = given;
            seen.length = 0;
            await tryAddress();
            await during?.();
            const problem = await problemOf(settings);
            const { address, token } = await kept();
            check(`not connected: ${name}`, problem?.includes(said) && !token && !address && asked("/connect").length === (given["/api/extension/connect"] ? 1 : 0), `${problem} ${address} ${token}`);
        }
        check("and nothing was asked for elsewhere", stolen.length === 0);

        // ---- connecting ----
        answers = {};
        seen.length = 0;
        await tryAddress();
        check("with the right answer it is connected", await state(`Connected to ${HARPO} as ann.`) && (await kept()).token === "token-1");
        const { query } = seen.find((s) => s.path === "/connect-extension");
        const { body } = asked("/connect")[0];
        check("with a secret that only its hash had been sent of", createHash("sha256").update(body.verifier).digest("base64url") === query.get("code_challenge") && query.get("code_challenge_method") === "S256"
            && body.redirectUri === query.get("redirect_uri") && ![...query.values()].includes(body.verifier), JSON.stringify(body));
        const connect = () => settings.evaluate(() => chrome.runtime.sendMessage({ type: "connect" }));
        await Promise.all([connect(), connect()]);
        check("asked twice at once, it connects once", asked("/connect").length === 2 && (await kept()).token === "token-2", String(asked("/connect").length));
        check("and ends the connection from before", same(asked("/disconnect").map((s) => s.token), ["token-1"]), JSON.stringify(asked("/disconnect")));
        check("it always asks Harpo itself, and sends no cookies", asked("").length === 2 && seen.filter((s) => s.path.startsWith("/api/")).every((s) => !s.cookie) && (await browser.defaultBrowserContext().cookies()).some((c) => c.name === "harpo"));

        // ---- the window ----
        let popup = await open(site("shop.test"));
        const before = asked("/connect").length;
        const answered = await popup.evaluate(async () => {
            const target = { tabId: (await chrome.tabs.query({ active: true, currentWindow: true }))[0].id };
            const [{ result }] = await chrome.scripting.executeScript({ target, func: () => Promise.race([chrome.runtime.sendMessage({ type: "connect" }).then((a) => JSON.stringify(a) ?? "nothing", () => "nothing"), new Promise((r) => setTimeout(r, 1000, "nothing"))]) });
            return result;
        });
        check("what runs inside a page cannot make it connect", answered === "nothing" && asked("/connect").length === before && (await kept()).token === "token-2", answered);
        const readInPage = await popup.evaluate(async () => {
            const target = { tabId: (await chrome.tabs.query({ active: true, currentWindow: true }))[0].id };
            const read = async () => JSON.stringify(await Promise.all(["local", "session"].map(async (area) => { try { return Object.keys(await chrome.storage[area].get()); } catch { return "refused"; } })));
            return JSON.parse((await chrome.scripting.executeScript({ target, func: read }))[0].result);
        });
        check("nor read the sign-in there, or in Chrome the address", same(readInPage, [FIREFOX ? ["address"] : "refused", "refused"]), JSON.stringify(readInPage));
        const labels = await popup.$$eval("#found button", (all) => all.map((b) => b.getAttribute("aria-label")));
        check("each button says which entry it is for", same(labels, ["Fill: Shop", "Fill code: Shop", "Copy username: Shop", "Copy password: Shop", "Copy code: Shop"]), labels.join());

        answers = { "/api/extension/search": async ({ term }) => { await sleep(term === "old" ? 900 : 0); return { entries: term === "none" ? [] : [entry({ name: `found ${term}`, match: null })], more: term === "many" }; } };
        const search = (term) => popup.$eval("#search", (e, t) => { e.value = t; e.dispatchEvent(new Event("input")); }, term);
        await search("old");
        await until(() => asked("/search").some((s) => s.body.term === "old"));
        await search("new");
        await sleep(1300);
        const hits = await popup.$eval("#hits", (e) => e.innerText);
        check("a late answer does not replace a newer one", hits.includes("found new") && !hits.includes("found old"), hits);
        const counts = [];
        await search("many");
        check("it says that there are more", !!await until(() => popup.$eval("#hits", (e) => e.innerText.includes("There are more than these 1."))));
        for (const [term, said] of [["one", "1 found."], ["many", "More than 1 found."], ["none", "Nothing found."]]) {
            await search(term);
            counts.push(!!await until(() => popup.$eval("#count", (e, s) => e.textContent === s, said), 3000));
        }
        check("how many there are is said for those who cannot see it", counts.every(Boolean), counts.join());
        await close(popup);

        answers = { "/api/extension/entries": thief };
        popup = await open(site("shop.test"));
        check("a sign-in is not sent elsewhere either", (await problemOf(popup))?.includes("does not answer") && stolen.length === 0);
        await close(popup);

        // ---- questions before filling in ----
        const ask = async (address, match = "same") => {
            answers = { "/api/extension/entries": () => ({ entries: [entry({ match, savedFor: match === "similar" ? "http://example.com" : null })], more: false }) };
            seen.length = 0;
            popup = await open(address);
            await click(popup, "Fill");
            return until(() => popup.$eval(".question:not([hidden])", (e) => e.innerText), 1500);
        };
        let question = await ask(site("shop.example.com"));
        check("on a public website without https it asks first", question?.includes("not encrypted") && !question.includes("saved for") && same(await values(), ["", ""]) && asked("/password").length === 0, question);
        const group = await popup.$eval(".question", (e) => [e.getAttribute("role"), document.getElementById(e.getAttribute("aria-labelledby"))?.innerText.includes("not encrypted"), document.activeElement.textContent]);
        check("the question is read out with its buttons, and Enter means Cancel", same(group, ["group", true, "Cancel"]), JSON.stringify(group));
        await click(popup, "Cancel");
        check("after Cancel the focus is back on the button", await popup.evaluate(() => document.activeElement.getAttribute("aria-label")) === "Fill: Shop" && !(await popup.$(".question:not([hidden])")));
        await click(popup, "Fill");
        await click(popup, "Fill in here");
        await isClosed();
        check("after a yes it fills in, and claims nothing about the address", same(await values(), ["ann", "correct horse"]) && asked("/password")[0]?.body.similar === false, JSON.stringify(asked("/password")));
        question = await ask(site("login.example.com"), "similar");
        check("both questions come at once", question?.includes("not encrypted") && question.includes("saved for example.com"), question);
        await click(popup, "Fill in here");
        await isClosed();
        check("and one yes answers both", asked("/password")[0]?.body.similar === true);
        await ask(site("shop.example.com", "/code"));
        await click(popup, "Cancel");
        await click(popup, "Fill code");
        question = await until(() => popup.$eval(".question:not([hidden])", (e) => e.innerText), 1500);
        const early = asked("/code").length;
        await click(popup, "Fill in here");
        await isClosed();
        check("the one-time code is asked about, too, and a yes fills in only that", question?.includes("not encrypted") && early === 0 && same(await values(), ["", "", "123456"]) && asked("/password").length === 0, `${question} ${JSON.stringify(await values())}`);
        const quiet = [];
        for (const address of [site("127.0.0.1"), site("router.test"), site("localhost")]) { // .test exists only in networks of one's own
            quiet.push(await ask(address) === null && await isClosed() && same(await values(), ["ann", "correct horse"]));
        }
        check("it does not ask on one's own network", quiet.every(Boolean), quiet.join());
        const hint = async (address) => {
            answers = { "/api/extension/entries": () => ({ entries: [entry({ match: "notEncrypted", savedFor: "https://x" })], more: false }) };
            popup = await open(address);
            const text = await popup.$eval("#found .note", (e) => e.textContent);
            await close(popup);
            return text;
        };
        const hints = [await hint(site("router.test")), await hint(site("shop.example.com"))];
        check("an entry for https is explained: change it for a device, open the website with https", hints[0].includes(`to http://router.test:${SITES}.`) && hints[1].endsWith("Open the website with https instead."), hints.join(" | "));

        // ---- filling in ----
        answers = {};
        popup = await open(site("shop.test", "/nothing"));
        await click(popup, "Fill");
        const problem = await problemOf(popup);
        check("without a form it says what to do, and the focus stays", problem?.includes("Click into its first field") && await until(() => popup.evaluate(() => document.activeElement.textContent === "Fill")), problem);
        await close(popup);
        for (const [name, where, expected, said] of [["a username that the page does not take", "/stubborn", ["", "correct horse"], "but the username is not"], ["a password that the page shows", "/shown", ["ann", ""], "Only the username is filled in"]]) {
            popup = await open(site("shop.test", where));
            await click(popup, "Fill");
            const told = await problemOf(popup);
            check(`the window stays and says so: ${name}`, told?.includes(said) && same(await values(), expected), `${told} ${JSON.stringify(await values())}`);
            await close(popup);
        }
        popup = await open(site("shop.test", "/two"));
        await click(popup, "Fill");
        await isClosed();
        check("of two forms, the page's own if nobody has clicked into one", same(await values(), ["ann", "correct horse"]) && same(await values(await (await web.$("#f")).contentFrame()), ["", ""]));
        popup = await open(site("shop.test", "/frames"));
        await click(popup, "Fill");
        await isClosed();
        const frame = await (await web.$("#f")).contentFrame();
        check("of two forms, the one in a frame that somebody clicked into", same(await values(frame), ["ann", "correct horse"]) && same(await values(), ["", ""]), JSON.stringify([await values(), await values(frame)]));

        // The browser has to find the very page of the frame gone: its address is that of the same website, before and after.
        let answer;
        answers = { "/api/extension/password": () => new Promise((done) => { answer = () => done({ password: "correct horse" }); }) };
        popup = await open(site("shop.test", "/frame"));
        await click(popup, "Fill");
        await until(() => answer);
        await web.evaluate(() => new Promise((done) => { f.onload = done; f.src = "/form"; }));
        answer();
        const changed = await problemOf(popup);
        const inFrame = await (await web.$("#f")).contentFrame();
        check("a frame that moves to another page of the website while Harpo is asked gets nothing", /cannot reach this page|page has changed/.test(changed) && await inFrame.evaluate(() => location.pathname) === "/form" && same(await values(inFrame), ["", ""]), `${changed} ${JSON.stringify(await values(inFrame))}`);
        await close(popup);

        // ---- copying ----
        const slowly = (given) => async () => { await sleep(2000); return given; }; // longer than a click counts, see firefox.js
        answers = { "/api/extension/password": slowly({ password: "correct horse" }), "/api/extension/code": slowly({ code: "123456", secondsLeft: 20 }) };
        popup = await open(site("shop.test"));
        // Firefox refuses it without a click. In Chrome the test has to.
        if (FIREFOX) {
            await browser.emptyClipboard();
        } else {
            await popup.evaluate(() => { navigator.clipboard.write = async () => { throw new DOMException("no", "NotAllowedError"); }; });
        }
        await popup.evaluate(() => { [...document.querySelectorAll("#found button")].find((b) => b.textContent === "Copy username").click(); });
        const notAllowed = await problemOf(popup);
        check("if the browser refuses to copy, it says so", notAllowed === "The browser did not allow copying. Click the button again." && !(await popup.$("#message:not(:empty)")) && !(await clipboard(popup)), notAllowed);
        const late = [];
        for (const label of ["Copy password", "Copy code"]) {
            late.push(await copied(popup, () => click(popup, label)), await until(() => popup.$eval("#message:not(:empty)", (e) => e.textContent)));
        }
        check("for copying it says so, and names no website", ["/password", "/code"].every((what) => { const { body } = asked(what).at(-1); return body.copy === true && !("website" in body); }), JSON.stringify([...asked("/password"), ...asked("/code")].map((s) => s.body)));
        const both = await copied(popup, async () => {
            seen.length = 0;
            await click(popup, "Copy password");
            await until(() => asked("/password").length === 1);
            await click(popup, "Copy username");
        });
        await sleep(2500); // until the password has come
        const lasting = [both, await clipboard(popup), await popup.evaluate(() => document.querySelector("#message").textContent + document.querySelector("#problem").textContent)];
        check("but does not replace what somebody has copied meanwhile", same(lasting, ["ann", "ann", "Username copied."]), JSON.stringify(lasting));
        check("what Harpo sends late is copied, too", same(late, ["correct horse", "Password copied.", "123456", "One-time code (good for 20 more seconds) copied."]), JSON.stringify([late, await popup.$eval("#problem", (e) => e.textContent)]));
        answers = { "/api/extension/password": () => ({ status: 429, answer: { error: "Too many passwords. Wait a minute." } }) };
        await click(popup, "Copy password");
        const refusal = await problemOf(popup);
        check("and if Harpo refuses, its reason is said", refusal === "Too many passwords. Wait a minute.", refusal);
        await close(popup);

        // ---- names that try to look like others ----
        answers = { "/api/extension/entries": () => ({ entries: [entry({ name: "x\u202Emoc.live\u202C", username: "\u202Emoc.live@nna" })], more: false }) };
        popup = await open(site("shop.test"));
        const shown = await popup.$eval("#found", (e) => e.innerText);
        check("characters that turn a text round are shown, not obeyed", !/[\u202A-\u202E]/.test(shown) && shown.includes("\uFFFDmoc.live@nna"), JSON.stringify(shown));
        check("and are copied as they are", await copied(popup, () => click(popup, "Copy username")) === "\u202Emoc.live@nna");
        await close(popup);

        // ---- the end of a connection ----
        answers = { "/api/extension/search": async () => { await sleep(600); return { status: 401, answer: { error: "Not connected any more." } }; } };
        const older = await settings.evaluate(async () => {
            const harpo = await import("./harpo.js");
            const asked = harpo.ask("search", { term: "x" }).catch((e) => e.connect);
            const session = await harpo.getSession();
            await harpo.setSession({ ...session, token: "newer" });
            return [await asked, (await harpo.getSession())?.token];
        });
        check("an old sign-in that has ended does not end a newer one", same(older, [true, "newer"]), JSON.stringify(older));

        const patience = await settings.evaluate(async (address) => {
            const harpo = await import("./harpo.js");
            const real = AbortSignal.timeout;
            const waited = [];
            AbortSignal.timeout = (ms) => { waited.push(ms); return real.call(AbortSignal, 300); }; // not to wait as long here
            const said = await harpo.requireHarpo(address).catch((e) => e.message);
            AbortSignal.timeout = real;
            return [said, waited];
        }, `${HARPO}/slow`);
        check("it does not wait for ever", patience[0].includes("does not answer") && same(patience[1], [15000]), JSON.stringify(patience));

        const told = [];
        for (const answer of [{ status: 500, answer: {} }, { status: 401, answer: {} }, { status: 404, answer: {} }]) {
            answers = { "/api/extension/disconnect": () => answer };
            told.push(await settings.evaluate(async () => {
                const harpo = await import("./harpo.js");
                const session = await harpo.getSession();
                const told = await harpo.disconnect();
                await harpo.setSession(session);
                return told;
            }));
        }
        check("only an answer that means the end counts as one", same(told, [false, true, true]), told.join());

        answers = { "/api/extension/disconnect": (_, response) => response.destroy() };
        await settings.bringToFront();
        await settings.click("#disconnect");
        const left = await problemOf(settings);
        check("Disconnect says so if Harpo could not be told", left?.includes("did not confirm") && left.includes("Your account") && !(await kept()).token && await state(`Not connected to ${HARPO}`), left);

        // ---- from the window, and back to it ----
        /** Clicks Connect. Harpo answers once the window is closed, as it is for people when the other one opens, and `work` is done. */
        const connectAndLeave = async (answer, work) => {
            let goOn;
            const mayGoOn = new Promise((done) => { goOn = done; });
            answers = { "/connect-extension": async (...all) => { await mayGoOn; answer(...all); } };
            seen.length = 0;
            popup = await open(site("shop.test"));
            await click(popup, "Connect", "#connect");
            await until(() => seen.some((s) => s.path === "/connect-extension")); // Chrome may have to start the extension's other part first
            await popup.close().catch(() => { }); // closed already
            await isClosed();
            await work?.();
            goOn();
        };
        await connectAndLeave(usual["/connect-extension"], () => web.goto(site("other.test")));
        const again = await until(windowTarget);
        popup = again && await ready();
        const seenThere = await popup?.evaluate(() => document.body.innerText);
        check("the window comes back after connecting, and does not call a website none", seenThere?.includes("cannot see this page") && seenThere.includes("click Harpo's icon again"), seenThere);
        if (popup) { await close(popup); }

        await settings.evaluate(() => chrome.storage.session.remove("session"));
        await connectAndLeave(back((q) => `${q.get("redirect_uri")}?error=access_denied&state=${q.get("state")}`));
        await until(() => settings.evaluate(async () => (await chrome.storage.session.get("problem")).problem));
        const twice = [];
        for (let i = 0; i < 2; i++) {
            popup = await open(site("shop.test"));
            twice.push(await popup.$eval("#problem", (e) => e.textContent));
            await close(popup);
        }
        check("what went wrong is said when the window is opened again, and once", same(twice, ["The extension was not connected.", ""]), twice.join(" | "));
        answers = {};
        await settings.bringToFront();
        await settings.evaluate(() => chrome.runtime.sendMessage({ type: "connect" }));
        await state("Connected");

        // ---- another Harpo ----
        for (const [what, next, silent] of [["forgotten", null], ["changed", "http://localhost:1"], ["forgotten and Harpo confirms nothing", null, true]]) { // in the settings, while Harpo's window is open
            await settings.evaluate(() => chrome.storage.session.remove("session"));
            await connectAndLeave(usual["/connect-extension"], () => {
                if (silent) { answers["/api/extension/disconnect"] = () => ({ status: 500, answer: {} }); }
                return settings.evaluate((address) => address ? chrome.storage.local.set({ address }) : document.querySelector("#other").click(), next);
            });
            await until(() => asked("/disconnect").length === 1);
            await until(() => settings.evaluate(async () => (await chrome.storage.session.get("problem")).problem));
            const { address, token } = await kept();
            const last = asked("/connect").length;
            check(`no connection is left if the address is ${what} while it connects`, last === 1 && asked("/disconnect").length === 1 && /^token-/.test(asked("/disconnect")[0].token) && !token && (address ?? null) === next
                && await settings.evaluate(async () => (await chrome.storage.session.get("problem")).problem).then((said) => said.includes("has changed meanwhile") && said.includes("did not confirm") === !!silent), JSON.stringify([address, token, last, asked("/disconnect").length]));
            await settings.evaluate((address) => Promise.all([chrome.storage.local.set({ address }), chrome.storage.session.remove("problem")]), HARPO);
        }
        answers = {};
        await settings.bringToFront();
        await settings.evaluate(() => chrome.runtime.sendMessage({ type: "connect" }));
        await state("Connected");
        await settings.bringToFront();
        seen.length = 0;
        await settings.click("#other");
        await settings.waitForSelector("#address-form:not([hidden])");
        const gone = await kept();
        check("Use another Harpo ends the connection and forgets the address", !gone.address && !gone.token && asked("/disconnect").length === 1 && await settings.$eval("#address", (e) => e.value) === HARPO, JSON.stringify(gone));
        popup = await open(site("shop.test"));
        const nowhere = await popup.evaluate(() => document.body.innerText);
        check("without an address the window leads to the settings", nowhere.includes("Tell the extension where your Harpo is.") && nowhere.includes("Open the settings"), nowhere);
    } catch (error) {
        check("suite ran to completion", false, error.stack);
    } finally {
        await browser?.close();
        for (const server of [harpo, websites]) { server.close(); server.closeAllConnections(); }
        copy.remove();
    }
    const passed = results.filter(Boolean).length;
    console.log(`\n${passed}/${results.length} checks passed`);
    process.exit(passed === results.length ? 0 : 1);
})();
