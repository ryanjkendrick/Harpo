// End-to-end check of signing in with OpenID Connect, against a real Keycloak and
// two sites behind a proxy with HTTPS (single-sign-on/compose.yml):
//
//  - the way there and back, and that nothing of the provider's stays in the browser
//  - who is a site admin, by a role at the provider
//  - somebody renamed there keeps their name and vault here, at both sites, and
//    whoever gets the old name there is refused
//  - signing out, and the way on to signing out there
//  - somebody disabled there, or without the admin role any more, is signed out here
//  - the provider being down signs out nobody at once
//
// Starts the containers itself, under names of their own, and removes them
// afterwards, with their data. Needs openssl, and an image: `docker build -t harpo:latest .`
// SSO_SCOPES="openid profile email offline_access" runs it with Keycloak's offline tokens.
const { execFileSync } = require("child_process");
const fs = require("fs");
const https = require("https");
const os = require("os");
const path = require("path");
const puppeteer = require("puppeteer");

const PORT = process.env.SSO_PORT || "8443";
const HQ = `https://hq.harpo.test:${PORT}`;
const BRANCH = `https://branch.harpo.test:${PORT}`;
const KEYCLOAK = `https://sso.harpo.test:${PORT}`;
const SHOTS = process.env.HARPO_SHOTS; // a folder for screenshots, and the servers' logs if something fails
const CERTS = fs.mkdtempSync(path.join(os.tmpdir(), "harpo-e2e-sso-"));

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const results = [];
function check(name, ok, detail = "") {
    results.push({ name, ok });
    console.log(`${ok ? "PASS" : "FAIL"}  ${name}${!ok && detail ? "  [" + detail + "]" : ""}`);
}

const compose = (...args) => execFileSync("docker", ["compose", ...(process.env.SSO_PROJECT ? ["-p", process.env.SSO_PROJECT] : []), "-f", path.join(__dirname, "single-sign-on", "compose.yml"), ...args],
    { env: { ...process.env, SSO_PORT: PORT, SSO_CERTS: CERTS }, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 1 << 26 });

async function until(what, probe, ms = 30000) {
    const end = Date.now() + ms;
    for (;;) {
        const value = await Promise.resolve().then(probe).catch(() => null);
        if (value) {
            return value;
        }
        if (Date.now() > end) {
            throw new Error("gave up waiting for " + what);
        }
        await sleep(500);
    }
}

// The names exist only for the containers and the browser, so say where they are.
function request(address, { method = "GET", headers = {}, body } = {}) {
    return new Promise((resolve, reject) => {
        const sent = https.request(address, {
            method, headers: body ? { ...headers, "content-length": Buffer.byteLength(body) } : headers, ca: fs.readFileSync(path.join(CERTS, "proxy.crt")), agent: false,
            lookup: (_, options, done) => options.all ? done(null, [{ address: "127.0.0.1", family: 4 }]) : done(null, "127.0.0.1", 4),
        }, (response) => {
            let text = "";
            response.on("data", (chunk) => { text += chunk; });
            response.on("end", () => resolve({ status: response.statusCode, text, json: () => JSON.parse(text) }));
        });
        sent.on("error", reject);
        sent.end(body);
    });
}

// Keycloak's administration, as somebody there would use it.
async function admin(method, where, body) {
    const token = (await request(`${KEYCLOAK}/realms/master/protocol/openid-connect/token`, {
        method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
        body: "grant_type=password&client_id=admin-cli&username=admin&password=admin",
    })).json().access_token;
    const answer = await request(`${KEYCLOAK}/admin/realms/harpo${where}`, {
        method, headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: body && JSON.stringify(body),
    });
    if (answer.status >= 300) {
        throw new Error(`Keycloak: ${method} ${where} ${answer.status} ${answer.text}`);
    }
    return answer.text ? answer.json() : null;
}
const person = async (username) => (await admin("GET", `/users?exact=true&username=${username}`))[0];

const text = (page, selector = "body") => page.evaluate((s) => document.querySelector(s)?.textContent.replace(/\s+/g, " ").trim() ?? "", selector);
const at = (page) => new URL(page.url()).pathname;
const open = (page, address) => page.goto(address, { waitUntil: "networkidle2" });
// Synthetic clicks only: see "Things headless Chrome does differently".
const follow = (page, selector) => Promise.all([
    page.waitForNavigation({ waitUntil: "networkidle2" }), page.evaluate((s) => document.querySelector(s).click(), selector)])
    .catch(async (e) => { throw new Error(`${selector}: ${e.message} at ${page.url()} ${await text(page).catch(() => "")}`.slice(0, 600)); });
const shot = async (page, name) => SHOTS && page.screenshot({ path: path.join(SHOTS, name + ".png") });
const setValue = (page, selector, value) => page.evaluate((sel, val) => {
    const el = document.querySelector(sel);
    el.focus();
    el.value = val;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
}, selector, value);

(async () => {
    const logs = [];
    let browser;
    async function newBrowser() {
        const context = await browser.createBrowserContext();
        const page = await context.newPage();
        page.on("console", (m) => logs.push(m.text()));
        page.on("pageerror", (e) => logs.push("Uncaught " + e.message));
        return page;
    }

    // From Harpo's page to Keycloak's, and back. Keycloak asks only if it does not know the browser yet.
    async function signIn(page, site, username, password) {
        await open(page, `${site}/login`);
        await follow(page, ".provider-sign-in");
        if (page.url().startsWith(KEYCLOAK)) {
            await page.type("#username", username);
            await page.type("#password", password);
            await follow(page, "#kc-login");
        }
        return page.url().startsWith(site) && at(page) === "/";
    }
    const username = async (page, site) => {
        await open(page, `${site}/account`);
        return (await page.evaluate(() => document.querySelector(".user-chip")?.title ?? "")).match(/\((.*)\)/)?.[1];
    };
    const signedOut = (page, site) => until("the session to end", async () => {
        await open(page, `${site}/account`);
        return at(page) === "/login";
    }, 130000);

    try {
        execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Harpo test",
            "-addext", "subjectAltName=DNS:sso.harpo.test,DNS:hq.harpo.test,DNS:branch.harpo.test",
            "-keyout", path.join(CERTS, "proxy.key"), "-out", path.join(CERTS, "proxy.crt")], { stdio: "ignore" });
        fs.chmodSync(CERTS, 0o755); // the containers have users of their own
        fs.chmodSync(path.join(CERTS, "proxy.key"), 0o644);
        compose("up", "-d");
        browser = await puppeteer.launch({
            headless: "new", args: [`--host-resolver-rules=MAP *.harpo.test 127.0.0.1`, "--ignore-certificate-errors"],
        });
        for (const [what, address] of [["Keycloak", `${KEYCLOAK}/realms/harpo/.well-known/openid-configuration`], ["hq", `${HQ}/login`], ["branch", `${BRANCH}/login`]]) {
            await until(what, async () => (await request(address)).status === 200, 180000);
        }

        // ---- the way there and back ----
        const ben = await newBrowser();
        await open(ben, `${HQ}/login`);
        check("the sign-in page has the button, and no password field", await text(ben, ".provider-sign-in") === "Sign in with Contoso" && !(await ben.$("input[type=password]")));
        await shot(ben, "sso-sign-in");
        check("somebody new signs in", await signIn(ben, HQ, "ben", "ben"), ben.url());
        check("under the name and display name from there", await text(ben, ".user-chip") === "Ben Baker" && await username(ben, HQ) === "ben");
        check("where nothing about one-time codes is offered", !(await ben.$('a[href="/account/codes"]')) && (await text(ben)).includes("You sign in with Contoso"));
        await shot(ben, "sso-account");
        const cookies = await ben.browserContext().cookies();
        const here = cookies.filter((c) => c.domain.includes("hq.") && !/antiforgery/i.test(c.name));
        check("the browser keeps only the session's cookie, secure and closed to scripts",
            here.length === 1 && here[0].httpOnly && here[0].secure, JSON.stringify(here.map((c) => ({ ...c, value: "" }))));
        await open(ben, `${HQ}/admin`);
        check("without being a site admin", at(ben) !== "/admin" || !(await ben.$(".accounts-table, .audit-table")), ben.url());

        const ada = await newBrowser();
        await signIn(ada, HQ, "ada", "ada");
        await open(ada, `${HQ}/admin`);
        check("the role at the provider makes a site admin", at(ada) === "/admin" && !!(await ada.$('.side-link[href="/admin"]')), ada.url());
        await shot(ada, "sso-admin");

        // ---- one person, whatever they are called ----
        await open(ben, `${HQ}/`);
        await until("the vault's page to be live", async () => {
            await ben.evaluate(() => document.querySelector(".vault-toolbar .btn-primary").click());
            await sleep(400);
            return ben.$(".modal-panel form");
        });
        await setValue(ben, '.modal-panel input[placeholder="e.g. GitHub"], .modal-panel form input', "Ben's own entry");
        await setValue(ben, ".modal-panel input.mono, .modal-panel input[type=password]", "Hx7!kept-through-a-rename");
        await ben.evaluate(() => document.querySelector(".modal-panel form").requestSubmit());
        await until("the entry", async () => (await text(ben)).includes("Ben's own entry") && !(await ben.$(".modal-panel")));

        const { id, ...rest } = await person("ben");
        await admin("PUT", `/users/${id}`, { ...rest, username: "benjamin", lastName: "Butcher" });
        const again = await newBrowser();
        check("somebody renamed there signs in", await signIn(again, HQ, "benjamin", "ben"), again.url());
        check("with the new display name", await text(again, ".user-chip") === "Ben Butcher", await text(again, ".user-chip"));
        check("and still has their vault", (await text(again)).includes("Ben's own entry"));
        check("and username", await username(again, HQ) === "ben");
        const branch = await newBrowser();
        check("the same person signs in at the other site", await signIn(branch, BRANCH, "benjamin", "ben"), branch.url());
        check("and has the same vault there", await until("the entry at the branch", async () => {
            await open(branch, `${BRANCH}/`);
            return (await text(branch)).includes("Ben's own entry");
        }).catch(() => false));

        await admin("POST", "/users", { username: "ben", enabled: true, firstName: "Another", lastName: "Ben", email: "ben2@contoso.test", emailVerified: true,
            credentials: [{ type: "password", value: "other", temporary: false }] });
        const other = await newBrowser();
        const let_in = await signIn(other, HQ, "ben", "other");
        check("whoever gets the old name there is refused", !let_in && at(other) === "/login" && (await text(other)).includes("somebody in Harpo already has your username"), await text(other));
        await shot(other, "sso-refused");

        await open(branch, `${BRANCH}/login`);
        const asked = await newBrowser();
        await open(asked, `${BRANCH}/login`);
        check("a site with accounts of its own offers both", !!(await asked.$(".provider-sign-in")) && !!(await asked.$("input[type=password]")));
        await shot(asked, "sso-both");

        // ---- signing out ----
        await open(again, `${HQ}/`);
        await follow(again, ".logout-form button");
        check("signing out says that the provider may not know", at(again) === "/login" && (await text(again, ".signed-out")).includes("may still be signed in to Contoso"));
        await shot(again, "sso-signed-out");
        await follow(again, ".signed-out a");
        check("and leads there", again.url().startsWith(KEYCLOAK) && /log ?out/i.test(await text(again)), again.url());

        // ---- people who leave ----
        const [cleo, dan] = [await newBrowser(), await newBrowser()];
        check("two more sign in", await signIn(cleo, HQ, "cleo", "cleo") && await signIn(dan, HQ, "dan", "dan"));
        // Ada signs out and at once in again: what Harpo then tells the provider must not end the new session.
        await open(ada, `${HQ}/`);
        await follow(ada, ".logout-form button");
        const forgets = /offline_access/.test(process.env.SSO_SCOPES); // Keycloak keeps no session of its own then
        check("signing out here leaves the provider's session, so nothing is asked", await signIn(ada, HQ, forgets ? "ada" : "nobody", "ada"), ada.url());
        const { id: danId, ...dans } = await person("dan");
        await admin("PUT", `/users/${danId}`, { ...dans, enabled: false });
        const role = await admin("GET", "/roles/harpo-admin");
        await admin("DELETE", `/users/${(await person("cleo")).id}/role-mappings/realm`, [role]);
        await Promise.all([
            signedOut(dan, HQ).then(() => check("somebody disabled there is signed out here", true), (e) => check("somebody disabled there is signed out here", false, e.message)),
            signedOut(cleo, HQ).then(() => check("somebody without the admin role any more, too", true), (e) => check("somebody without the admin role any more, too", false, e.message)),
        ]);
        check("who can come back, without it", await signIn(cleo, HQ, "cleo", "cleo") && !(await cleo.$('.side-link[href="/admin"]')), cleo.url());
        check("but not somebody disabled", !(await signIn(dan, HQ, "dan", "dan")), dan.url());
        check("and nobody else was signed out, nor whoever signed out and in again", await username(ada, HQ) === "ada");

        // ---- the provider is down ----
        compose("stop", "-t", "2", "keycloak");
        const nobody = await newBrowser();
        await open(nobody, `${HQ}/login`);
        await follow(nobody, ".provider-sign-in");
        await sleep(95000); // so that everybody has been due at least once
        check("nobody is signed out because the provider is down", await username(ada, HQ) === "ada", ada.url());
        compose("restart", "-t", "2", "hq");
        await until("hq", async () => (await request(`${HQ}/login`)).status === 200, 60000);
        await open(nobody, `${HQ}/login`);
        await follow(nobody, ".provider-sign-in");
        check("signing in says so", at(nobody) === "/login" && (await text(nobody)).includes("cannot be reached at the moment"), await text(nobody));
        await shot(nobody, "sso-provider-down");

        // One after the other: together, a line of one can come between two of the other.
        const lines = ["hq", "branch"].map((site) => compose("logs", "--no-log-prefix", site)).join("\n");
        check("no token or secret is in a server log", !/eyJ[\w-]{10}|e2e-client-secret/.test(lines));
        check("no page broke the content security policy or threw", logs.filter((l) => /Content Security|Uncaught|unhandled/i.test(l)).length === 0, logs.join(" | "));
        const all = lines.split("\n");
        const errors = all.flatMap((l, i) => /^\s*(fail|crit):/.test(l) ? [all.slice(i, i + 2).join(" ")] : [])
            .filter((l) => !/did not answer whether|Nobody can sign in through the provider/.test(l)); // while it was down
        check("the servers logged no other errors", errors.length === 0, errors.slice(0, 3).join(" | "));
    } catch (err) {
        check("suite ran to completion", false, err.message);
    } finally {
        if (SHOTS && results.some((r) => !r.ok)) {
            fs.writeFileSync(path.join(SHOTS, "single-sign-on.log"), compose("logs"));
        }
        await browser?.close();
        if (!process.env.SSO_KEEP) {
            compose("down", "-v", "-t", "3");
            fs.rmSync(CERTS, { recursive: true });
        }
    }

    const failed = results.filter((r) => !r.ok).length;
    console.log(`\n${results.length - failed}/${results.length} checks passed`);
    process.exit(failed ? 1 : 0);
})();
