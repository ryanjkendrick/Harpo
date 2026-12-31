// End-to-end check of signing in with OpenID Connect, against a real Keycloak and
// three sites behind a proxy with HTTPS (single-sign-on/compose.yml):
//
//  - the way there and back, and that nothing of the provider's stays in the browser
//  - who is a site admin, by a role at the provider
//  - somebody renamed there keeps their name and vault here, at both sites, and
//    whoever gets the old name there is refused, until a site admin links them
//  - somebody with an account from before proves it with their password and keeps their vault
//  - the browser extension, connected the same way, over HTTPS
//  - signing out, and the way on to signing out there
//  - somebody disabled there, or without the admin role any more, is signed out here
//  - beside a real Active Directory (Samba), that says who somebody is, who is a site admin
//    and who may stay, and its password opens nothing any more
//  - the provider being down signs out nobody at once
//
// Starts the containers itself, under names of their own, and removes them
// afterwards, with their data. Needs openssl, and an image: `docker build -t harpo:latest .`
// SSO_SCOPES="openid profile email offline_access" runs it with Keycloak's offline tokens.
const { execFileSync } = require("child_process");
const { createHmac } = require("crypto");
const fs = require("fs");
const https = require("https");
const os = require("os");
const path = require("path");
const puppeteer = require("puppeteer");
const copyExtension = require("./extension-copy");

const PORT = process.env.SSO_PORT || "8443";
const HQ = `https://hq.harpo.test:${PORT}`;
const BRANCH = `https://branch.harpo.test:${PORT}`;
const OFFICE = `https://office.harpo.test:${PORT}`;
const KEYCLOAK = `https://sso.harpo.test:${PORT}`;
const SHOTS = process.env.HARPO_SHOTS; // a folder for screenshots, and the servers' logs if something fails
const CERTS = fs.mkdtempSync(path.join(os.tmpdir(), "harpo-e2e-sso-"));

const EXTENSION = copyExtension(["https://hq.harpo.test/*"]);

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const results = [];
function check(name, ok, detail = "") {
    results.push({ name, ok });
    console.log(`${ok ? "PASS" : "FAIL"}  ${name}${!ok && detail ? "  [" + detail + "]" : ""}`);
}

let adPasswords = "true"; // Auth:Ldap:PasswordSignIn at the office
const compose = (...args) => execFileSync("docker", ["compose", ...(process.env.SSO_PROJECT ? ["-p", process.env.SSO_PROJECT] : []), "-f", path.join(__dirname, "single-sign-on", "compose.yml"), ...args],
    { env: { SSO_AD_PASSWORDS: adPasswords, ...process.env, SSO_PORT: PORT, SSO_CERTS: CERTS, SSO_EXTENSION_ID: EXTENSION.id }, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 1 << 26 });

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
// Replacing a container changes the computer's network for a moment. Chrome then drops what it is just loading, and the page
// gets the offline vault, as it should. So nobody loads anything meanwhile. Linux takes up to two seconds after the start
// to settle the new interface's IPv6 address, which is another such change.
const OFFLINE = /<title>(.*)<\/title>/.exec(fs.readFileSync(path.join(__dirname, "../../src/Harpo/wwwroot/offline.html"), "utf8"))[1];
let loading = 0, quiet = Promise.resolve();
async function load(what) {
    await quiet;
    loading++;
    try { return await what(); } finally { loading--; }
}
async function whileNobodyLoads(change) {
    let done;
    quiet = new Promise((resolve) => { done = resolve; });
    try {
        do { await sleep(50); } while (loading);
        change();
        await sleep(5000);
    } finally { done(); }
}
const open = (page, address) => load(() => page.goto(address, { waitUntil: "networkidle2" }));
// Synthetic clicks only: see "Things headless Chrome does differently".
const follow = (page, selector) => load(() => Promise.all([
    page.waitForNavigation({ waitUntil: "networkidle2" }), page.evaluate((s) => document.querySelector(s).click(), selector)]))
    .catch(async (e) => { throw new Error(`${selector}: ${e.message} at ${page.url()} ${await text(page).catch(() => "")}`.slice(0, 600)); });
const shot = async (page, name) => SHOTS && page.screenshot({ path: path.join(SHOTS, name + ".png"), fullPage: true });
// For the user manual: one section, as wide as on a desktop.
async function sectionShot(page, name, selector) {
    if (SHOTS) {
        const before = page.viewport();
        await page.setViewport({ width: 1100, height: 900 });
        await (await page.$(selector)).screenshot({ path: path.join(SHOTS, name + ".png") });
        await page.setViewport(before);
    }
}
const setValue = (page, selector, value) => page.evaluate((sel, val) => {
    const el = document.querySelector(sel);
    el.focus();
    el.value = val;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
}, selector, value);

// Fills in a plain form by its fields' names and sends it.
async function submit(page, form, fields) {
    for (const [name, value] of Object.entries(fields)) {
        await setValue(page, `input[name="${name}"]`, value);
    }
    await load(() => Promise.all([
        page.waitForNavigation({ waitUntil: "networkidle2" }).catch(() => { }),
        page.evaluate((sel) => document.querySelector(sel).requestSubmit(), form),
    ]));
    await sleep(300);
}

// What an authenticator app shows for a key (RFC 6238).
function appCode(key, at = Date.now()) {
    const bits = [...key.replace(/\s/g, "")].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(Math.floor(at / 30000)));
    const hash = createHmac("sha1", Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)))).update(counter).digest();
    return String((hash.readUInt32BE(hash[19] & 15) & 0x7fffffff) % 1000000).padStart(6, "0");
}

// A click on an interactive page counts only once its connection is up: repeat until it shows.
const press = (page, find, shows) => until(shows, async () => {
    await page.evaluate(find);
    await sleep(400);
    return page.$(shows);
});

// Adds an entry to the vault that is open.
async function store(page, name) {
    await press(page, () => document.querySelector(".modal-panel") || document.querySelector(".vault-toolbar .btn-primary").click(), ".modal-panel form");
    await setValue(page, '.modal-panel input[placeholder="e.g. GitHub"], .modal-panel form input', name);
    await setValue(page, ".modal-panel input.mono, .modal-panel input[type=password]", "Hx7!kept-through-a-rename");
    await page.evaluate(() => document.querySelector(".modal-panel form").requestSubmit());
    await until("the entry", async () => (await text(page)).includes(name) && !(await page.$(".modal-panel")));
}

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
    async function signIn(page, site, username, password, again = true) {
        await open(page, `${site}/login`);
        await follow(page, ".provider-sign-in");
        if (page.url().startsWith(KEYCLOAK)) {
            await page.type("#username", username);
            await page.type("#password", password);
            await follow(page, "#kc-login");
        }
        if (again && await page.title() === OFFLINE) {
            // The browser lost its connection, whatever Harpo did. Not hidden, as it should be rare.
            console.log(`NOTE  the offline vault came up at ${page.url()}: signing in once more`);
            return signIn(page, site, username, password, false);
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
            "-addext", "subjectAltName=DNS:sso.harpo.test,DNS:hq.harpo.test,DNS:branch.harpo.test,DNS:office.harpo.test",
            "-keyout", path.join(CERTS, "proxy.key"), "-out", path.join(CERTS, "proxy.crt")], { stdio: "ignore" });
        fs.chmodSync(CERTS, 0o755); // the containers have users of their own
        fs.chmodSync(path.join(CERTS, "proxy.key"), 0o644);
        compose("up", "-d");
        browser = await puppeteer.launch({
            headless: "new", pipe: true, enableExtensions: [EXTENSION.folder], args: [`--host-resolver-rules=MAP *.harpo.test 127.0.0.1`, "--ignore-certificate-errors"],
        });
        for (const [what, address] of [["Keycloak", `${KEYCLOAK}/realms/harpo/.well-known/openid-configuration`], ["hq", `${HQ}/login`], ["branch", `${BRANCH}/login`], ["office", `${OFFICE}/login`]]) {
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

        // ---- the browser extension, in the browser's own profile ----
        const pageAt = (address) => until(`a page at ${address}`, async () => {
            const target = browser.targets().find((t) => t.url().startsWith(address) && ["page", "webview", "other"].includes(t.type()) && t.browserContext() === browser.defaultBrowserContext());
            return target && (await target.page() ?? await target.asPage());
        });
        const settings = await pageAt(`${EXTENSION.pages}options.html`);
        await settings.waitForSelector("#address-form:not([hidden])");
        await settings.type("#address", HQ.slice("https://".length)); // https is what is meant when nothing is said
        await settings.click("#address-form button");
        const connecting = await pageAt(HQ);
        await connecting.waitForSelector(".provider-sign-in");
        await follow(connecting, ".provider-sign-in");
        await connecting.type("#username", "ben");
        await connecting.type("#password", "ben");
        await follow(connecting, "#kc-login");
        check("signing in for the extension leads back to its question", at(connecting) === "/connect-extension" && !!(await connecting.$(".connect-extension button[type=submit]")), connecting.url().slice(0, 100));
        await shot(connecting, "sso-extension");
        await connecting.evaluate(() => document.querySelector(".connect-extension button[type=submit]").click());
        const connected = (as) => until("the extension", () => settings.$eval("#state", (e, s) => e.textContent === s, as), 15000).then(() => true, () => false);
        check("and it is connected", await connected(`Connected to ${HQ} as ben.`), await text(settings));
        const found = await settings.evaluate(async () => { const { ask } = await import("./harpo.js"); return await ask("search", { term: "a" }).then((a) => JSON.stringify(a), (e) => e.message); });
        check("and gets answers through the proxy", found === '{"entries":[],"more":false}', found);
        await settings.close();

        // ---- beside Active Directory, while the rest goes on ----
        const office = (async () => {
            const AD = "Passw0rd!";
            await until("the directory", () => compose("ps", "samba", "--format", "{{.Health}}").trim() === "healthy", 240000);
            compose("exec", "-T", "samba", "samba-tool", "user", "create", "svc-harpo", AD);
            const [lace, grace] = [await newBrowser(), await newBrowser()];
            await open(lace, `${OFFICE}/login`);
            check("beside Active Directory both the button and a password work", (await text(lace)).includes("or with a password") && !!(await lace.$("input[type=password]")), await text(lace));

            // At hq "ada" is hers by what Keycloak calls her. Here that is somebody in the directory, and a site admin.
            await until("hq's link", async () => { await signIn(lace, OFFICE, "ada", "ada"); return (await text(lace, ".known-name")).includes("ada"); });
            check("a name from another site is not enough: the directory has to know them", at(lace) === "/login/first"
                && (await text(lace, "h1")) === "Who are you in Active Directory?" && !(await lace.$(".new-here")), await text(lace));
            await shot(lace, "sso-directory");
            await submit(lace, "form", { "Before.Username": "ada", "Before.Password": "ada" });
            check("the password there does not do", at(lace) === "/login/first" && (await text(lace, ".alert-error")).includes("Invalid username or password"), await text(lace));
            await submit(lace, "form", { "Before.Username": "ada", "Before.Password": AD });
            check("that of the directory does, once", at(lace) === "/" && await username(lace, OFFICE) === "ada", lace.url() + await text(lace));
            check("and the directory makes her a site admin", !!(await lace.$('.side-link[href="/admin"]')), await text(lace));

            await admin("POST", "/users", { username: "g.hopper", enabled: true, firstName: "Grace", lastName: "at Contoso", email: "g@contoso.test", emailVerified: true,
                credentials: [{ type: "password", value: "g", temporary: false }] });
            await admin("POST", `/users/${(await person("g.hopper")).id}/role-mappings/realm`, [await admin("GET", "/roles/harpo-admin")]);
            await signIn(grace, OFFICE, "g.hopper", "g");
            await open(lace, `${OFFICE}/admin`);
            await until("the list", () => lace.$(".refused-table"));
            check("a site admin sees who has not said who they are yet", (await text(lace, ".refused-table")).includes("Grace at Contoso g.hopper has not said yet"), await text(lace, ".refused-table"));
            await press(lace, () => document.querySelector(".modal-panel") || document.querySelector(".refused-table button").click(), ".link-username");
            await setValue(lace, ".link-username", "grace");
            await lace.evaluate(() => document.querySelector(".modal-panel form").requestSubmit());
            await until("the question", () => lace.$(".name-in-use"));
            check("and who a name is in the directory", (await text(lace, ".name-in-use")).includes("In Active Directory, 'grace' is Grace Hopper."), await text(lace, ".name-in-use"));
            await shot(lace, "sso-directory-link");
            await submit(grace, "form", { "Before.Username": "HARPO\\grace", "Before.Password": AD });
            check("somebody proves their name, whatever they are called at the provider", at(grace) === "/" && await username(grace, OFFICE) === "grace", grace.url() + await text(grace));
            check("whose role there makes nobody a site admin here", !(await grace.$('.side-link[href="/admin"]')));
            const form = await newBrowser();
            await open(form, `${OFFICE}/login`);
            await submit(form, "form", { "Model.Username": "grace", "Model.Password": AD });
            check("her password alone opens nothing any more", at(form) === "/login" && (await text(form)).includes("If that is you, sign in that way"), await text(form));

            compose("exec", "-T", "samba", "samba-tool", "user", "disable", "grace");
            adPasswords = "false";
            await whileNobodyLoads(() => compose("up", "-d", "--no-deps", "office"));
            await until("the office", async () => (await request(`${OFFICE}/login`)).status === 200, 60000);
            await open(form, `${OFFICE}/login`);
            check("with password sign-in off there is only the button", !!(await form.$(".provider-sign-in")) && !(await form.$("input[type=password]")), await text(form));
            check("which goes on working", await username(lace, OFFICE) === "ada" && await signIn(form, OFFICE, "ada", "ada"), form.url());
            await admin("POST", "/users", { username: "newer", enabled: true, firstName: "New", lastName: "Er", email: "newer@contoso.test", emailVerified: true,
                credentials: [{ type: "password", value: "newer", temporary: false }] });
            compose("exec", "-T", "samba", "samba-tool", "user", "create", "newer.ad", AD);
            const newer = await newBrowser();
            await signIn(newer, OFFICE, "newer", "newer");
            await submit(newer, "form", { "Before.Username": "newer.ad", "Before.Password": AD });
            check("as does proving a name with the password", await username(newer, OFFICE) === "newer.ad", newer.url() + await text(newer));
            await signedOut(grace, OFFICE);
            check("somebody disabled in the directory is signed out", true);
            check("and stays out, though the provider lets them in", !(await signIn(grace, OFFICE, "g.hopper", "g"))
                && (await text(grace)).includes("Your Active Directory account is disabled"), grace.url() + await text(grace));
            await shot(grace, "sso-directory-disabled");

            // Enabled again, but past its end date, which the directory itself only looks at with a password.
            const ad = (...args) => compose("exec", "-T", "samba", "samba-tool", "user", ...args);
            ad("enable", "grace");
            ad("setexpiry", "grace", "--days=0");
            check("nor does somebody whose account has expired", !(await signIn(grace, OFFICE, "g.hopper", "g"))
                && (await text(grace)).includes("has expired"), grace.url() + await text(grace));
            ad("setexpiry", "grace", "--noexpiry");
            check("until the date is taken off", await signIn(grace, OFFICE, "g.hopper", "g") && await username(grace, OFFICE) === "grace", grace.url());
            // The name goes to somebody else, a site admin.
            ad("rename", "grace", "--samaccountname=grace.h", "--upn=grace.h@harpo.lab");
            ad("create", "grace", AD, "--given-name=Gracia", "--surname=Newman", "--use-username-as-cn");
            compose("exec", "-T", "samba", "samba-tool", "group", "addmembers", "Harpo Admins", "grace");
            await signedOut(grace, OFFICE);
            await signIn(grace, OFFICE, "g.hopper", "g");
            check("whoever loses their name in the directory does not become the one who gets it", at(grace) === "/login/first"
                && (await text(grace, ".known-name")).includes("another account has that name in Active Directory now"), grace.url() + await text(grace));
            await shot(grace, "sso-directory-renamed");

            // A site admin gives her the new name, and what she leaves under the old one is not for the next.
            const change = async (label, shows) => {
                await open(lace, `${OFFICE}/admin`);
                await until("the people", () => lace.$(".links-table"));
                await until(shows, async () => {
                    await lace.evaluate((l) => document.querySelector(".modal-panel") || [...document.querySelectorAll(".links-table tbody tr")]
                        .filter((r) => r.querySelector(".mono").textContent === "grace").flatMap((r) => [...r.querySelectorAll("button")])
                        .find((b) => b.textContent.startsWith(l))?.click(), label);
                    await sleep(400);
                    return lace.$(shows);
                });
            };
            await change("Link to", ".link-username");
            await setValue(lace, ".link-username", "grace.h");
            await lace.evaluate(() => document.querySelector(".modal-panel form").requestSubmit());
            await until("the question", () => lace.$(".name-in-use"));
            await sleep(1200);
            await lace.evaluate(() => document.querySelector(".modal-panel form").requestSubmit());
            await until("the answer", async () => !(await lace.$(".modal-panel")));
            check("until a site admin links her to the new name", await signIn(grace, OFFICE, "g.hopper", "g") && await username(grace, OFFICE) === "grace.h", grace.url() + await text(grace));

            await admin("POST", "/users", { username: "gracia", enabled: true, firstName: "Gracia", lastName: "Newman", email: "gracia@contoso.test", emailVerified: true,
                credentials: [{ type: "password", value: "gracia", temporary: false }] });
            const gracia = await newBrowser();
            await signIn(gracia, OFFICE, "gracia", "gracia");
            await submit(gracia, "form", { "Before.Username": "grace", "Before.Password": AD });
            check("whoever has the old name now does not get what is under it", at(gracia) === "/login/first"
                && (await text(gracia, ".alert-error")).includes("Another account had that username before"), gracia.url() + await text(gracia));
            await change("Free the username", ".confirm-change");
            await shot(lace, "sso-directory-free");
            await press(lace, () => document.querySelector(".confirm-change")?.click(), ".links-table");
            await until("the username to be free", async () => !(await lace.$(".modal-panel")));
            await submit(gracia, "form", { "Before.Username": "grace", "Before.Password": AD });
            check("unless a site admin frees it", await username(gracia, OFFICE) === "grace" && !!(await gracia.$('.side-link[href="/admin"]')), gracia.url() + await text(gracia));
        })().catch((e) => check("the part with Active Directory ran to its end", false, e.message));

        // ---- one person, whatever they are called ----
        await open(ben, `${HQ}/`);
        await store(ben, "Ben's own entry");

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

        // ---- a site admin links whoever was refused ----
        await open(ada, `${HQ}/admin`);
        await until("the list of the refused", () => ada.$(".refused-table"));
        check("a site admin sees who was refused, and why", /Another Ben ben the username belongs to somebody/.test(await text(ada, ".refused-table")), await text(ada, ".refused-table"));
        await shot(ada, "sso-people");
        await sectionShot(ada, "admin-sso", "#single-sign-on");
        await press(ada, () => document.querySelector(".modal-panel") || document.querySelector(".refused-table button").click(), ".link-username");
        const link = async (page, name) => { await setValue(page, ".link-username", name); await page.evaluate(() => document.querySelector(".modal-panel form").requestSubmit()); };
        await link(ada, "ben");
        await until("the answer", async () => (await text(ada, ".modal-panel")).includes("somebody else"));
        check("cannot give them another person's name", true);
        await link(ada, "robert");
        await until("the list to be empty", async () => !(await ada.$(".refused-table")) && !(await ada.$(".modal-panel")));
        check("but gives them another, and they sign in with it", await signIn(other, HQ, "ben", "other") && await username(other, HQ) === "robert", other.url() + await text(other));

        // ---- people who used Harpo before, at the site with accounts of its own ----
        check("nobody is asked about an earlier account where there are none", await signIn(ada, BRANCH, "ada", "ada"), ada.url());
        const PASSWORD = "an old and rather long one";
        const jane = await newBrowser();
        await open(ada, `${BRANCH}/admin`);
        await ada.waitForSelector(".add-account");
        await press(ada, () => document.querySelector(".modal-panel") || document.querySelector(".add-account").click(), ".new-account-username");
        await setValue(ada, ".new-account-username", "jsmith");
        await ada.evaluate(() => document.querySelector(".modal-panel form").requestSubmit());
        await ada.waitForSelector(".account-link");
        await open(jane, await ada.evaluate(() => document.querySelector(".account-link").value));
        await until("the link to be read", () => !jane.url().includes("#"));
        await submit(jane, "form", { "Model.Password": PASSWORD, "Model.Repeat": PASSWORD });
        await open(jane, `${BRANCH}/login`);
        await submit(jane, "form", { "Model.Username": "jsmith", "Model.Password": PASSWORD });
        check("somebody has an account from before", await username(jane, BRANCH) === "jsmith", jane.url());
        await open(jane, `${BRANCH}/`);
        await store(jane, "Jane's entry from before");
        await open(jane, `${BRANCH}/account/codes`);
        const key = await text(jane, ".code-key");
        await submit(jane, "#set-up form", { "SetUp.Code": appCode(key), "SetUp.Password": PASSWORD });
        check("with one-time codes", !!(await jane.$(".recovery-codes")), await text(jane));

        for (const [name, first, last] of [["jane.smith", "Jane", "Smith"], ["newt", "Newt", "Newcomer"]]) {
            await admin("POST", "/users", { username: name, enabled: true, firstName: first, lastName: last, email: `${name}@contoso.test`, emailVerified: true,
                credentials: [{ type: "password", value: name, temporary: false }] });
        }
        const first = await newBrowser();
        await signIn(first, BRANCH, "jane.smith", "jane.smith");
        check("a first sign-in asks whether they used Harpo before", at(first) === "/login/first" && (await text(first)).includes("you are Jane Smith")
            && (await text(first, ".new-here")).includes("jane.smith"), await text(first));
        await shot(first, "sso-first-time");
        await submit(first, "form", { "Before.Username": "jsmith", "Before.Password": "not the one" });
        check("a wrong password is refused, and not sent back", at(first) === "/login/first" && (await text(first, ".alert-error")).includes("Invalid username or password")
            && await first.evaluate(() => document.querySelector("input[type=password]").value === ""), await text(first));
        await submit(first, "form", { "Before.Username": "jsmith", "Before.Password": PASSWORD });
        check("the right one leads on to the code", at(first) === "/login/first" && (await text(first)).includes("shows for jsmith in Harpo"), await text(first));
        await shot(first, "sso-first-time-code");
        await submit(first, "form", { "Code.Code": "000000" });
        check("a wrong code is refused", at(first) === "/login/first" && !!(await first.$(".alert-error")), await text(first));
        await submit(first, "form", { "Code.Code": appCode(key, Date.now() + 30000) }); // the next one: this one may be used up
        check("the right one lets them in under the name they had", at(first) === "/" && await username(first, BRANCH) === "jsmith", first.url() + await text(first));
        await open(first, `${BRANCH}/`);
        check("with their vault", (await text(first)).includes("Jane's entry from before"));
        await signedOut(jane, BRANCH);
        await submit(jane, "form", { "Model.Username": "jsmith", "Model.Password": PASSWORD });
        check("and the old password is of no more use", at(jane) === "/login" && (await text(jane)).includes("Invalid username or password"), await text(jane));
        // Another local account, or there is nothing left to ask about.
        await open(ada, `${BRANCH}/admin`);
        await ada.waitForSelector(".add-account");
        await press(ada, () => document.querySelector(".modal-panel") || document.querySelector(".add-account").click(), ".new-account-username");
        await setValue(ada, ".new-account-username", "emergency");
        await ada.evaluate(() => document.querySelector(".modal-panel form").requestSubmit());
        await ada.waitForSelector(".account-link");
        await open(jane, await ada.evaluate(() => document.querySelector(".account-link").value));
        await until("the link to be read", () => !jane.url().includes("#"));
        await submit(jane, "form", { "Model.Password": PASSWORD, "Model.Repeat": PASSWORD });
        const newt = await newBrowser();
        await signIn(newt, BRANCH, "newt", "newt");
        check("somebody new says so with one click", at(newt) === "/login/first", newt.url());
        await submit(newt, ".new-here", {});
        check("and gets the name from the provider", at(newt) === "/" && await username(newt, BRANCH) === "newt", newt.url());

        // They had used Harpo before after all: a site admin says so, and is shown what goes with the name.
        await open(ada, `${BRANCH}/admin`);
        await ada.waitForSelector(".links-table");
        await press(ada, () => document.querySelector(".modal-panel") || [...[...document.querySelectorAll(".links-table tbody tr")]
            .find((r) => r.querySelector(".mono").textContent === "newt").querySelectorAll("button")].find((b) => b.textContent.includes("Link to")).click(), ".link-username");
        await link(ada, "emergency");
        await until("the warning", () => ada.$(".name-in-use"));
        check("linking somebody to a name in use says first what goes with it", /The local account 'emergency' is removed.*They lose the username 'newt'/s.test(await text(ada, ".name-in-use")), await text(ada, ".name-in-use"));
        await open(jane, `${BRANCH}/login`);
        await submit(jane, "form", { "Model.Username": "emergency", "Model.Password": PASSWORD }); // while the admin reads
        await until("their vault", async () => (await username(jane, BRANCH)) === "emergency");
        // As with a key that is held down: sent again by the page itself, in the moment the question changes. From here it could come too late.
        await ada.evaluate(() => {
            new MutationObserver((_, watch) => {
                if (document.querySelector(".name-in-use")?.textContent.includes("This has changed just now.")) {
                    watch.disconnect();
                    document.querySelector(".modal-panel form").requestSubmit();
                    window.sentAgain = true;
                }
            }).observe(document.body, { childList: true, subtree: true, characterData: true });
            document.querySelector(".modal-panel form").requestSubmit();
        });
        await until("the second question", async () => (await text(ada, ".name-in-use")).includes("This has changed just now."));
        check("and again if something came to it meanwhile", (await text(ada, ".name-in-use")).includes("'emergency' has a personal vault"), await text(ada, ".name-in-use"));
        await shot(ada, "sso-link");
        await sleep(1200);
        check("a second key press does not say yes to what has just appeared", !!(await ada.$(".name-in-use")) && await ada.evaluate(() => window.sentAgain)
            && await ada.evaluate(() => document.activeElement.classList.contains("name-in-use")), await text(ada));
        await ada.evaluate(() => document.querySelector(".modal-panel form").requestSubmit());
        await until("the link", async () => !(await ada.$(".modal-panel")));
        await signedOut(newt, BRANCH);
        await signIn(newt, BRANCH, "newt", "newt");
        check("they get it, and are told who did it", (await text(newt, ".linked-notice")).includes("ada linked your username"), newt.url() + await text(newt));
        await open(newt, `${BRANCH}/account`);
        await shot(newt, "sso-notice");
        await submit(newt, ".linked-detail form", {});
        await open(newt, `${BRANCH}/`);
        check("until they have read it", await username(newt, BRANCH) === "emergency" && !(await newt.$(".linked-notice")), await text(newt));
        await until("jsmith at the other site", async () => { const there = await newBrowser(); return await signIn(there, HQ, "jane.smith", "jane.smith") && await username(there, HQ) === "jsmith"; });
        check("the other site knows whose name it is", true);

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
        const forgets = /offline_access/.test(process.env.SSO_SCOPES); // Keycloak keeps no session of its own then
        const outAndIn = async () => {
            await open(ada, `${HQ}/`);
            await follow(ada, ".logout-form button");
            return signIn(ada, HQ, forgets ? "ada" : "nobody", "ada");
        };
        // Harpo tells the provider every 30 seconds. If that comes just in between, the password is asked for: not twice running.
        check("signing out here leaves the provider's session, so nothing is asked",
            await outAndIn() || (await signIn(ada, HQ, "ada", "ada") && await outAndIn()), ada.url().slice(0, 100));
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

        await office;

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
        const lines = ["hq", "branch", "office"].map((site) => compose("logs", "--no-log-prefix", site)).join("\n");
        check("no token or secret is in a server log", !/eyJ[\w-]{10}|e2e-client-secret/.test(lines));
        // A page open while its site restarts may get the offline vault, whose policy is also in a meta
        // element. Chrome notes that one part of it counts only in the header, where it is as well.
        const note = "The Content Security Policy directive 'frame-ancestors' is ignored when delivered via a <meta> element.";
        const bad = logs.filter((l) => /Content Security|Uncaught|unhandled/i.test(l) && l.trim() !== note);
        check("no page broke the content security policy or threw", bad.length === 0, bad.join(" | "));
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
        EXTENSION.remove();
        if (!process.env.SSO_KEEP) {
            compose("down", "-v", "-t", "3");
            fs.rmSync(CERTS, { recursive: true });
        }
    }

    const failed = results.filter((r) => !r.ok).length;
    console.log(`\n${results.length - failed}/${results.length} checks passed`);
    process.exit(failed ? 1 : 0);
})();
