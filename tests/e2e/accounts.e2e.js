// End-to-end check of accounts kept in Harpo itself, from an empty install:
//
//  1. An empty site with a peer waits for it, then leads every page to "Set up
//     Harpo", which wants the code from the log and creates the first site admin.
//  2. That admin adds an account and gets a one-time link; its owner opens the
//     link in another browser, chooses a password and signs in, on either site.
//  3. The link's secret is in no server log and not left in the address.
//  4. Changing the password signs out the person's other browsers, a reset link
//     is made known to them, and disabling closes their open page on both sites.
//  5. One-time codes: set up from the account page, asked for on the other site
//     too, and removed by a site admin.
//  6. A locked-out admin gets back in with the code from the log, and where
//     codes are required sets them up on the way in.
//
// Starts its own two throwaway sites (accounts-compose.yml) and removes them
// afterwards, with their data. Needs an image: `docker build -t harpo:latest .`
// or HARPO_IMAGE. Run with: npm run test:accounts
const { execFileSync } = require("child_process");
const { createHmac } = require("crypto");
const path = require("path");
const puppeteer = require("puppeteer");

const HQ = `http://localhost:${process.env.HARPO_HQ_PORT || 8087}`;
// Another host name, as in real life: browsers share cookies between the ports of one.
const BRANCH = `http://127.0.0.1:${process.env.HARPO_BRANCH_PORT || 8088}`;
const SHOTS = process.env.HARPO_SHOTS; // a folder for screenshots of the new pages
const FIRST = "correct horse battery";
const SECOND = "a different passphrase";
const THIRD = "yet another passphrase";
const FOURTH = "the fourth one so far";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const results = [];
function check(name, ok, detail = "") {
    results.push({ name, ok });
    console.log(`${ok ? "PASS" : "FAIL"}  ${name}${!ok && detail ? "  [" + detail + "]" : ""}`);
}

const compose = (args, env = {}) => execFileSync("docker", ["compose", "-f", path.join(__dirname, "accounts-compose.yml"), ...args],
    { env: { ...process.env, ...env }, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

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
        await sleep(250);
    }
}

const codeIn = (service) => until(`a code in ${service}'s log`, () =>
    compose(["logs", "--no-log-prefix", service]).match(/^\s+((?:[2-9A-Z]{5}-){3}[2-9A-Z]{5})\s*$/m)?.[1]);

// Synthetic interaction only: see "Things headless Chrome does differently".
const setValue = (page, selector, value) => page.evaluate((sel, val) => {
    const el = document.querySelector(sel);
    if (!el) {
        throw new Error("missing " + sel);
    }
    el.focus();
    el.value = val;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
}, selector, value);

// Fills in a plain form by its fields' names and sends it.
async function submit(page, form, fields) {
    for (const [name, value] of Object.entries(fields)) {
        await setValue(page, `input[name="${name.includes(".") ? name : "Model." + name}"]`, value);
    }
    await Promise.all([
        page.waitForNavigation({ waitUntil: "networkidle2" }).catch(() => { }),
        page.evaluate((sel) => document.querySelector(sel).requestSubmit(), form),
    ]);
    await sleep(300);
}

// What an authenticator app shows for a key now (RFC 6238), written here so that it does not lean on Harpo's own.
function appCode(key, at = Date.now()) {
    const bits = [...key.replace(/\s/g, "")].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(Math.floor(at / 30000)));
    const hash = createHmac("sha1", Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)))).update(counter).digest();
    return String((hash.readUInt32BE(hash[19] & 15) & 0x7fffffff) % 1000000).padStart(6, "0");
}
const keyOn = (page) => page.evaluate(() => document.querySelector(".code-key").textContent);

// Two clicks on a slow connection: the browser shows only the answer to the second.
async function submitTwice(page, form, fields) {
    for (const [name, value] of Object.entries(fields)) {
        await setValue(page, `input[name="${name}"]`, value);
    }
    await page.emulateNetworkConditions({ download: 1e6, upload: 1e6, latency: 400 });
    // app.js lets a second click pass only after a while. This is what gets through
    // where it does not run, so the server has to cope: submit() raises no event.
    await page.evaluate((sel) => {
        document.querySelector(sel).requestSubmit();
        setTimeout(() => HTMLFormElement.prototype.submit.call(document.querySelector(sel)), 200);
    }, form);
    await sleep(3000);
    await page.emulateNetworkConditions(null);
}
const recoveryOn = async (page) => (await page.evaluate(() => document.querySelector(".recovery-codes")?.textContent ?? "")).trim().split("\n");

const text = (page, selector = "body") => page.evaluate((s) => document.querySelector(s)?.textContent.replace(/\s+/g, " ").trim() ?? "", selector);
const at = (page) => new URL(page.url()).pathname;
const shot = async (page, name) => SHOTS && page.screenshot({ path: path.join(SHOTS, name + ".png") });

async function signIn(page, site, username, password) {
    await page.goto(`${site}/login`, { waitUntil: "networkidle2" });
    await submit(page, "form", { Username: username, Password: password });
    return at(page) === "/";
}

// A click on an interactive page counts only once its connection is up: repeat until it shows.
const press = (page, find, shows) => until(shows, async () => {
    await page.evaluate(find);
    await sleep(400);
    return page.evaluate((s) => !!document.querySelector(s), shows);
});

async function openAccounts(page, site) {
    await page.goto(`${site}/admin`, { waitUntil: "networkidle2" });
    await page.waitForSelector(".accounts-table");
}

const rowButton = (username, label) => `(() => {
    if (document.querySelector(".confirm-change")) return;
    const row = [...document.querySelectorAll(".accounts-table tbody tr")].find((r) => r.querySelector(".mono").textContent === "${username}");
    [...row.querySelectorAll("button")].find((b) => b.textContent.includes("${label}")).click();
})()`;
const statusOf = (page, username) => page.evaluate((name) =>
    [...document.querySelectorAll(".accounts-table tbody tr")].find((r) => r.querySelector(".mono").textContent === name)
        ?.children[1].textContent.trim(), username);

async function change(page, username, label) {
    await press(page, rowButton(username, label), ".confirm-change");
    await page.evaluate(() => document.querySelector(".confirm-change").click());
}

async function takeLink(page) {
    await page.waitForSelector(".account-link");
    const link = await page.evaluate(() => document.querySelector(".account-link").value);
    await page.evaluate(() => [...document.querySelectorAll(".modal-footer button")].find((b) => b.textContent.trim() === "Done").click());
    return link;
}

(async () => {
    compose(["down", "-v", "--remove-orphans"]);
    const browser = await puppeteer.launch({ headless: "new" });
    const logs = [];
    try {
        const visitor = async () => {
            const page = await (await browser.createBrowserContext()).newPage();
            await page.setViewport({ width: 1100, height: 900 });
            page.on("console", (m) => m.type() === "error" && logs.push(m.text()));
            return page;
        };
        const [ada, bob, bobThere] = [await visitor(), await visitor(), await visitor()];

        // 1. Setup
        compose(["up", "-d", "hq"]);
        await until("hq", async () => (await fetch(`${HQ}/login`)).ok, 60000);
        await ada.goto(`${HQ}/`, { waitUntil: "networkidle2" });
        check("an empty site with a peer that has not answered waits for it", at(ada) === "/setup" && (await text(ada)).includes("Setup starts once a peer has answered")
            && !(await ada.$("form")), await text(ada));
        await shot(ada, "setup-waiting");

        compose(["up", "-d", "branch"]);
        const code = await codeIn("hq");
        for (const page of ["/", "/admin", "/login"]) {
            await ada.goto(HQ + page, { waitUntil: "networkidle2" });
            check(`${page} leads to setup once the peer has answered`, at(ada) === "/setup" && !!(await ada.$('input[name="Model.Code"]')), ada.url());
        }
        await shot(ada, "setup");
        const admin = { Code: "AAAAA-AAAAA-AAAAA-AAAAA", Username: "Ada", DisplayName: "Ada Lovelace", Password: FIRST, Repeat: FIRST };
        await submit(ada, "form", admin);
        check("a wrong setup code is refused, and the password is not sent back", (await text(ada)).includes("That is not the code")
            && await ada.evaluate(() => document.querySelector('input[type="password"]').value === ""), await text(ada));
        // Someone else posts failed sign-ins without a name, which used to block setup for everybody.
        const form = await fetch(`${HQ}/setup`);
        const token = (await form.text()).match(/name="__RequestVerificationToken" value="([^"]+)"/)[1];
        for (let i = 0; i < 6; i++) {
            await fetch(`${HQ}/login`, {
                method: "POST", redirect: "manual", headers: { cookie: form.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ") },
                body: new URLSearchParams({ _handler: "login", __RequestVerificationToken: token, "Model.Username": "@x", "Model.Password": "x" }),
            });
        }
        await submit(ada, "form", { ...admin, Code: code });
        check("the code from the log creates the first admin, signed in, whatever others post meanwhile", at(ada) === "/" && (await text(ada, ".user-chip")) === "Ada Lovelace", ada.url());
        await ada.goto(`${HQ}/setup`, { waitUntil: "networkidle2" });
        check("setup is closed afterwards", at(ada) !== "/setup", ada.url());
        await until("the account on branch", async () => new URL((await fetch(`${BRANCH}/setup`)).url).pathname === "/login");
        check("the other site gets the account and needs no setup of its own", true);

        // 2. An invitation
        await openAccounts(ada, HQ);
        await press(ada, () => document.querySelector(".modal-panel") || document.querySelector(".add-account").click(), ".new-account-username");
        await setValue(ada, ".new-account-username", "bob");
        await setValue(ada, ".new-account-name", "Bob Loblaw");
        await shot(ada, "add-account");
        await ada.evaluate(() => document.querySelector(".modal-panel form").requestSubmit());
        await ada.waitForSelector(".account-link");
        await shot(ada, "account-link");
        const invitation = await takeLink(ada);
        check("adding an account gives a link to this site", invitation.startsWith(`${HQ}/choose-password#bob:`), invitation.split(":").slice(0, 3).join(":"));
        await until("the new row", async () => (await statusOf(ada, "bob")) === "no password yet");
        check("the account is listed as having no password yet", true);

        await bob.goto(`${HQ}/choose-password`, { waitUntil: "networkidle2" });
        check("without the link's code the page says what is missing", await bob.evaluate(() => document.querySelector(".link-missing").getClientRects().length > 0));
        await bob.goto(invitation, { waitUntil: "networkidle2" });
        const secret = invitation.split(":").pop();
        await until("the link to be read", () => !bob.url().includes("#"), 5000).catch(() => { });
        check("the link fills in the username and leaves the address", bob.url() === `${HQ}/choose-password`
            && await bob.evaluate(() => document.getElementById("link-username").value === "bob"
                && document.querySelector(".link-missing").getClientRects().length === 0), bob.url().split("#")[0]);
        await shot(bob, "choose-password");
        await submit(bob, "form", { Password: "too short", Repeat: "too short" });
        check("a short password is refused with the reason", (await text(bob)).includes("Use at least 15 characters"), await text(bob));
        await submit(bob, "form", { Password: FIRST, Repeat: SECOND });
        check("two different ones are refused", (await text(bob)).includes("not the same"), await text(bob));
        await submit(bob, "form", { Password: FIRST, Repeat: FIRST });
        check("the link still works after that", (await text(bob)).includes("Your password is set"), await text(bob));
        await bob.goto("about:blank");
        await bob.goto(invitation, { waitUntil: "networkidle2" });
        await submit(bob, "form", { Password: SECOND, Repeat: SECOND });
        check("and only once", (await text(bob)).includes("has been used already"), await text(bob));
        check("the new account signs in", await signIn(bob, HQ, "bob", FIRST), await text(bob));
        await until("bob on branch", () => signIn(bobThere, BRANCH, "bob", FIRST), 15000).catch(() => { });
        check("on the other site too", at(bobThere) === "/", await text(bobThere));

        // 3. Secrets
        const everything = compose(["logs"]);
        check("the link's secret and the passwords are in no server log", secret.length > 40 && !everything.includes(secret) && !everything.includes(FIRST));

        // 4. Changing, resetting, disabling
        await bob.goto(`${HQ}/account`, { waitUntil: "networkidle2" });
        await shot(bob, "account");
        await submit(bob, ".account-form", { Current: "not my password", Password: SECOND, Repeat: SECOND });
        check("changing the password needs the current one", (await text(bob)).includes("That is not your current password"), await text(bob));
        await submit(bob, ".account-form", { Current: FIRST, Password: SECOND, Repeat: SECOND });
        check("the password is changed and this browser stays signed in", (await text(bob)).includes("Your password is changed"), await text(bob));
        // Takes up to a minute (arriving, the sweep, the page's own check): goes on beside the next steps.
        const signedOutThere = until("bob to be signed out on branch", () => at(bobThere) === "/login", 75000).catch(() => { });

        await openAccounts(ada, HQ);
        await change(ada, "bob", "Reset password");
        const reset = await takeLink(ada);
        await bob.goto(`${HQ}/`, { waitUntil: "networkidle2" });
        check("a reset link ends nothing, but the person is told who made it", at(bob) === "/"
            && (await text(bob, ".reset-notice")).startsWith("ada made a link to reset your password"), await text(bob, ".reset-notice"));
        await shot(bob, "reset-notice");
        await bob.goto(`${HQ}/account`, { waitUntil: "networkidle2" });
        await Promise.all([bob.waitForNavigation({ waitUntil: "networkidle2" }).catch(() => { }),
            bob.evaluate(() => document.querySelector(".reset-detail form").requestSubmit())]);
        await bob.goto(`${HQ}/`, { waitUntil: "networkidle2" });
        await bob.goto(`${HQ}/account`, { waitUntil: "networkidle2" });
        check("until they have read it, and the account page goes on listing it", !(await bob.$(".reset-notice"))
            && (await text(bob, ".reset-history")).includes("made by ada"), await text(bob));
        await shot(bob, "account-history");
        await signedOutThere;
        check("the open page on the other site was sent to sign-in", at(bobThere) === "/login", bobThere.url());
        await bobThere.goto(reset, { waitUntil: "networkidle2" });
        await submit(bobThere, "form", { Password: THIRD, Repeat: THIRD });
        await bob.goto(`${HQ}/account`, { waitUntil: "networkidle2" });
        check("using the link signs them out", at(bob) === "/login", bob.url());

        await openAccounts(ada, HQ);
        await change(ada, "bob", "Reset password");
        const unused = await takeLink(ada);
        await until("the link in the list", async () => (await statusOf(ada, "bob")) === "active, reset link pending");
        check("an unused reset link shows in the list", true);
        await signIn(bob, HQ, "bob", THIRD);
        await bob.goto(`${HQ}/account`, { waitUntil: "networkidle2" });
        await submit(bob, ".account-form", { Current: THIRD, Password: FOURTH, Repeat: FOURTH });
        await bobThere.goto(unused, { waitUntil: "networkidle2" }); // this tab still shows how the last link went
        await bobThere.waitForSelector('input[name="Model.Password"]');
        await until("the link to be read", () => !bobThere.url().includes("#"), 5000);
        await submit(bobThere, "form", { Password: FIRST, Repeat: FIRST });
        check("and is worthless once they change their password", (await text(bobThere)).includes("was replaced") || (await text(bobThere)).includes("has expired"), await text(bobThere));
        await bob.goto(`${HQ}/`, { waitUntil: "networkidle2" });
        await until("bob on branch again", () => signIn(bobThere, BRANCH, "bob", FOURTH), 15000).catch(() => { });
        check("the new password works on both sites", at(bob) === "/" && at(bobThere) === "/");
        // 5. One-time codes
        await bob.goto(`${HQ}/account/codes`, { waitUntil: "networkidle2" });
        const key = await keyOn(bob);
        const oldTab = await bob.browserContext().newPage();
        await oldTab.goto(`${HQ}/account/codes`, { waitUntil: "networkidle2" });
        await bob.bringToFront(); // a tab behind another cannot be photographed on Linux
        check("the page to set codes up draws a QR code and gives the key", /^([A-Z2-7]{4} ){7}[A-Z2-7]{4}$/.test(key)
            && await bob.evaluate(() => document.querySelector(".qr").getBoundingClientRect().width === 200), key.length + " characters");
        await shot(bob, "codes-set-up");
        await submit(bob, "#set-up form", { "SetUp.Code": "000000", "SetUp.Password": FOURTH });
        check("a wrong code turns nothing on, and the key stays", (await text(bob)).includes("That is not the code") && await keyOn(bob) === key, await text(bob));
        await submit(bob, "#set-up form", { "SetUp.Code": appCode(key), "SetUp.Password": FIRST });
        check("nor does a right one with a wrong password", (await text(bob)).includes("That is not your password") && await keyOn(bob) === key, await text(bob));
        await submitTwice(bob, "#set-up form", { "SetUp.Code": appCode(key), "SetUp.Password": FOURTH });
        const saved = await recoveryOn(bob);
        check("both right do, and a double click still shows the ten recovery codes", saved.length === 10 && saved.every((c) => /^([2-9A-Z]{5}-){2}[2-9A-Z]{5}$/.test(c)), await text(bob));
        await shot(bob, "codes-recovery");
        await bob.reload({ waitUntil: "networkidle2" });
        check("which a reload shows again, until they are saved", (await recoveryOn(bob)).join() === saved.join());
        await Promise.all([bob.waitForNavigation({ waitUntil: "networkidle2" }), bob.evaluate(() => document.querySelector('a[href*="saved=true"]').click())]);
        check("which leads back to the account page", at(bob) === "/account", bob.url());
        await bob.goto(`${HQ}/account/codes?made=true`, { waitUntil: "networkidle2" });
        check("and not after that", !(await bob.$(".recovery-codes")) && !!(await bob.$("#manage")), await text(bob));
        await bob.goto(`${HQ}/account`, { waitUntil: "networkidle2" });
        check("the account page says so", (await text(bob, "#codes")).includes("10 recovery codes are left"), await text(bob, "#codes"));
        await shot(bob, "account-codes");
        await submit(oldTab, "#set-up form", { "SetUp.Code": "000000", "SetUp.Password": FOURTH });
        check("a page that is out of date does nothing and says why", (await text(oldTab)).includes("This page was out of date") && !!(await oldTab.$("#manage")), await text(oldTab));
        await oldTab.close();
        await bob.goto(`${HQ}/account/codes`, { waitUntil: "networkidle2" });
        await shot(bob, "codes-manage");

        const elsewhere = await visitor();
        await until("bob's codes on branch", async () => !(await signIn(elsewhere, BRANCH, "bob", FOURTH)) && at(elsewhere) === "/login/code"
            || (await elsewhere.deleteCookie(...(await elsewhere.cookies())), false), 20000);
        await shot(elsewhere, "enter-code");
        await elsewhere.goto(`${BRANCH}/account`, { waitUntil: "networkidle2" });
        check("the other site asks for a code after the password, and without one lets nobody in", at(elsewhere) === "/login", elsewhere.url());
        await elsewhere.goto(`${BRANCH}/login/code?ReturnUrl=%2Faccount`, { waitUntil: "networkidle2" });
        await submit(elsewhere, "form", { Code: "000000" });
        check("a wrong code is refused", at(elsewhere) === "/login/code" && (await text(elsewhere)).includes("That is not the code"), await text(elsewhere));
        await submit(elsewhere, "form", { Code: appCode(key) });
        check("a right one signs in and leads to the page asked for", at(elsewhere) === "/account", `${elsewhere.url()} ${await text(elsewhere)}`);
        const lost = await visitor();
        await signIn(lost, BRANCH, "bob", FOURTH);
        await submit(lost, "form", { Code: saved[0].toLowerCase() });
        check("so does a recovery code", at(lost) === "/", await text(lost));
        // The sign-in it belonged to is over: the page must say so, not break.
        const stale = await visitor();
        await signIn(stale, BRANCH, "bob", FOURTH);
        await stale.deleteCookie({ name: ".harpo.pending", url: `${BRANCH}/login`, path: "/login" });
        await submit(stale, "form", { Code: saved[1] });
        check("a form sent too late leads back to sign-in", (await text(stale)).includes("Your sign-in timed out"), await text(stale));

        await openAccounts(ada, HQ);
        check("a site admin without codes is reminded", (await text(ada, ".codes-reminder")).includes("Set up one-time codes"));
        await press(ada, () => document.querySelector(".remove-codes") || document.querySelector(".codes-table button").click(), ".remove-codes");
        await shot(ada, "codes-remove");
        await ada.click(".remove-codes");
        await until("the row to go", async () => !(await ada.$(".codes-table")), 5000).catch(() => { });
        const again = await visitor();
        check("once a site admin has removed them the password is enough", await signIn(again, HQ, "bob", FOURTH), await text(again));
        check("and they are told who did that", (await text(again, ".codes-removed-notice")).startsWith("ada removed your one-time codes"), await text(again));
        await shot(again, "codes-removed-notice");
        await again.goto(`${HQ}/account`, { waitUntil: "networkidle2" });
        await shot(again, "codes-removed-account");
        await submitTwice(again, ".codes-removed form", {});
        check("until they have read it, though their account page goes on listing it", at(again) === "/account" && !(await again.$(".codes-removed-notice"))
            && !(await again.$(".codes-removed")) && (await text(again, ".codes-removed-history")).includes("by ada on"), await text(again));
        await shot(again, "codes-removed-read");

        await openAccounts(ada, HQ);
        await bob.goto(`${HQ}/`, { waitUntil: "networkidle2" }); // a page that is open, unlike the plain forms
        await change(ada, "bob", "Disable");
        await until("the disabled row", async () => (await statusOf(ada, "bob")) === "disabled");
        await shot(ada, "accounts");
        await until("both pages to close", () => at(bob) === "/login" && at(bobThere) === "/login", 75000).catch(() => { });
        check("disabling closes the open pages on both sites", at(bob) === "/login" && at(bobThere) === "/login", `${bob.url()} ${bobThere.url()}`);
        check("a disabled account cannot sign in on either", !(await signIn(bob, HQ, "bob", FOURTH)) && !(await signIn(bobThere, BRANCH, "bob", FOURTH)));

        const ownRow = await ada.evaluate(() => {
            const row = [...document.querySelectorAll(".accounts-table tbody tr")].find((r) => r.querySelector(".mono").textContent === "ada");
            return { you: row.textContent.includes("you"), actions: [...row.querySelectorAll(".cell-actions .btn")].map((b) => b.textContent.trim()) };
        });
        check("the admin's own row only leads to their account page", ownRow.you && ownRow.actions.join() === "Your account", JSON.stringify(ownRow));
        const audit = await until("the audit log", async () => {
            await ada.goto(`${HQ}/admin`, { waitUntil: "networkidle2" });
            return ada.evaluate(() => document.querySelector(".audit-table")?.textContent);
        });
        check("the audit log has all of it", ["account.create", "account.link", "account.password", "account.disable", "account.codes"].every((a) => audit.includes(a)));

        await change(ada, "bob", "Remove");
        await until("the question", () => ada.$(".name-belongings"), 5000);
        check("removing an account first shows what stays with the username", (await text(ada, ".name-belongings")).includes("a personal vault"), await text(ada, ".name-belongings"));
        await shot(ada, "remove-account");
        await ada.click(".confirm-change");
        await until("the row to go", async () => !(await text(ada, ".accounts-table")).includes("bob"), 5000).catch(() => { });
        check("and removes it once that is confirmed", !(await text(ada, ".accounts-table")).includes("bob"), await text(ada, ".accounts-table"));

        // 6. Locked out
        compose(["up", "-d", "hq"], { HARPO_RECOVER_ADMIN: "ada", HARPO_SECOND_FACTOR: "Required" });
        await until("hq again", async () => (await fetch(`${HQ}/login`)).ok, 60000);
        const recovery = await codeIn("hq");
        await ada.goto(`${HQ}/recover`, { waitUntil: "networkidle2" });
        await shot(ada, "recover");
        await submit(ada, "form", { Code: code, Password: SECOND, Repeat: SECOND });
        check("recovery refuses the old setup code", (await text(ada)).includes("That is not the code"), await text(ada));
        await submit(ada, "form", { Code: recovery, Password: SECOND, Repeat: SECOND });
        check("the code from the log sets a new password for the admin", (await text(ada)).includes("has a new password"), await text(ada));
        await signIn(ada, HQ, "ada", SECOND);
        check("where codes are required, the way in leads through setting them up", at(ada) === "/login/code" && (await text(ada, "h1")) === "Set up one-time codes", ada.url());
        await shot(ada, "codes-required");
        const adasKey = await keyOn(ada);
        const waiting = (await ada.cookies()).find((c) => c.name === ".harpo.pending");
        check("which ends with the browser", waiting?.session === true && waiting.httpOnly, JSON.stringify(waiting));
        const sent = await ada.evaluate((code) => {
            const body = new URLSearchParams(new FormData(document.querySelector("form")));
            body.set("Model.Code", code);
            return body.toString();
        }, appCode(adasKey));
        await submitTwice(ada, "form", { "Model.Code": appCode(adasKey) });
        const adas = await recoveryOn(ada);
        check("which shows the recovery codes", (await text(ada)).includes("One-time codes are on") && adas.length === 10, await text(ada));
        await ada.reload({ waitUntil: "networkidle2" });
        check("again after a reload", (await recoveryOn(ada)).join() === adas.join(), await text(ada));
        await shot(ada, "codes-required-done");
        const late = await ada.evaluate(async (body) => {
            const answer = await fetch("/login/code", { method: "POST", body, headers: { "Content-Type": "application/x-www-form-urlencoded" } });
            return `${answer.status} ${(await answer.text()).includes("recovery-codes")}`;
        }, sent);
        check("and to a second click that comes after the answer", late === "200 true", late);
        const adasTab = await ada.browserContext().newPage();
        await adasTab.goto(`${HQ}/account`, { waitUntil: "networkidle2" });
        check("but there is no session until they are saved", at(adasTab) === "/login", adasTab.url());
        await adasTab.close();
        await ada.bringToFront();
        await Promise.all([ada.waitForNavigation({ waitUntil: "networkidle2" }), ada.evaluate(() => document.querySelector('a[href*="saved=true"]').click())]);
        check("and then lets them in", at(ada) === "/", ada.url());
        await ada.goto(`${HQ}/login/code`, { waitUntil: "networkidle2" });
        check("where they are no longer shown", !(await ada.$(".recovery-codes")), ada.url());
        await ada.goto(`${HQ}/admin`, { waitUntil: "networkidle2" });
        check("as a site admin", at(ada) === "/admin", ada.url());
        await ada.goto(`${HQ}/account`, { waitUntil: "networkidle2" });
        let posts = 0;
        const count = (request) => { posts += request.method() === "POST" && new URL(request.url()).pathname === "/account" ? 1 : 0; };
        ada.on("request", count);
        await setValue(ada, 'input[name="Model.Current"]', "wrong");
        await setValue(ada, 'input[name="Model.Password"]', FIRST);
        await setValue(ada, 'input[name="Model.Repeat"]', FIRST);
        await Promise.all([ada.waitForNavigation({ waitUntil: "networkidle2" }), ada.click("#password button[type=submit]", { clickCount: 2, delay: 5 })]);
        ada.off("request", count);
        check("a double click sends a form once", posts === 1 && (await text(ada)).includes("That is not your current password"), `${posts} requests`);
        const secrets = compose(["logs"]);
        check("no key or recovery code is in a server log", [key, adasKey, key.replace(/ /g, ""), adasKey.replace(/ /g, ""), ...saved, ...adas].every((s) => !secrets.includes(s)));

        // A page open while its site restarts may get the offline vault, whose policy is also in a meta
        // element. Chrome notes that one part of it counts only in the header, where it is as well.
        const note = "The Content Security Policy directive 'frame-ancestors' is ignored when delivered via a <meta> element.";
        const bad = logs.filter((l) => /Content Security|Uncaught|unhandled/i.test(l) && l.trim() !== note);
        check("no page broke the content security policy or threw", bad.length === 0, bad.join(" | "));
        const lines = compose(["logs", "--no-log-prefix"]).split("\n");
        const errors = lines.flatMap((l, i) => /^\s*(fail|crit):/.test(l) ? [lines.slice(i, i + 3).join(" ")] : []);
        check("the server logged no errors", errors.length === 0, errors.slice(0, 3).join(" | "));
    } catch (err) {
        check("suite ran to completion", false, err.message);
        if (SHOTS) {
            require("fs").writeFileSync(path.join(SHOTS, "server.log"), compose(["logs"]));
        }
    } finally {
        await browser.close();
        compose(["down", "-v", "-t", "3"]);
    }

    const failed = results.filter((r) => !r.ok).length;
    console.log(`\n${results.length - failed}/${results.length} checks passed`);
    process.exit(failed ? 1 : 0);
})();
