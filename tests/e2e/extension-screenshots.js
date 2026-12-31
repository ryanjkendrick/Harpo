// Takes the pictures of the browser extension for docs/user-manual.md, into docs/manual or HARPO_SHOTS_DIR.
// Starts and removes a Harpo of its own, with made-up accounts and passwords. The websites are its own as well, under
// names that lead nowhere else. Needs Docker, openssl and an image: HARPO_IMAGE, by default harpo:latest.
const { execFileSync } = require("child_process");
const fs = require("fs");
const http = require("http");
const https = require("https");
const os = require("os");
const path = require("path");
const puppeteer = require("puppeteer");
const { copyExtension, driver, onExit, pageAt, sleep, until } = require("./extension-copy");

const PORT = process.env.EXTENSION_PORT || "8097";
const LOCAL = `http://localhost:${PORT}`; // where the passwords are added
const HARPO = "https://harpo.example.com"; // the same one, for the extension
const OUT = process.env.HARPO_SHOTS_DIR || path.join(__dirname, "..", "..", "docs", "manual");
const NAME = `harpo-extension-shots-${process.pid}`;
const docker = (...args) => execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

const certificate = fs.mkdtempSync(path.join(os.tmpdir(), "harpo-e2e-shots-"));
onExit(() => fs.rmSync(certificate, { recursive: true, force: true }));
onExit(() => docker("rm", "-f", "-v", NAME));
const copy = copyExtension([`${HARPO}/*`]);

(async () => {
    const [key, cert] = ["key", "crt"].map((end) => path.join(certificate, `shots.${end}`));
    execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Harpo test", "-keyout", key, "-out", cert], { stdio: "ignore" });
    // In front of Harpo as a proxy, and the websites themselves.
    const server = https.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(cert) }, (request, response) => {
        if (request.headers.host !== new URL(HARPO).host) {
            response.writeHead(200, { "Content-Type": "text/html" }).end('<!doctype html><title>Sign in</title><form><input name="user" autocomplete="username"><input type="password" name="pass"></form>');
            return;
        }
        request.pipe(http.request(`${LOCAL}${request.url}`, { method: request.method, headers: { ...request.headers, "x-forwarded-proto": "https" } }, (answer) => {
            response.writeHead(answer.statusCode, answer.headers);
            answer.pipe(response);
        }).on("error", () => response.destroy()));
    });
    await new Promise((done) => server.listen(0, "127.0.0.1", done));
    docker("run", "-d", "--name", NAME, "-p", `127.0.0.1:${PORT}:8080`, ...["Harpo__SiteId=hq", "Harpo__MasterKey=extension-shots-key", "Auth__Mode=Development", "ASPNETCORE_FORWARDEDHEADERS_ENABLED=true",
        `Harpo__Extension__AllowedIds=${copy.id}`, "Auth__DevUsers__0__Username=alice", "Auth__DevUsers__0__Password=alice"].flatMap((setting) => ["-e", setting]), process.env.HARPO_IMAGE || "harpo:latest");
    if (!await until(() => fetch(`${LOCAL}/healthz`).then((r) => r.ok), 60000)) {
        throw new Error("Harpo did not start");
    }

    const browser = await puppeteer.launch({
        headless: true, pipe: true, enableExtensions: [copy.folder], defaultViewport: null,
        args: ["--ignore-certificate-errors", "--screen-info={2400x2400 devicePixelRatio=2}", "--window-size=1000,1000", `--host-resolver-rules=${["harpo.example.com", "portal.agency.example", "login.example.com"].map((host) => `MAP ${host} 127.0.0.1:${server.address().port}`).join(", ")}`],
    });
    try {
        const settings = await pageAt(browser, `${copy.pages}options.html`);
        const web = await browser.newPage();
        const setValue = (page, selector, value) => page.$eval(selector, (e, v) => {
            e.focus();
            e.value = v;
            for (const type of ["input", "change"]) { e.dispatchEvent(new Event(type, { bubbles: true })); }
        }, value);
        const signIn = async (page) => {
            await setValue(page, 'input[name="Model.Username"]', "alice");
            await setValue(page, 'input[name="Model.Password"]', "alice");
            await Promise.all([page.waitForNavigation({ waitUntil: "networkidle2" }), page.$eval('button[type="submit"]', (b) => b.click())]);
        };
        const shot = async (what, name) => {
            await sleep(400);
            await what.screenshot({ path: path.join(OUT, name) });
            console.log("shot", name);
        };

        // ---- the settings, before connecting ----
        await settings.bringToFront();
        await settings.waitForSelector("#address-form:not([hidden])");
        await setValue(settings, "#address", HARPO);
        await shot(await settings.$("main"), "extension-settings.png");

        // ---- a group with two passwords ----
        const harpo = await browser.newPage();
        await harpo.goto(`${LOCAL}/login`, { waitUntil: "networkidle2" });
        await signIn(harpo);
        const dialog = async (button) => {
            for (let i = 0; i < 12 && !(await harpo.$(".modal-panel")); i++) { // until the page is connected
                await harpo.$eval(button, (b) => b.click());
                await harpo.waitForSelector(".modal-panel", { timeout: 1500 }).catch(() => { });
            }
        };
        const send = async () => {
            await sleep(400);
            await harpo.$eval(".modal-panel form", (form) => form.requestSubmit());
            await harpo.waitForFunction(() => !document.querySelector(".modal-panel"), { timeout: 15000 });
        };
        await harpo.goto(`${LOCAL}/groups`, { waitUntil: "networkidle2" });
        await dialog(".page-header .btn-primary");
        await setValue(harpo, ".modal-panel form > label:nth-of-type(1) input", "Marketing");
        await send();
        const group = await until(async () => {
            await harpo.goto(`${LOCAL}/groups`, { waitUntil: "networkidle2" });
            return harpo.$eval('.card-list a[href^="/groups/"]', (a) => a.getAttribute("href").split("/").pop());
        });
        await harpo.goto(`${LOCAL}/vault/${group}`, { waitUntil: "networkidle2" });
        for (const [name, url, username, password, totp] of [["Agency portal", "https://portal.agency.example", "example-corp", "Xc7!qp2Zr9#mKt4V", "JBSWY3DPEHPK3PXP"], ["Newsletter", "https://example.com", "marketing", "Ld2#vb8Yq4!nHx6W", ""]]) {
            await dialog(".vault-toolbar .btn-primary");
            await setValue(harpo, ".modal-panel form > label:nth-of-type(1) input", name);
            await setValue(harpo, '.modal-panel input[placeholder="https://…"]', url);
            await setValue(harpo, '.modal-panel input[placeholder^="Account this"]', username);
            await setValue(harpo, ".modal-panel .password-row input", password);
            await setValue(harpo, '.modal-panel input[placeholder^="base32"]', totp);
            await send();
        }

        // ---- connected, and at two websites ----
        await settings.bringToFront();
        await settings.click("#address-form button");
        const connecting = await pageAt(browser, HARPO);
        await connecting.waitForSelector('input[name="Model.Username"]');
        await signIn(connecting);
        await (await connecting.waitForSelector(".connect-extension button[type=submit]")).evaluate((b) => b.click());
        await settings.waitForFunction(() => document.querySelector("#state").textContent.startsWith("Connected"));
        const { open, close, click } = await driver(browser, copy, web, HARPO);
        let popup = await open("https://portal.agency.example/");
        await shot(popup, "extension-window.png");
        await close(popup);
        popup = await open("https://login.example.com/");
        await click(popup, "Fill");
        await popup.waitForSelector(".question:not([hidden])");
        await shot(popup, "extension-similar.png");
        await close(popup);
    } finally {
        await browser.close();
        server.close();
        server.closeAllConnections();
    }
})().then(() => process.exit(0), (error) => {
    console.error(error);
    process.exit(1);
});
