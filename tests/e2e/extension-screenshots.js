// Takes the pictures of the browser extension: for docs/user-manual.md into docs/manual, and for the browsers'
// stores (docs/extension-stores.md) into docs/store. With HARPO_SHOTS_DIR all of them go there.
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
const STORE = process.env.HARPO_SHOTS_DIR || path.join(__dirname, "..", "..", "docs", "store");
const NAME = `harpo-extension-shots-${process.pid}`;
const docker = (...args) => execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

const certificate = fs.mkdtempSync(path.join(os.tmpdir(), "harpo-e2e-shots-"));
onExit(() => fs.rmSync(certificate, { recursive: true, force: true }));
onExit(() => docker("rm", "-f", "-v", NAME));
const copy = copyExtension();

// The websites. Each says its own name.
const website = (host) => `<!doctype html><html lang="en"><meta charset="utf-8"><title>Sign in</title><style>
    body { margin: 0; font: 17px/1.5 system-ui, sans-serif; color: #1f2937; background: #eef2f6; }
    header { padding: 22px 48px; background: #fff; border-bottom: 1px solid #d9e0e8; font-weight: 600; font-size: 20px; }
    form { box-sizing: border-box; width: 440px; margin: 120px 0 0 90px; padding: 36px; background: #fff; border: 1px solid #d9e0e8; border-radius: 12px; }
    h1 { margin: 0 0 20px; font-size: 26px; }
    label { display: block; margin-bottom: 18px; }
    input { box-sizing: border-box; width: 100%; margin-top: 4px; padding: 11px; font: inherit; border: 1px solid #b6c2cf; border-radius: 6px; }
    button { padding: 11px 26px; font: inherit; color: #fff; background: #0f766e; border: 0; border-radius: 6px; }
</style><header>${host}</header><form><h1>Sign in</h1><label>Username<input name="user" autocomplete="username"></label>
<label>Password<input type="password" name="pass"></label><button type="button">Sign in</button></form>`;
// The picture that the Chrome Web Store shows in its lists.
const tile = (icon) => `<!doctype html><meta charset="utf-8"><style>
    body { box-sizing: border-box; display: flex; align-items: center; gap: 18px; width: 440px; height: 280px; margin: 0; padding: 0 30px; font-family: system-ui, sans-serif; color: #fff; background: #3730a3; }
    img { width: 128px; height: 128px; } h1 { margin: 0 0 6px; font-size: 44px; line-height: 1; } p { margin: 0; font-size: 20px; line-height: 1.35; }
</style><img src="${icon}"><div><h1>Harpo</h1><p>Your team's passwords, from your own server</p></div>`;

(async () => {
    const [key, cert] = ["key", "crt"].map((end) => path.join(certificate, `shots.${end}`));
    execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Harpo test", "-keyout", key, "-out", cert], { stdio: "ignore" });
    // In front of Harpo as a proxy, and the websites themselves.
    const server = https.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(cert) }, (request, response) => {
        if (request.headers.host !== new URL(HARPO).host) {
            response.writeHead(200, { "Content-Type": "text/html" }).end(website(request.headers.host));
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
        args: ["--ignore-certificate-errors", "--screen-info={2800x2400 devicePixelRatio=2}", "--window-size=1000,1000", `--host-resolver-rules=${["harpo.example.com", "portal.agency.example", "login.example.com"].map((host) => `MAP ${host} 127.0.0.1:${server.address().port}`).join(", ")}`],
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

        // ---- for the stores: exactly 1280 x 800, and the extension's window on the page that it belongs to ----
        const size = { width: 1280, height: 800, deviceScaleFactor: 1 };
        const inStore = async (page, name, sizes = size) => {
            await page.setViewport(sizes);
            await sleep(600);
            await page.screenshot({ path: path.join(STORE, name) });
            await page.setViewport(null);
            console.log("store", name);
        };
        const asUri = (png) => `data:image/png;base64,${Buffer.from(png).toString("base64")}`;
        const windows = []; // put onto their pages at the end, as another tab would close them
        const remember = async (popup, name) => {
            await sleep(400);
            windows.push([name, web.url(), await popup.screenshot(), await popup.evaluate(() => innerWidth)]);
        };
        const together = async (name, address, window, width) => {
            const page = await browser.newPage();
            await page.setViewport(size);
            await page.goto(address, { waitUntil: "load" });
            await page.evaluate((window, width) => {
                const img = Object.assign(document.createElement("img"), { src: window });
                img.style.cssText = `position: fixed; top: 24px; right: 40px; width: ${width * 1.5}px; border-radius: 12px; box-shadow: 0 12px 40px rgb(0 0 0 / .35);`;
                document.body.append(img);
                return img.decode();
            }, asUri(window), width);
            await page.screenshot({ path: path.join(STORE, name) });
            await page.close();
            console.log("store", name);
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
        await inStore(settings, "4-settings.png");
        const { open, close, click } = await driver(browser, copy, web, HARPO);
        let popup = await open("https://portal.agency.example/");
        await shot(popup, "extension-window.png");
        await remember(popup, "1-fill.png");
        await popup.type("#search", "news");
        await popup.waitForSelector("#hits li");
        await remember(popup, "2-search.png");
        await close(popup);
        popup = await open("https://login.example.com/");
        await click(popup, "Fill");
        await popup.waitForSelector(".question:not([hidden])");
        await shot(popup, "extension-similar.png");
        await remember(popup, "3-asks-first.png");
        await close(popup);

        for (const window of windows) {
            await together(...window);
        }

        // ---- Harpo itself, and the small picture ----
        await harpo.bringToFront();
        await harpo.goto(`${LOCAL}/vault/${group}`, { waitUntil: "networkidle2" });
        await inStore(harpo, "5-harpo.png");
        await harpo.goto("about:blank");
        await harpo.setContent(tile(asUri(fs.readFileSync(path.join(copy.folder, "icons", "128.png")))), { waitUntil: "load" });
        await inStore(harpo, "small-tile.png", { width: 440, height: 280, deviceScaleFactor: 1 });
    } finally {
        await browser.close();
        server.close();
        server.closeAllConnections();
    }
})().then(() => process.exit(0), (error) => {
    console.error(error);
    process.exit(1);
});
