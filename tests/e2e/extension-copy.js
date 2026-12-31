// A copy of extension/ for a test: with an id that is known before the browser starts, and allowed to reach
// the given addresses, as nobody can answer Chrome's question whether it may.
const { createHash, generateKeyPairSync } = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(probe, ms = 10000) {
    for (const end = Date.now() + ms; Date.now() < end; await sleep(100)) {
        const value = await Promise.resolve().then(probe).catch(() => null);
        if (value) {
            return value;
        }
    }
    return null;
}

/** Cleans up also when a suite is interrupted. Returns what to call once that isn't needed any more. */
const left = new Set();
function onExit(work) {
    left.add(work);
    return () => left.delete(work);
}
process.on("exit", () => {
    for (const work of [...left].reverse()) {
        try { work(); } catch (error) { console.error(error.message); }
    }
});
for (const [signal, number] of [["SIGHUP", 1], ["SIGINT", 2], ["SIGTERM", 15]]) {
    process.on(signal, () => process.exit(128 + number));
}

function copyExtension(addresses) {
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), "harpo-e2e-extension-"));
    const remove = () => fs.rmSync(folder, { recursive: true, force: true });
    onExit(remove);
    fs.cpSync(path.join(__dirname, "..", "..", "extension"), folder, { recursive: true });
    const file = path.join(folder, "manifest.json");
    if (FIREFOX) {
        // As it is: there, the browser's question can be answered. The address for the answer is made from the id.
        const { id } = JSON.parse(fs.readFileSync(file, "utf8")).browser_specific_settings.gecko;
        const copy = { folder, id: createHash("sha1").update(id).digest("hex"), addOn: id, remove };
        copy.redirect = `https://${copy.id}.extensions.allizom.org`;
        return copy; // its pages have an address only once it is installed
    }
    // Chrome makes the id from the key.
    const key = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "der" });
    const id = [...createHash("sha256").update(key).digest("hex").slice(0, 32)].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join("");
    fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file, "utf8")), key: key.toString("base64"), host_permissions: addresses }));
    return { folder, id, redirect: `https://${id}.chromiumapp.org`, pages: `chrome-extension://${id}/`, remove };
}

/** Chrome, or Firefox with HARPO_BROWSER=firefox. `hosts` are names that only the test's own websites have. */
const FIREFOX = process.env.HARPO_BROWSER === "firefox";
const launch = (copy = null, hosts = [], timeout = 40000) => FIREFOX ? require("./firefox").launch(copy, hosts)
    : require("puppeteer").launch({
        headless: true, pipe: true, protocolTimeout: timeout, ...(copy && { enableExtensions: [copy.folder] }), args: hosts.length ? [`--host-resolver-rules=${hosts.map((host) => `MAP ${host} 127.0.0.1`).join(", ")}`] : [],
    });

/** The page at an address that starts like this, also in a window that the browser itself opened. Some of what the browser lists there is no page. */
const pageAt = (browser, address, wanted = () => true, ms = 10000) => until(async () => {
    if (browser.pageAt) {
        return browser.pageAt(address, wanted);
    }
    for (const target of browser.targets().filter((t) => t.url().startsWith(address) && ["page", "webview", "other"].includes(t.type()) && wanted(t))) {
        const page = await target.page().catch(() => null) ?? await target.asPage().catch(() => null);
        if (page) {
            return page;
        }
    }
    return null;
}, ms);

/** Opens and uses the extension's window, as somebody at the page `web` would. */
async function driver(browser, copy, web, harpo) {
    const extension = await until(async () => (await browser.extensions()).get(copy.id));
    const windowTarget = () => browser.popup ? browser.popup() : browser.targets().find((t) => t.url() === `${copy.pages}popup.html`);
    const isClosed = () => until(async () => !(await windowTarget()), 5000);
    const ready = async () => {
        const popup = await pageAt(browser, `${copy.pages}popup.html`);
        await popup.waitForFunction(() => document.querySelector("#connect:not([hidden]), #entries:not([hidden])"), { timeout: 10000 });
        return popup;
    };
    return {
        windowTarget, isClosed, ready,
        async open(address) {
            if (address) {
                await web.goto(address, { waitUntil: "load" });
            }
            await web.bringToFront();
            await web.triggerExtensionAction(extension);
            const popup = await ready();
            popup.requests = [];
            popup.on("request", (r) => { if (r.url().startsWith(harpo)) { popup.requests.push(r.url().split("/").pop()); } });
            return popup;
        },
        async close(popup) {
            await popup.close().catch(() => { });
            await isClosed();
        },
        click: (popup, label, list = "#found") => (popup.pressing ?? popup.evaluate).call(popup, (label, list) => {
            [...document.querySelectorAll(`${list} button`)].find((b) => b.textContent === label && b.offsetParent).click();
        }, label, list),
        problemOf: (page) => until(() => page.$eval("#problem:not(:empty)", (e) => e.textContent)),
        clipboard: (popup) => browser.clipboard ? browser.clipboard() : popup.evaluate(() => window.copied),
        /** What is copied. In Chrome it does not get to the clipboard, as that belongs to whoever runs the test. */
        copied: async (popup, press) => {
            if (browser.clipboard) {
                await browser.emptyClipboard();
                await press();
                return until(browser.clipboard);
            }
            await popup.evaluate(() => {
                window.copied = null;
                const real = Clipboard.prototype.write.bind(navigator.clipboard);
                navigator.clipboard.writeText = async () => { throw new Error("not expected"); };
                navigator.clipboard.write = async ([item]) => {
                    // The real one gets something that never comes: it fails with these words only if Chrome would allow it.
                    const why = await real([new ClipboardItem({ "text/plain": Promise.reject(new Error("only asked")) })]).catch((error) => error);
                    if (why?.message !== "only asked") {
                        throw why ?? new Error("Chrome has copied nothing at all");
                    }
                    window.copied = await (await item.getType("text/plain")).text();
                };
            });
            await press();
            return until(() => popup.evaluate(() => window.copied));
        },
    };
}

module.exports = { FIREFOX, copyExtension, driver, launch, onExit, pageAt, until, sleep };
