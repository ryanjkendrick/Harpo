// Firefox for the extension's suites, with the few of Puppeteer's calls that they use. Puppeteer itself cannot open an
// extension's window in Firefox. This speaks WebDriver BiDi, and uses Firefox's own access to itself (the "chrome"
// scope) to press the button in the toolbar, to look into the window behind it, and to answer Firefox's questions.
// Which Firefox: FIREFOX_PATH, otherwise the usual places. It gets a profile and a home folder of its own.
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { onExit, sleep } = require("./extension-copy");

const PLACES = ["/Applications/Firefox.app/Contents/MacOS/firefox", "/usr/bin/firefox", "/usr/local/bin/firefox"];
const PREFS = {
    "app.update.disabledForTesting": true, "browser.shell.checkDefaultBrowser": false, "browser.aboutwelcome.enabled": false, "browser.startup.page": 0,
    "browser.startup.homepage_override.mstone": "ignore", "datareporting.policy.dataSubmissionEnabled": false, "network.dns.disableIPv6": true,
    "dom.security.https_first": false, "security.notification_enable_delay": 0, "extensions.autoDisableScopes": 0, "network.captive-portal-service.enabled": false,
    // Nothing leaves this computer: whatever Firefox wants from elsewhere has to go through a proxy that isn't there.
    "network.proxy.type": 1, "network.proxy.http": "127.0.0.1", "network.proxy.http_port": 9, "network.proxy.ssl": "127.0.0.1", "network.proxy.ssl_port": 9, "network.proxy.failover_direct": false, "network.proxy.allow_bypass": false,
    "network.connectivity-service.enabled": false, "media.gmp-manager.url": "", "extensions.systemAddon.update.enabled": false, "extensions.update.enabled": false,
    // How long a click counts: 5 seconds otherwise.
    "dom.user_activation.transient.timeout": 1000,
};

exports.launch = async function launch(copy, hosts = []) {
    const binary = process.env.FIREFOX_PATH || PLACES.find((place) => fs.existsSync(place));
    if (!binary) {
        throw new Error("Firefox was not found. Set FIREFOX_PATH to its program.");
    }
    const home = fs.mkdtempSync(path.join(os.tmpdir(), "harpo-e2e-firefox-"));
    for (const folder of ["Library/Application Support", "Library/Caches", "Downloads", "Documents", "Desktop"]) {
        fs.mkdirSync(path.join(home, folder), { recursive: true });
    }
    const own = [...hosts, ...(copy ? [new URL(copy.redirect).hostname] : [])];
    const prefs = { ...PREFS, "network.dns.localDomains": own.join(), "network.proxy.no_proxies_on": ["localhost", "127.0.0.1", ...own].join() };
    fs.writeFileSync(path.join(home, "user.js"), Object.entries(prefs).map(([name, value]) => `user_pref(${JSON.stringify(name)}, ${JSON.stringify(value)});\n`).join(""));
    const firefox = spawn(binary, ["--headless", "--no-remote", "--profile", home, "--remote-debugging-port=0", "--remote-allow-system-access"],
        { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, HOME: home, CFFIXED_USER_HOME: home, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: "1" } }); // older ones have the option, newer ones the variable
    const removeHome = () => fs.rmSync(home, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }); // it may still be writing
    const done = onExit(() => {
        firefox.kill("SIGKILL");
        removeHome();
    });
    const stop = async () => {
        if (firefox.exitCode === null && firefox.signalCode === null) {
            const exit = new Promise((r) => { firefox.on("exit", r); });
            firefox.kill();
            await exit;
        }
        removeHome();
        done();
    };
    try {
        return await control(firefox, stop, copy);
    } catch (error) {
        await stop();
        throw error;
    }
};

async function control(firefox, stop, copy) {
    let said = "";
    const address = await new Promise((resolve, reject) => {
        const listen = (data) => {
            said += data;
            const found = said.match(/WebDriver BiDi listening on (ws:\S+)/);
            if (found) { resolve(found[1]); }
        };
        firefox.stdout.on("data", listen);
        firefox.stderr.on("data", listen);
        setTimeout(() => reject(new Error(`Firefox did not start: ${said}`)), 40000).unref();
    });

    const socket = new WebSocket(`${address}/session`);
    await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; });
    const waiting = new Map();
    let number = 0;
    socket.onmessage = ({ data }) => {
        const { id, type, result, error, message } = JSON.parse(data);
        const [resolve, reject] = waiting.get(id) ?? [];
        waiting.delete(id);
        type === "error" ? reject?.(new Error(`${error}: ${message}`)) : resolve?.(result);
    };
    const send = (method, params = {}) => new Promise((resolve, reject) => {
        const id = ++number;
        waiting.set(id, [resolve, reject]);
        socket.send(JSON.stringify({ id, method, params }));
        setTimeout(() => waiting.delete(id) && reject(new Error(`Firefox does not answer: ${method}`)), 40000).unref();
    });
    await send("session.new", { capabilities: { alwaysMatch: { acceptInsecureCerts: true } } });

    /** Runs a function there, with arguments and an answer that JSON can carry. */
    async function run(context, code, args, sandbox) {
        const { type, result, exceptionDetails } = await send("script.callFunction", {
            functionDeclaration: `async (args) => JSON.stringify(await (${code})(...JSON.parse(args)))`, arguments: [{ type: "string", value: JSON.stringify(args) }],
            target: { context, ...(sandbox && { sandbox }) }, awaitPromise: true,
        });
        if (type === "exception") {
            throw new Error(exceptionDetails.text);
        }
        return result.value === undefined ? undefined : JSON.parse(result.value);
    }
    const inside = (await send("browsingContext.getTree", { "moz:scope": "chrome" })).contexts[0].context;
    const inFirefox = (code, ...args) => run(inside, code, args);

    // ---- pages ----
    class Page {
        constructor(context) {
            this.context = context;
            this.about = { mine: false };
        }
        target() { return this.about; }
        evaluate(code, ...args) { return run(this.context, code, args); }
        /** As the extension's part in a page runs: apart from the page's own scripts. */
        get isolated() { return { evaluate: (code, ...args) => run(this.context, code, args, "harpo") }; }
        $eval(selector, code, ...args) { return this.evaluate(`(selector, ...args) => { const found = document.querySelector(selector); if (!found) { throw new Error("nothing found for " + selector); } return (${code})(found, ...args); }`, selector, ...args); }
        $$eval(selector, code, ...args) { return this.evaluate(`(selector, ...args) => (${code})([...document.querySelectorAll(selector)], ...args)`, selector, ...args); }
        async $(selector) {
            const index = await this.evaluate((s) => { const e = document.querySelector(s); return e ? [...document.querySelectorAll("iframe")].indexOf(e) : null; }, selector);
            return index === null ? null : {
                evaluate: (code, ...args) => this.$eval(selector, code, ...args),
                contentFrame: async () => new Page((await send("browsingContext.getTree", { root: this.context })).contexts[0].children[index].context),
            };
        }
        async waitForFunction(code, { timeout = 30000 } = {}, ...args) {
            for (const end = Date.now() + timeout; Date.now() < end; await sleep(100)) {
                if (await this.evaluate(`async (...args) => !!(await (${code})(...args))`, ...args).catch(() => false)) { return; }
            }
            throw new Error(`gave up waiting for ${code}`);
        }
        async waitForSelector(selector, options) {
            await this.waitForFunction((s) => document.querySelector(s), options, selector);
            return this.$(selector);
        }
        async goto(url, { waitUntil } = {}) {
            await send("browsingContext.navigate", { context: this.context, url, wait: "complete" });
            if (waitUntil === "networkidle2") { await sleep(500); }
        }
        async reload() { await send("browsingContext.reload", { context: this.context, wait: "complete" }); }
        async waitForNavigation() {
            await this.evaluate(() => { window.fromBefore = true; });
            await this.waitForFunction(() => !window.fromBefore && document.readyState === "complete");
            await sleep(500);
        }
        /** Not with WebDriver, which leaves out an extension's own pages. */
        async bringToFront() {
            const url = await this.evaluate(() => location.href);
            await inFirefox((url) => {
                const tab = [...gBrowser.tabs].find((tab) => tab.linkedBrowser.currentURI.spec === url);
                if (tab) { gBrowser.selectedTab = tab; }
            }, url);
        }
        /** A real click: some things are allowed only after one. */
        async click(selector) {
            const [x, y] = await this.$eval(selector, (e) => { e.scrollIntoView({ block: "center" }); const b = e.getBoundingClientRect(); return [Math.round(b.x + b.width / 2), Math.round(b.y + b.height / 2)]; });
            await send("input.performActions", { context: this.context, actions: [{ type: "pointer", id: "mouse", actions: [{ type: "pointerMove", x, y }, { type: "pointerDown", button: 0 }, { type: "pointerUp", button: 0 }] }] });
        }
        type(selector, text) {
            return this.$eval(selector, (e, text) => {
                e.focus();
                e.value += text;
                for (const type of ["input", "change"]) { e.dispatchEvent(new Event(type, { bubbles: true })); }
            }, text);
        }
        async screenshot({ path: file }) { fs.writeFileSync(file, Buffer.from((await send("browsingContext.captureScreenshot", { context: this.context })).data, "base64")); }
        async close() { await send("browsingContext.close", { context: this.context }); }
    }

    // The window behind the button in the toolbar is no page for WebDriver: Firefox itself passes everything on.
    class Popup extends Page {
        constructor() {
            super(null);
            this.requests = [];
        }
        evaluate(code, ...args) { return this.runs(false, code, args); }
        /** As if somebody had just clicked. Only for clicks: Firefox allows some things only right after one. */
        pressing(code, ...args) { return this.runs(true, code, args); }
        async runs(clicked, code, args) {
            const [answer, requests] = await inFirefox(async (clicked, code, args) => {
                const browser = harpoTest.popup();
                if (!browser) {
                    throw new Error("the window is closed");
                }
                const { messageManager } = browser;
                const name = `harpo-test-${Math.random()}`;
                const answer = await new Promise((resolve, reject) => {
                    const timer = setInterval(() => { if (harpoTest.popup() !== browser) { end(); reject(new Error("the window has closed")); } }, 100);
                    const listen = ({ data }) => { end(); data.error ? reject(new Error(data.error)) : resolve(data.answer); };
                    const end = () => { clearInterval(timer); messageManager.removeMessageListener(name, listen); };
                    messageManager.addMessageListener(name, listen);
                    const text = `(async () => {
                        try {
                            const page = content;
                            if (${clicked}) { page.document.notifyUserGestureActivation(); }
                            const sandbox = new Cu.Sandbox(page, { sandboxPrototype: page, wantXrays: false });
                            sendAsyncMessage(${JSON.stringify(name)}, { answer: await Cu.evalInSandbox(${JSON.stringify(`(async () => JSON.stringify(await (${code})(...${JSON.stringify(args)})))()`)}, sandbox) });
                        } catch (error) {
                            sendAsyncMessage(${JSON.stringify(name)}, { error: String(error) });
                        }
                    })();`;
                    messageManager.loadFrameScript(`data:application/javascript;charset=utf-8,${encodeURIComponent(text)}`, false);
                });
                return [answer ?? null, harpoTest.requests];
            }, clicked, String(code), args);
            this.requests.splice(0, Infinity, ...requests);
            return answer === null ? undefined : JSON.parse(answer);
        }
        on() { } // the requests are always collected
        click(selector) { return this.pressing((selector) => document.querySelector(selector).click(), selector); }
        async close() { await inFirefox(() => { harpoTest.popup()?.closest("panel").hidePopup(); }); }
        async screenshot({ path: file }) {
            const picture = await inFirefox(async () => {
                const { browsingContext } = harpoTest.popup();
                const bitmap = await browsingContext.currentWindowGlobal.drawSnapshot(null, 2, "white");
                const canvas = Object.assign(document.createElementNS("http://www.w3.org/1999/xhtml", "canvas"), { width: bitmap.width, height: bitmap.height });
                canvas.getContext("2d").drawImage(bitmap, 0, 0);
                return canvas.toDataURL();
            });
            fs.writeFileSync(file, Buffer.from(picture.split(",")[1], "base64"));
        }
    }

    const pages = new Map();
    const page = (context) => pages.get(context) ?? pages.set(context, new Page(context)).get(context);
    const open = async (params = {}) => page((await send("browsingContext.create", { type: "tab", ...params })).context);
    let current = null;

    const firefoxBrowser = {
        newPage: () => open(),
        createBrowserContext: async () => {
            const { userContext } = await send("browser.createUserContext");
            return { newPage: () => open({ userContext }) };
        },
        defaultBrowserContext: () => ({ cookies: async () => (await send("storage.getCookies")).cookies }),
        extensions: async () => new Map([[copy.id, copy.addOn]]),
        async pageAt(address, wanted) {
            if (address.endsWith("/popup.html")) {
                return await this.popup() ? current : null;
            }
            const { contexts } = await send("browsingContext.getTree", { maxDepth: 0 });
            const found = contexts.find(({ context, url }) => url.startsWith(address) && wanted(page(context).target()));
            return found ? page(found.context) : null;
        },
        async popup() {
            const [isOpen, requests] = await inFirefox(() => [!!harpoTest.popup(), harpoTest.requests]);
            current?.requests.splice(0, Infinity, ...requests);
            return isOpen;
        },
        /** What Firefox has asked, and the test allowed, unless it was to refuse the next one. */
        questions: () => inFirefox(() => harpoTest.questions),
        refuseNext: () => inFirefox(() => { harpoTest.refuse = true; }),
        /** What is on the clipboard. Without a screen Firefox has one of its own, so it isn't that of whoever runs the test. */
        clipboard: () => inFirefox(() => {
            const wanted = Cc["@mozilla.org/widget/transferable;1"].createInstance(Ci.nsITransferable);
            wanted.init(null);
            wanted.addDataFlavor("text/plain");
            Services.clipboard.getData(wanted, Ci.nsIClipboard.kGlobalClipboard);
            const found = {};
            try { wanted.getTransferData("text/plain", found); } catch { return null; } // it is empty
            return found.value.QueryInterface(Ci.nsISupportsString).data;
        }),
        emptyClipboard: () => inFirefox(() => Services.clipboard.emptyClipboard(Ci.nsIClipboard.kGlobalClipboard)),
        /** Closes the windows that Firefox has opened besides the first. */
        closeWindows: () => inFirefox(() => { for (const other of Services.wm.getEnumerator("navigator:browser")) { if (other !== window) { other.close(); } } }),
        async close() {
            await send("browser.close").catch(() => { });
            socket.close();
            for (let i = 0; i < 80 && firefox.exitCode === null; i++) { await sleep(100); }
            await stop();
        },
    };
    Page.prototype.triggerExtensionAction = async function (addOn) {
        current = new Popup();
        await inFirefox(async (id) => {
            harpoTest.requests = [];
            const { ExtensionParent } = ChromeUtils.importESModule("resource://gre/modules/ExtensionParent.sys.mjs");
            await ExtensionParent.apiManager.global.browserActionFor(WebExtensionPolicy.getByID(id).extension).triggerAction(window);
        }, addOn);
    };

    await inFirefox(() => {
        window.harpoTest = {
            requests: [], questions: [], refuse: false,
            popup: () => [...document.querySelectorAll("panel browser")].find((b) => b.currentURI?.spec.endsWith("/popup.html") && b.closest("panel").state !== "closed"),
        };
        Services.obs.addObserver((subject) => {
            const { spec } = subject.QueryInterface(Ci.nsIHttpChannel).URI;
            if (spec.includes("/api/extension/")) { harpoTest.requests.push(spec.split("/").pop()); }
        }, "http-on-modify-request");
        const answered = new WeakSet();
        // Whoever sits in front of it answers "Allow" when Firefox asks whether the extension may reach an address.
        setInterval(() => {
            const question = PopupNotifications.panel.state === "open" && PopupNotifications.panel.firstElementChild;
            if (question?.id.startsWith("addon-webext-permissions") && !answered.has(question.notification)) {
                answered.add(question.notification);
                harpoTest.questions.push(PopupNotifications.panel.textContent + question.textContent);
                (harpoTest.refuse ? question.secondaryButton : question.button).click();
                harpoTest.refuse = false;
            }
        }, 100);
    });
    if (copy) {
        await send("webExtension.install", { extensionData: { type: "path", path: copy.folder } });
        copy.pages = `moz-extension://${await inFirefox((id) => WebExtensionPolicy.getByID(id).mozExtensionHostname, copy.addOn)}/`;
    }
    firefoxBrowser.inFirefox = inFirefox;
    return firefoxBrowser;
}
