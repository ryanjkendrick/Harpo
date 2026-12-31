// Which fields the browser extension fills in (extension/page.js), on many kinds of forms. Only the part that runs
// in a page, in a real browser (HARPO_BROWSER: chrome or firefox): no Harpo, no Docker, a few seconds. How it gets there is in extension.e2e.js.
const fs = require("fs");
const http = require("http");
const path = require("path");
const { launch } = require("./extension-copy");

const SCRIPT = fs.readFileSync(path.join(__dirname, "..", "..", "extension", "page.js"), "utf8");
const [NAME, PASSWORD, CODE] = ["Ann@Example.com", "Correct horse 1", "590978"];

// As React does it: the page keeps what was typed itself, and writes it back into the field.
const CONTROLLED = `<script>function controlled(input, tidy = (v) => v) {
    const native = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
    let known = input.value, state = "";
    Object.defineProperty(input, "value", { configurable: true, get() { return native.get.call(this); }, set(v) { known = String(v); native.set.call(this, v); } });
    input.addEventListener("input", () => {
        const now = native.get.call(input);
        if (now !== known) { state = tidy(now); }
        native.set.call(input, state);
        known = state;
    });
}</script>`;
const COMPONENT = `<script>customElements.define("x-in", class extends HTMLElement { connectedCallback() {
    this.attachShadow({ mode: "open" }).innerHTML = '<input type="' + (this.getAttribute("type") ?? "text") + '" name="' + this.getAttribute("n") + '">'; } })</script>`;
const LOGIN = `<form><input name="user"><input type="password" name="pass"></form>`;
const both = { user: NAME, pass: PASSWORD };
const hidden = (style) => `<div style="${style}"><input name="user"><input type="password" name="pass"></div>`;
const boxes = (n, attributes) => Array.from({ length: n }, (_, i) => `<input name="n${i}" ${attributes}>`).join("");

// What it is, the page, what has to be in the fields afterwards (all others empty), and what is said about it.
const SIGN_IN = [
    ["a plain form", LOGIN, both],
    ["fields that belong to no form", `<input name="user"><input type="password" name="pass">`, both],
    ["fields that the page writes back itself", `${CONTROLLED}${LOGIN}<script>document.querySelectorAll("input").forEach((i) => controlled(i))</script>`, both],
    ["a website that writes addresses in lower case", `${CONTROLLED}<form><input type="email" name="email"></form><script>controlled(document.querySelector("input"), (v) => v.toLowerCase())</script>`, { email: NAME.toLowerCase() }, { username: true }],
    ["a website that shortens the password", `${CONTROLLED}${LOGIN}<script>controlled(document.querySelector("[type=password]"), (v) => v.slice(0, 8))</script>`, { user: NAME, pass: PASSWORD.slice(0, 8) }, { username: true, password: false }],
    ["a dialog above the page", `<input name="q"><dialog id="d">${LOGIN}</dialog><script>d.showModal()</script>`, both],
    ["labels inside the fields", `<form><input id="u" name="user" placeholder=" "><label for="u">Email</label><input id="p" type="password" name="pass" placeholder=" "><label for="p">Password</label></form>`, both],
    ["components, one for each field", `${COMPONENT}<x-in n="user" label="Email"></x-in><x-in n="pass" type="password"></x-in>`, both],
    ["a company beside the username", `<form><input name="company" placeholder="Company account"><input name="user" placeholder="User"><input type="password" name="pass"></form>`, both],
    ["a password that is being shown", `<form><input name="user"><input name="pass" autocomplete="current-password"></form>`, both],
    ["one that does not say what it is", `<form><input name="user"><input name="password"></form>`, { user: NAME }, { username: true, shown: true }],
    ["a field for a token or a username", `<form><input name="user" placeholder="Token or user name"><input type="password" name="pass"></form>`, both],
    ["a text field that says nothing, before the password", `<form><input name="x1"><input type="password" name="pass"></form>`, { x1: NAME, pass: PASSWORD }],
    ["a password with the username beside it as text", `<p>${NAME}</p><form><input type="password" name="pass"></form>`, { pass: PASSWORD }, { password: true }],
    ["the same, with a search elsewhere", `<input name="q" placeholder="Search the shop"><p>${NAME}</p><input type="password" name="pass">`, { pass: PASSWORD }, { password: true }],
    ["words that contain another word for searching", `<form><input name="r1" placeholder="Researcher ID"><input type="password" name="pass"></form>`, { r1: NAME, pass: PASSWORD }],
    ["the same in German, clicked into", `<form><input name="b1" placeholder="Besuchername" autofocus><button>Weiter</button></form>`, { b1: NAME }],
    ["a username that says so, whatever it is called", `<form role="search"><input name="s1" placeholder="Search name" autocomplete="username"><input type="password" name="pass"></form>`, { s1: NAME, pass: PASSWORD }],
    ["an account beside the username", `<form><input name="user" placeholder="User"><input name="acc" placeholder="Account"><input type="password" name="pass"></form>`, both],
    ["of two that sound alike, the one closer to the password", `<form><input name="grp" placeholder="User group"><input name="user" placeholder="User"><input type="password" name="pass"></form>`, both],
    ["a text field that may be the one", `<form><input name="x1" placeholder="Login code or e-mail"><input type="password" name="pass"></form>`, { pass: PASSWORD }, { password: true, username: false }],
    ["a website that writes a plus before a number", `${CONTROLLED}<form><input name="login"></form><script>controlled(document.querySelector("input"), (v) => "+" + v)</script>`, { login: `+${NAME}` }, { username: true }],
    ["the username as text, and a one-time code before the password", `<p>${NAME}</p><form><input name="c" autocomplete="one-time-code"><input type="password" name="pass"></form>`, { pass: PASSWORD }, { password: true }],
    ["a search that is one word with another", `<input name="storeSearch"><input type="password" name="pass">`, { pass: PASSWORD }, { password: true }],
    ["a search in French", `<input name="r" placeholder="Rechercher"><input type="password" name="pass">`, { pass: PASSWORD }, { password: true }],
    ["a one-time code in the same form", `<form><input name="user"><input type="password" name="pass"><input name="otp" placeholder="One-time code"></form>`, both],

    // several forms
    ["signing in, before registering", `<form id="login"><input name="user"><input type="password" name="pass"></form><form id="reg"><input name="email" type="email"><input name="p1" type="password"><input name="p2" type="password"></form>`, both],
    ["signing in, after registering with one password", `<form id="register"><input name="email" type="email"><input name="p1" type="password"><button>Create account</button></form><form><input name="user"><input type="password" name="pass"><button>Sign in</button></form>`, both],
    ["the same, when only registering says what it is", `<form id="register"><input name="email" type="email"><input name="p1" type="password"></form>${LOGIN}`, both],
    ["a username that sounds like a code, but says what it is", `<form><input name="t" placeholder="Login code" autocomplete="username"><input type="password" name="pass"></form>`, { t: NAME, pass: PASSWORD }],
    ["the one that says it is for signing in, of two alike", `<form><input name="u1"><input type="password" name="p1"></form><form id="login"><input name="user"><input type="password" name="pass"></form>`, both],
    ["the one with the current password", `<form><input name="u1"><input type="password" name="p1"></form><form><input name="user"><input type="password" name="pass" autocomplete="current-password"></form>`, both],
    ["the form that somebody clicked into", `${LOGIN}<form><input name="u2"><input type="password" name="p2" autofocus></form>`, { u2: NAME, p2: PASSWORD }],
    ["choosing a new password", `<form><input name="user" autocomplete="username"><input type="password" autocomplete="new-password" name="p1"><input type="password" autocomplete="new-password" name="p2"></form>`, {}, {}],
    ["changing it", `<form><input name="p1" type="password" autocomplete="new-password"><input name="p2" type="password" autocomplete="new-password"><input name="old" type="password" autocomplete="current-password"></form>`, { old: PASSWORD }],

    // the username first
    ["a page that asks for the username first", `<form><input name="login"><button>Next</button></form>`, { login: NAME }, { username: true }],
    ["the same with a hidden field called action", `<form method="post"><input type="hidden" name="action" value="login"><input name="login"></form>`, { login: NAME }],
    ["with one called id", `<form method="post"><input type="hidden" name="id" value="7"><input name="login"></form>`, { login: NAME }],
    ["at an address with the word subscribers", `<form><input name="login"></form>`, { login: NAME }, undefined, "/subscribers/login"],
    ["a telephone number", `<form><label for="k">Phone number</label><input type="tel" id="k" name="phone"><button>Next</button></form>`, { phone: NAME }],
    ["one that somebody clicked into, whatever it is called", `<form><input name="cc" autocomplete="tel-country-code" value="+44" readonly><input type="tel" name="n" autocomplete="tel-national" autofocus></form>`, { cc: "+44", n: NAME }],
    ["a customer number, in German", `<form action="/anmelden"><label for="k">Kundennummer</label><input id="k" name="kdnr"><button>Weiter</button></form>`, { kdnr: NAME }],
    ["words it does not know, clicked into", `<form><label for="k">Asiakasnumero</label><input id="k" name="k1" autofocus></form>`, { k1: NAME }],
    ["words it does not know", `<form><label for="k">Asiakasnumero</label><input id="k" name="k1"></form>`, {}, {}],
    ["a component whose label is outside", `${COMPONENT}<x-in n="f1" label="Email"></x-in>`, { f1: NAME }],
    ["one that only its purpose explains", `<form><input name="f1" autocomplete="email"></form>`, { f1: NAME }],
    ["not a name that somebody clicked into", `<form><input name="n" autocomplete="name" autofocus><input name="login"></form>`, { login: NAME }],
    ["a newsletter before it", `<form class="footer"><input type="email" name="news" placeholder="Get our news by email"></form><form><input name="login"></form>`, { login: NAME }],
    ["only a newsletter", `<form id="newsletter"><input type="email" name="email"><button>Subscribe</button></form>`, {}, {}],
    ["only a search", `<form role="search"><input name="user-search" autofocus></form>`, {}, {}],

    // names in the page that hide what a browser offers
    ["a form called body", `<form name="body"></form>${LOGIN}`, both],
    ["one called querySelectorAll", `<form name="querySelectorAll"></form><form name="activeElement"></form>${LOGIN}`, both],
    ["fields called like parts of the browser", `<form style="overflow:hidden">${["parentElement", "assignedSlot", "getRootNode", "shadowRoot", "getBoundingClientRect", "getAttribute", "elements"].map((n) => `<input type="hidden" name="${n}">`).join("")}<input name="user"><input type="password" name="pass"></form>`, both],

    // what nobody can see or type into
    ...["display:none", "visibility:hidden", "opacity:0", "opacity:.05", "position:absolute;left:-5000px", "position:absolute;top:-5000px", "height:0;overflow:hidden", "transform:translateX(-9999px)", "transform:scale(.01)"]
        .map((style) => [`fields with ${style}`, hidden(style), {}, {}]),
    ["fields that are switched off", `<form><input name="user" disabled><input type="password" name="pass" disabled></form>`, {}, {}],
    ["fields that are read-only", `<form><input name="user" readonly><input type="password" name="pass" readonly></form>`, {}, {}],
    ["a dialog, though the page around it has no height", `<style>body{margin:0;height:0;overflow:hidden}</style><div style="height:0;overflow:hidden"><div style="position:fixed;top:40px;left:40px">${LOGIN}</div></div>`, both],
];

const digits = (n = 6) => Object.fromEntries([...CODE.slice(0, n)].map((d, i) => [`n${i}`, d]));
const CODES = [
    ["a field that says what it is", `<input name="zip" placeholder="Postal code"><input name="x" autocomplete="one-time-code">`, { x: CODE }],
    ["one with a label", `<form><label for="c">Authentication code</label><input id="c" name="x"></form>`, { x: CODE }],
    ["one that the website shows in two halves", `${CONTROLLED}<input name="otp"><script>controlled(document.querySelector("input"), (v) => v.replace(/(\\d{3})(?=\\d)/, "$1 "))</script>`, { otp: "590 978" }, { code: true }],
    ["not a discount token before it", `<input name="d" placeholder="Discount token"><input name="otp">`, { otp: CODE }],
    ["not a card's security code", `<form><input name="card" autocomplete="cc-number"><input name="cvc" autocomplete="cc-csc" placeholder="Security code"></form>`, {}, {}],
    ["nor one that does not say so", `<form><input name="card" placeholder="Card number"><input name="cvc" placeholder="Security code"></form>`, {}, {}],
    ["the field that says so before one that sounds like it", `<input name="a" placeholder="Login code"><input name="x" autocomplete="one-time-code">`, { x: CODE }],
    ["the one clicked into, of two that sound like it", `<input name="a" placeholder="Login code"><input name="b" placeholder="SMS code" autofocus>`, { b: CODE }],
    ["one that says nothing, clicked into", `<input name="a"><input name="b" autofocus>`, { b: CODE }],
    ["six boxes", boxes(6, `maxlength="1"`), digits()],
    ["six boxes that move on by themselves", `${CONTROLLED}${boxes(6, `maxlength="1"`)}<script>const all = [...document.querySelectorAll("input")]; all.forEach((input, i) => { controlled(input); input.addEventListener("input", () => all[i + 1]?.focus()); })</script>`, digits()],
    ["six boxes for numbers", boxes(6, `type="number" min="0" max="9" style="width:40px"`), digits()],
    ["six boxes of which the first takes all", `<input name="n0" autocomplete="one-time-code" maxlength="6" style="width:40px">${Array.from({ length: 5 }, (_, i) => `<input name="n${i + 1}" maxlength="1" style="width:40px">`).join("")}`, digits()],
    ["six boxes with a label each", Array.from({ length: 6 }, (_, i) => `<input name="n${i}" aria-label="Verification code digit ${i + 1}" style="width:40px">`).join(""), digits()],
    ["six boxes of which the first has the label", `<label for="b0">Verification code</label><input id="b0" name="n0" style="width:40px">${Array.from({ length: 5 }, (_, i) => `<input name="n${i + 1}" style="width:40px">`).join("")}`, digits()],
    ["quantities before the field", `${boxes(6, `type="number" value="1" style="width:50px"`)}<input name="otp">`, { ...Object.fromEntries(Array.from({ length: 6 }, (_, i) => [`n${i}`, "1"])), otp: CODE }],
    ["empty ones, too", `${boxes(6, `type="number" style="width:50px"`)}<input name="x" autocomplete="one-time-code">`, { x: CODE }],
    ["quantities alone", boxes(6, `type="number" value="1" style="width:50px"`), Object.fromEntries(Array.from({ length: 6 }, (_, i) => [`n${i}`, "1"])), {}],
    ...["new-password", "none", "disabled", "off"].map((word) => [`a field where autocomplete is "${word}"`, `<input name="otp" autocomplete="${word}">`, { otp: CODE }]),
    ["the same, clicked into, when nothing else says what it is", `<input name="x" autocomplete="new-password" autofocus>`, { x: CODE }],
    ["not a postcode that somebody clicked into", `<input name="x" autocomplete="postal-code" autofocus>`, {}, {}],
    ["eight boxes are too many for six digits", boxes(8, `maxlength="1"`), {}, { code: false }],
    ["nothing for a code", LOGIN, {}, {}],
];

(async () => {
    const results = [];
    let page;
    const server = http.createServer((request, response) => {
        response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        response.end(`<!doctype html><title>Shop</title>${page}`);
    });
    const browser = await launch();
    try {
        await new Promise((done) => server.listen(0, "127.0.0.1", done));
        const tab = await browser.newPage();
        const origin = `http://localhost:${server.address().port}`;
        for (const [kind, list, given] of [["Fill", SIGN_IN, { username: NAME, password: PASSWORD }], ["Fill code", CODES, { code: CODE }]]) {
            for (const [name, html, expected, told, where = "/"] of list) {
                page = html;
                await tab.goto(origin + where);
                if (html.includes("autofocus")) { // a moment later, in Firefox
                    await tab.evaluate(async () => { for (let i = 0; i < 50 && !Document.prototype.querySelector.call(document, ":focus"); i++) { await new Promise((r) => setTimeout(r, 20)); } });
                }
                // In a world of its own, as the extension has it: there the page's own scripts change nothing.
                const world = tab.isolated ?? tab.mainFrame().isolatedRealm();
                const outcome = await world.evaluate((script, given) => {
                    try {
                        (0, eval)(script);
                        const found = harpoPage.find();
                        // As popup.js does: nothing is asked for if there is no field for it.
                        const any = given.code ? found.code : found.username || found.password;
                        const done = !any ? {} : harpoPage.fill(window.origin, given.code ? given : { username: given.username, ...(found.password && { password: given.password }) });
                        const values = {};
                        (function read(root) {
                            for (const element of Document.prototype.querySelectorAll.call(root, "*")) {
                                if (element.shadowRoot && !(element instanceof HTMLFormElement)) { read2(element.shadowRoot); }
                                if (element instanceof HTMLInputElement && element.type !== "hidden" && element.value) { values[element.name] = element.value; }
                            }
                        })(document);
                        function read2(root) { for (const input of root.querySelectorAll("input")) { if (input.value) { values[input.name] = input.value; } } }
                        return { values, done };
                    } catch (error) {
                        return { error: error.stack };
                    }
                }, SCRIPT, given);
                const sorted = (o) => JSON.stringify(Object.entries(o ?? {}).sort());
                const ok = !outcome.error && sorted(outcome.values) === sorted(expected) && (told === undefined ? Object.values(outcome.done).every((v) => v === true) : sorted(outcome.done) === sorted(told));
                results.push(ok);
                console.log(`${ok ? "PASS" : "FAIL"}  ${kind}: ${name}${ok ? "" : `  [${JSON.stringify(outcome).slice(0, 400)}]`}`);
            }
        }
    } catch (error) {
        results.push(false);
        console.log("FAIL  suite ran to completion", error.stack);
    } finally {
        await browser.close();
        server.close();
    }
    const passed = results.filter(Boolean).length;
    console.log(`\n${passed}/${results.length} checks passed`);
    process.exit(passed === results.length ? 0 : 1);
})();
