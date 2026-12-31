// The window that opens with a click on Harpo's icon. Texts from Harpo and from websites are only ever set as text.
import { Problem, ask, getAddress, getSession, isOnOwnNetwork, permissionFor, wordsFor } from "./harpo.js";

const $ = (id) => document.getElementById(id);
// Characters that turn the direction of a text round can make one name look like another.
const plain = (text) => text.replace(/[\u202A-\u202E\u2066-\u2069]/g, "\uFFFD");
const make = (tag, text = "", className = "") => Object.assign(document.createElement(tag), { textContent: plain(text), className });
const hostOf = (origin) => origin.replace(/^https?:\/\//, "");

let page = null; // { tabId, origin } of the page behind the window; origin is null if it is no website

function say(text, isProblem = false) {
    $("message").textContent = isProblem ? "" : text;
    $("problem").textContent = isProblem ? text : "";
}

function showProblem(error) {
    if (error.connect) {
        showConnect(error.message);
    } else {
        say(wordsFor(error), true);
    }
}

// ---- connecting ----

async function showConnect(text) {
    const address = await getAddress();
    const allowed = address && await chrome.permissions.contains(permissionFor(address));
    $("entries").hidden = true;
    $("who").textContent = "";
    $("connect").hidden = false;
    $("connect-text").textContent = !address ? "Tell the extension where your Harpo is." : !allowed ? `The extension may not access ${address} any more.` : text;
    $("connect-button").textContent = allowed ? "Connect" : "Open the settings";
    $("connect-button").onclick = async () => {
        if (!allowed) {
            await chrome.runtime.openOptionsPage();
            window.close();
            return;
        }
        $("connect-button").disabled = true;
        say("Continue in the window that opens.");
        const { problem } = await chrome.runtime.sendMessage({ type: "connect", fromWindow: true }).catch((error) => ({ problem: wordsFor(error) }));
        $("connect-button").disabled = false;
        say(problem ?? "", !!problem);
        await chrome.storage.session.remove("problem");
        if (!problem) {
            await start();
        }
    };
    $("connect-button").focus();
}

// ---- in the page ----

/** Runs one function of page.js in the page. Only there since the person clicked, and only until they leave that website. */
async function inPage(target, name, args) {
    try {
        await chrome.scripting.executeScript({ target, files: ["page.js"] });
        return await chrome.scripting.executeScript({ target, func: (name, args) => globalThis.harpoPage[name](...args), args: [name, args] });
    } catch {
        throw new Problem("The extension cannot reach this page. If you have moved on to another one, close this window and click Harpo's icon again.");
    }
}

/** The document of the page to fill in: the page itself, or a frame of the same website in it. */
async function findForm(wanted) {
    const found = (await inPage({ tabId: page.tabId, allFrames: true }, "find", []))
        .filter(({ result }) => result?.origin === page.origin && wanted(result));
    found.sort((a, b) => b.result.password - a.result.password || b.result.focused - a.result.focused || a.frameId - b.frameId);
    return found[0] ?? null;
}

async function fillIn(form, values) {
    // This very document: if the page has changed since, nothing is filled in.
    const [{ result }] = await inPage({ tabId: page.tabId, documentIds: [form.documentId] }, "fill", [page.origin, values]);
    if (!result || result.moved) {
        throw new Problem("The page has changed. Close this window and click Harpo's icon again.");
    }
    return result;
}

async function fillEntry(entry, similar) {
    const form = await findForm((r) => r.password || r.username);
    if (!form) {
        throw new Problem("There is no sign-in form on this page that the extension recognises. Click into its first field and try again, or copy the password.");
    }
    if (!form.result.password) {
        // The first of two pages. The password stays where it is until there is a field for it.
        if (!entry.username) {
            throw new Problem("This page asks for a username, and the entry has none.");
        }
        const done = await fillIn(form, { username: entry.username });
        if (!done.username) {
            throw new Problem("The username could not be filled in. Copy it instead.");
        }
        if (done.shown) {
            throw new Problem("Only the username is filled in: the page shows the password as it is typed. Hide it there and try again, or copy the password.");
        }
    } else {
        const { password } = await ask("password", { id: entry.id, website: page.origin, similar });
        const done = await fillIn(form, { username: entry.username, password });
        if (!done.password) {
            throw new Problem("The password could not be filled in. Copy it instead.");
        }
        if (done.username === false) { // not if there is no field for it, as on the second of two pages
            throw new Problem("The password is filled in, but the username is not. Copy it instead.");
        }
    }
    window.close();
}

async function fillCode(entry, similar) {
    const form = await findForm((r) => r.code);
    if (!form) {
        throw new Problem("There is no field for a one-time code on this page. Click into it first, or copy the code.");
    }
    const { code } = await ask("code", { id: entry.id, website: page.origin, similar });
    if (!(await fillIn(form, { code })).code) {
        throw new Problem("The one-time code could not be filled in. Copy it instead.");
    }
    window.close();
}

// ---- the lists ----

function button(text, title, work, className = "") {
    const made = make("button", text, className);
    made.type = "button";
    if (title) {
        made.title = title;
    }
    made.addEventListener("click", async () => {
        made.disabled = true;
        say("");
        try {
            await work(made);
        } catch (error) {
            showProblem(error);
        } finally {
            made.disabled = false;
            if (document.activeElement === document.body && made.offsetParent) {
                made.focus(); // a button that is switched off loses it
            }
        }
    });
    return made;
}

let copies = 0;

/** Copies the text once it is there. To be called in the click itself: Firefox refuses what comes some seconds after one, so it is promised the text. */
async function copy(promise) {
    const mine = ++copies;
    const text = promise.then(({ text }) => {
        if (mine !== copies) {
            throw new Error("Something else has been copied since."); // and stays on the clipboard
        }
        return new Blob([text], { type: "text/plain" });
    });
    const refused = navigator.clipboard.write([new ClipboardItem({ "text/plain": text })]).then(() => false, () => true);
    const { what } = await promise; // if Harpo refuses, that is what to say
    const wasRefused = await refused;
    if (mine !== copies) {
        return;
    }
    if (wasRefused) {
        throw new Problem("The browser did not allow copying. Click the button again.");
    }
    say(`${what} copied.`);
}

const WHY = {
    notEncrypted: (entry) => `Saved for ${entry.savedFor}, but this page is not encrypted (http). ${isOnOwnNetwork(page.origin)
        ? `If that is right, as for a device on your network, change the address in Harpo to ${page.origin}.` : "Open the website with https instead."}`,
    otherPort: (entry) => `Saved for ${entry.savedFor}. A different port can be a different program, so it is not filled in here.`,
};

function row(entry, address, mayFill) {
    const item = make("li");
    const title = make("div", "", "title");
    const open = make("a", entry.name, "name");
    open.href = `${address}/vault/${encodeURIComponent(entry.vaultId)}?q=${encodeURIComponent(entry.name)}`;
    open.target = "_blank";
    open.rel = "noreferrer";
    open.title = "Open in Harpo";
    title.append(open, make("span", entry.vault, "muted"));
    item.append(title);
    if (entry.username) {
        item.append(make("div", entry.username, "username"));
    }
    const actions = make("div", "", "actions");
    const question = make("div", "", "question");
    question.hidden = true;

    // Two reasons to ask first: an entry for the website above this one, and a page that anybody on the way can have made.
    const doubts = [];
    if (entry.match === "similar") {
        doubts.push(`This was saved for ${hostOf(entry.savedFor)}, and you are at ${hostOf(page.origin)}. Only fill it in if both belong to the same website.`);
    }
    if (mayFill && page.origin.startsWith("http:") && !isOnOwnNetwork(page.origin)) {
        doubts.push("This page is not encrypted (http). Somebody on the network could read what you send, or have put up a fake page. If the website also works with https, open it that way.");
    }
    const ofEntry = (text, ...more) => {
        const made = button(text, ...more);
        made.setAttribute("aria-label", `${text}: ${plain(entry.name)}`); // all the entries have the same buttons
        return made;
    };
    const filling = (work) => async (pressed) => {
        if (doubts.length === 0) {
            await work(entry, false);
            return;
        }
        const reasons = make("div");
        reasons.id = `doubts-${entry.id}`;
        reasons.append(...doubts.map((doubt) => make("p", doubt)));
        question.setAttribute("role", "group");
        question.setAttribute("aria-labelledby", reasons.id);
        question.replaceChildren(reasons,
            button("Fill in here", "", () => work(entry, entry.match === "similar"), "primary"),
            button("Cancel", "", () => {
                question.hidden = true;
                pressed.focus();
            }));
        question.hidden = false;
        question.lastChild.focus(); // so that Enter pressed twice is not a yes
    };
    if (mayFill && (entry.match === "same" || entry.match === "similar")) {
        actions.append(ofEntry("Fill", "Fill in the username and password", filling(fillEntry), "primary"));
        if (entry.hasCode) {
            actions.append(ofEntry("Fill code", "Fill in the one-time code", filling(fillCode)));
        }
    }
    if (entry.username) {
        actions.append(ofEntry("Copy username", "", () => copy(Promise.resolve({ text: entry.username, what: "Username" }))));
    }
    actions.append(ofEntry("Copy password", "", () => copy(ask("password", { id: entry.id }).then(({ password }) => ({ text: password, what: "Password" })))));
    if (entry.hasCode) {
        actions.append(ofEntry("Copy code", "Copy the one-time code", () => copy(ask("code", { id: entry.id })
            .then(({ code, secondsLeft }) => ({ text: code, what: `One-time code (good for ${secondsLeft} more seconds)` })))));
    }
    if (entry.match === "similar" && mayFill) {
        item.append(make("div", `Similar address: saved for ${hostOf(entry.savedFor)}`, "note"));
    } else if (WHY[entry.match] && mayFill) {
        item.append(make("div", WHY[entry.match](entry), "note"));
    } else if (!mayFill && entry.savedFor) {
        item.append(make("div", `Saved for ${hostOf(entry.savedFor)}`, "note"));
    }
    item.append(actions, question);
    return item;
}

function fillList(list, { entries, more }, address, mayFill, nothing) {
    list.replaceChildren(...entries.map((entry) => row(entry, address, mayFill)));
    if (entries.length === 0 && nothing) {
        list.append(make("li", nothing, "muted"));
    }
    if (more) {
        list.append(make("li", `There are more than these ${entries.length}. Search for the one you need.`, "muted"));
    }
}

let latest = 0;
let typing;

function search(address) {
    clearTimeout(typing);
    const mine = ++latest;
    const term = $("search").value.trim();
    if (!term) {
        $("hits").replaceChildren();
        $("count").textContent = "";
        return;
    }
    typing = setTimeout(async () => {
        try {
            const found = await ask("search", { term, website: page.origin });
            if (mine === latest) { // not an answer to what was typed before
                fillList($("hits"), found, address, false, "Nothing found.");
                $("count").textContent = found.entries.length === 0 ? "Nothing found." : found.more ? `More than ${found.entries.length} found.` : `${found.entries.length} found.`;
            }
        } catch (error) {
            showProblem(error);
        }
    }, 200);
}

async function start() {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const url = tab?.url ? new URL(tab.url) : null;
    page = { tabId: tab?.id, origin: url && /^https?:$/.test(url.protocol) ? url.origin : null };

    const session = await getSession();
    const { problem } = await chrome.storage.session.get("problem"); // from connecting, when this window was closed
    if (problem) {
        await chrome.storage.session.remove("problem");
        say(problem, true);
    }
    if (!session) {
        await showConnect("Connect the extension to Harpo. If you are signed in there already, that takes one click.");
        return;
    }
    if (!await chrome.permissions.contains(permissionFor(session.address))) {
        await showConnect("");
        return;
    }
    $("connect").hidden = true;
    $("who").textContent = `${session.username} · ${session.site}`;
    try {
        if (page.origin) {
            $("website").textContent = hostOf(page.origin);
            fillList($("found"), await ask("entries", { website: page.origin }), session.address, true, "Nothing is saved for this website.");
        } else {
            // Also if this window came back by itself after connecting, and they have moved on meanwhile.
            $("website").textContent = url ? "This page is not a website" : "The extension cannot see this page";
            $("found").replaceChildren(...(url ? [] : [make("li", "If it is a website, close this window and click Harpo's icon again.", "muted")]));
        }
    } catch (error) {
        showProblem(error);
        if (error.connect) {
            return;
        }
    }
    $("search").oninput = () => search(session.address);
    $("entries").hidden = false;
    ($("found").querySelector("button.primary") ?? $("search")).focus();
}

$("settings").addEventListener("click", async () => {
    await chrome.runtime.openOptionsPage();
    window.close();
});
await start();
