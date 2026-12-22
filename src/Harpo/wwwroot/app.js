// PWA: the service worker only caches the static offline-vault shell (see sw.js).
if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js", { updateViaCache: "none" }).catch(() => { });
}

// Scrolls the first element matching the selector to the top of the view.
window.harpoScrollIntoView = (selector) => {
    document.querySelector(selector)?.scrollIntoView({ block: "start" });
};

// Puts what the page shows into its address, so that Back and a reload return
// to it, without loading the page again.
window.harpoReplaceAddress = (address) => history.replaceState(history.state, "", address);

// A one-time link carries its secret after the "#", so that it is never sent to
// the server by merely opening the link. Move it into the form, and out of the
// address, which would otherwise keep it in the browser's history.
const harpoReadLink = () => {
    const field = document.getElementById("link-secret");
    const [username, secret] = location.hash.slice(1).split(":");
    if (!field || !secret) {
        return;
    }
    field.value = secret;
    document.getElementById("link-username").value = username;
    history.replaceState(history.state, "", location.pathname);
    document.body.classList.add("link-read");
};
harpoReadLink();
// Another link opened in the same tab changes only the part after the "#".
// Without the form (the page still shows how the last one went), start afresh.
window.addEventListener("hashchange", () => {
    if (document.getElementById("link-secret")) {
        harpoReadLink();
    } else if (location.pathname === "/choose-password" && location.hash.includes(":")) {
        location.reload();
    }
});

// Buttons on plain pages that copy the text of another element.
document.addEventListener("click", async (e) => {
    const button = e.target.closest?.("[data-copy]");
    if (button && await window.harpoCopy(document.querySelector(button.dataset.copy).textContent.trim())) {
        button.textContent = "Copied";
    }
});

// A plain form is sent once: at the second click of a double click the browser would
// drop the first request and show only the answer to the second. Harpo copes with that
// where it matters, but the answer can still be "used already" or, once signed in, an
// error page. After a while a click counts again, in case the first got nowhere.
document.addEventListener("submit", (e) => {
    const form = e.target;
    if (!form.querySelector('input[name="_handler"]')) {
        return; // not a plain form: Blazor deals with it on this page
    }
    if (Date.now() - Number(form.dataset.sentAt ?? 0) < 5000) {
        e.preventDefault();
    } else {
        form.dataset.sentAt = Date.now();
    }
});

// Small per-browser preference store (e.g. password generator settings).
window.harpoPrefsGet = (key) => {
    try { return localStorage.getItem(key); } catch { return null; }
};
window.harpoPrefsSet = (key, value) => {
    try { localStorage.setItem(key, value); } catch { }
};

// Copies text to the clipboard; returns true on success.
// navigator.clipboard needs a secure context (HTTPS or localhost), so fall back
// to the legacy execCommand path for plain-HTTP deployments behind a proxy.
let harpoClipboardTimer = null;
window.harpoCopy = async function (text, clearAfterMs = 0) {
    const ok = await harpoCopyCore(text);
    if (ok && clearAfterMs > 0) {
        // Overwrite the clipboard after a delay so a copied password doesn't
        // linger. Browsers refuse clipboard writes from unfocused pages; if the
        // user has moved on, the overwrite silently doesn't happen.
        clearTimeout(harpoClipboardTimer);
        harpoClipboardTimer = setTimeout(() => {
            try {
                navigator.clipboard?.writeText(" ").catch(() => { });
            } catch { }
        }, clearAfterMs);
    }
    return ok;
};

async function harpoCopyCore(text) {
    try {
        if (navigator.clipboard && window.isSecureContext) {
            await navigator.clipboard.writeText(text);
            return true;
        }
    } catch {
        // fall through to the legacy path
    }
    try {
        const textarea = document.createElement("textarea");
        textarea.value = text;
        textarea.style.position = "fixed";
        textarea.style.opacity = "0";
        document.body.appendChild(textarea);
        textarea.focus();
        textarea.select();
        const ok = document.execCommand("copy");
        document.body.removeChild(textarea);
        return ok;
    } catch {
        return false;
    }
};

// Keyboard focus for <Modal>. Blazor renders the dialog; this keeps focus honest
// around it: remember what had focus, move focus into the dialog, keep Tab
// inside it, close on Escape wherever focus happens to be, and put focus back
// where it was when the dialog closes.
window.harpoModal = (() => {
    const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), ' +
        'select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
    let panel = null;
    let returnTo = null;

    const rendered = (el) => el.getClientRects().length > 0;
    const focusables = () => [...panel.querySelectorAll(FOCUSABLE)].filter(rendered);

    function onKeyDown(e) {
        if (panel === null || !document.contains(panel)) {
            return;
        }
        if (e.key === "Escape") {
            e.preventDefault();
            panel.querySelector(".modal-close")?.click();
            return;
        }
        if (e.key !== "Tab") {
            return;
        }
        const items = focusables();
        if (items.length === 0) {
            e.preventDefault();
            panel.focus();
            return;
        }
        const first = items[0];
        const last = items[items.length - 1];
        const active = document.activeElement;
        if (!panel.contains(active)) {
            e.preventDefault(); // focus escaped (a click on the backdrop, say): bring it back
            first.focus();
        } else if (e.shiftKey && (active === first || active === panel)) {
            e.preventDefault();
            last.focus();
        } else if (!e.shiftKey && active === last) {
            e.preventDefault();
            first.focus();
        }
    }

    return {
        open(element) {
            if (panel === null) {
                returnTo = document.activeElement;
                document.addEventListener("keydown", onKeyDown, true);
            }
            panel = element;
            // Start in the first field when there is one, so typing can begin at once.
            const field = element.querySelector(
                'input:not([type="hidden"]):not([type="file"]):not([disabled]), textarea, select');
            (field ?? element).focus();
        },
        close() {
            if (panel === null) {
                return;
            }
            document.removeEventListener("keydown", onKeyDown, true);
            panel = null;
            const target = returnTo;
            returnTo = null;
            if (target && document.contains(target) && typeof target.focus === "function") {
                target.focus();
            }
        },
    };
})();
