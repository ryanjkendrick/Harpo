// Connects the extension to Harpo. Here and not in the window, which closes as soon as another one opens.
import { Problem, disconnect, exchange, getAddress, notConfirmed, requireHarpo, setSession, wordsFor } from "./harpo.js";

// Not for the part that runs in a page, in case a website gets hold of that. The sign-in is out of its reach anyway. Firefox cannot do this.
chrome.storage.local.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" });

const base64url = (bytes) => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const random = () => base64url(crypto.getRandomValues(new Uint8Array(32)));

// OAuth's authorization code with PKCE: Harpo sends a code to an address that only this extension receives, and
// the extension exchanges it for a token with a secret it made up before.
async function connect() {
    const address = await getAddress();
    if (!address) {
        throw new Problem("Type Harpo's address first.");
    }
    await requireHarpo(address);
    await disconnect(); // the one from before: Harpo cannot always tell that it is the same browser

    const [verifier, state] = [random(), random()];
    const redirectUri = chrome.identity.getRedirectURL("harpo");
    const challenge = base64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
    const query = new URLSearchParams({ response_type: "code", redirect_uri: redirectUri, code_challenge: challenge, code_challenge_method: "S256", state });
    let answer;
    try {
        answer = new URL(await chrome.identity.launchWebAuthFlow({ url: `${address}/connect-extension?${query}`, interactive: true }));
    } catch (error) {
        throw new Problem(/could not be loaded/i.test(error?.message)
            ? `Harpo's page for connecting could not be opened. Open ${address} in a tab to see whether it works there.`
            : "The window was closed before the extension was connected.");
    }
    const code = answer.searchParams.get("code");
    if (`${answer.origin}${answer.pathname}` !== redirectUri || answer.searchParams.get("state") !== state || !code) {
        throw new Problem("The extension was not connected.");
    }
    const { token, username, site } = await exchange(address, { code, verifier, redirectUri });
    await setSession({ address, token, username, site });
    if (await getAddress() !== address) { // somebody chose another Harpo in the settings meanwhile, and sees no connection there
        const told = await disconnect();
        throw new Problem(`The extension was not connected, as Harpo's address has changed meanwhile.${told ? "" : ` ${notConfirmed(address)}`}`);
    }
}

let connecting = null; // one window, however often the button is pressed

chrome.runtime.onMessage.addListener((message, sender, answer) => {
    // Only the extension's own pages, and nothing that runs in a website.
    if (message?.type !== "connect" || !sender.url?.startsWith(chrome.runtime.getURL(""))) {
        return false;
    }
    connecting ??= connect().finally(() => { connecting = null; });
    connecting.then(
        async () => {
            answer({});
            if (message.fromWindow) {
                // Back to where they were, with the entries for the page. Not every version of the browser can.
                await chrome.action.openPopup?.().catch(() => { });
            }
        },
        async (error) => {
            const problem = wordsFor(error);
            // The window that asked is closed by now: it says so when it is opened again.
            await chrome.storage.session.set({ problem });
            answer({ problem });
        });
    return true;
});

chrome.runtime.onInstalled.addListener(({ reason }) => {
    if (reason === "install") {
        chrome.runtime.openOptionsPage();
    }
});
