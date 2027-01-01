// Everything that is said to Harpo, and where Harpo is.
//
// The address is kept on the disk. The sign-in (a token) is kept in the browser's memory only: it is gone
// when the browser closes, and no page can read it.
//
// The extension has no permission for that address, and must not get one: its requests could then carry the cookie of
// Harpo's own pages, which opens everything that the person can do there. Harpo lets extensions read its answers instead.

const VERSION = 1; // of what Harpo offers under /api/extension

/** A sentence for the person. `connect`: they have to connect first. `match`: why Harpo would not hand something out. */
export class Problem extends Error {
    constructor(message, more = {}) {
        super(message);
        Object.assign(this, more);
    }
}

/** What somebody typed, as an origin (https://harpo.example.com), or a Problem. */
export function parseAddress(typed) {
    const text = typed.trim();
    const url = URL.parse(/^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `https://${text}`);
    if (!url?.hostname || url.hostname.includes("%")) { // browsers write "my harpo" as my%20harpo
        throw new Problem("That is not an address. It looks like https://harpo.example.com");
    }
    const here = url.hostname === "localhost" || url.hostname.endsWith(".localhost") || url.hostname === "127.0.0.1";
    // Harpo refuses this as well, but cannot always tell what a proxy in front of it was asked for.
    if (url.protocol !== "https:" && !(url.protocol === "http:" && here)) {
        throw new Problem("Harpo's address has to begin with https://, or your passwords would travel unencrypted.");
    }
    if (url.username || url.password) {
        throw new Problem("Leave out the username and password: Harpo asks for them itself.");
    }
    return url.origin;
}

/**
 * Whether an address can only be on a network of one's own: names that the internet does not have, and private numbers.
 * There, no encryption is normal. Anywhere else it is a reason to ask before filling in.
 */
export function isOnOwnNetwork(origin) {
    const host = new URL(origin).hostname;
    const number = host.match(/^(\d+)\.(\d+)\.\d+\.\d+$/);
    if (number) {
        const [a, b] = [Number(number[1]), Number(number[2])];
        return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254)
            || (a === 100 && b >= 64 && b <= 127); // also used by some private networks between computers
    }
    if (host.startsWith("[")) {
        return host === "[::1]" || /^\[(f[cd][0-9a-f]|fe[89ab])[0-9a-f]:/.test(host);
    }
    return !host.includes(".") || /\.(local|localhost|lan|home|internal|intranet|private|corp|test|home\.arpa)$/.test(host);
}

/** What to say about an error: only what was written for people. */
export function wordsFor(error) {
    if (error instanceof Problem) {
        return error.message;
    }
    console.error(error);
    return "Something went wrong. Try again.";
}

export const getAddress = async () => (await chrome.storage.local.get("address")).address ?? null;
export const setAddress = (address) => address ? chrome.storage.local.set({ address }) : chrome.storage.local.remove("address");

/** { address, token, username, site }, or null. */
export const getSession = async () => (await chrome.storage.session.get("session")).session ?? null;
export const setSession = (session) => session ? chrome.storage.session.set({ session }) : chrome.storage.session.remove("session");

async function send(address, path, init) {
    let response;
    try {
        response = await fetch(address + path, {
            ...init, credentials: "omit", cache: "no-store", redirect: "error", referrerPolicy: "no-referrer", signal: AbortSignal.timeout(15000),
        });
    } catch {
        // Also if something answers that does not let the extension read it: another website, or a Harpo before 0.13.
        throw new Problem(`Harpo does not answer at ${address}. Open that address in a tab to see whether it works there. It has to be Harpo 0.13 or newer.`);
    }
    const body = await response.json().catch(() => null);
    return { status: response.status, body };
}

/** Throws a Problem if there is no Harpo that the extension can work with. */
export async function requireHarpo(address) {
    const { status, body } = await send(address, "/api/extension", { method: "GET" });
    if (status !== 200 || body?.harpo !== true) {
        throw new Problem(`There is no Harpo at ${address}, or it is older than 0.13.`);
    }
    if (!body.enabled) {
        throw new Problem("The browser extension is switched off at this Harpo. A site administrator can change that.");
    }
    if (body.version !== VERSION) {
        throw new Problem(body.version > VERSION ? "This Harpo needs a newer version of the extension." : "This Harpo is too old for the extension.");
    }
}

/** A request without a token: exchanging the code for one. */
export async function exchange(address, body) {
    const answer = await send(address, "/api/extension/connect", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    if (answer.status !== 200) {
        throw new Problem(answer.body?.error ?? "Harpo did not connect the extension. Try again.");
    }
    return answer.body;
}

const tell = (session, what, body = {}) => send(session.address, `/api/extension/${what}`, {
    keepalive: what === "disconnect", // also if the tab is closed right after the click
    method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${session.token}` }, body: JSON.stringify(body),
});

/** One of the requests that need a connection. */
export async function ask(what, body = {}) {
    const session = await getSession();
    if (!session) {
        throw new Problem("The extension is not connected to Harpo.", { connect: true });
    }
    const answer = await tell(session, what, body);
    if (answer.status === 200 && answer.body) {
        return answer.body;
    }
    if (answer.status === 401) {
        // Unless it was connected again meanwhile.
        if ((await getSession())?.token === session.token) {
            await setSession(null);
        }
        throw new Problem("The extension is not connected to Harpo any more.", { connect: true });
    }
    throw new Problem(answer.body?.error ?? `Harpo answered with an error (${answer.status}).`, { match: answer.body?.match });
}

/** If disconnect() says false. */
export const notConfirmed = (address) => `The extension has forgotten its sign-in, but ${address} did not confirm that. There the connection may go on until you `
    + "sign out of Harpo or end it under “Your account”.";

/** Ends the connection here at once, and at Harpo. False if Harpo has not confirmed it: there it goes on until it ends by itself. */
export async function disconnect() {
    const session = await getSession();
    if (!session) {
        return true;
    }
    await setSession(null);
    try {
        const { status } = await tell(session, "disconnect");
        return [200, 401, 404].includes(status); // it had ended already, or the extension is switched off there
    } catch {
        return false;
    }
}
