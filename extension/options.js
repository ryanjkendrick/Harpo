import { Problem, disconnect, getAddress, getSession, parseAddress, permissionFor, setAddress, wordsFor } from "./harpo.js";

const $ = (id) => document.getElementById(id);

function say(text, isProblem = false) {
    $("message").textContent = isProblem ? "" : text;
    $("problem").textContent = isProblem ? text : "";
}

async function show() {
    const [address, session] = await Promise.all([getAddress(), getSession()]);
    $("address-form").hidden = !!address;
    $("known").hidden = !address;
    $("state").textContent = session ? `Connected to ${session.address} as ${session.username}.` : `Not connected to ${address}.`;
    $("connect").hidden = !!session;
    $("disconnect").hidden = $("how").hidden = !session;
}

/** Runs one thing at a time, and says what went wrong. */
async function during(work) {
    const buttons = [...document.querySelectorAll("button")];
    buttons.forEach((button) => { button.disabled = true; });
    say("");
    try {
        await work();
    } catch (error) {
        say(wordsFor(error), true);
    } finally {
        buttons.forEach((button) => { button.disabled = false; });
        await show();
    }
}

async function connect(address) {
    // First, as browsers allow this question only right after a click. It is not asked twice.
    if (!await chrome.permissions.request(permissionFor(address))) {
        throw new Problem("The extension cannot work without access to your Harpo.");
    }
    await setAddress(address);
    say("Continue in the window that opens.");
    const { problem } = await chrome.runtime.sendMessage({ type: "connect" });
    await chrome.storage.session.remove("problem"); // said here
    if (problem) {
        throw new Problem(problem);
    }
    say("");
}

async function disconnectAndSay() {
    say("Disconnecting…");
    const told = await disconnect();
    say(told ? "" : `The extension has forgotten its sign-in, but ${known} did not confirm that. There the connection may go on until you `
        + "sign out of Harpo or end it under “Your account”.", !told);
}

async function forget(address) {
    await setAddress(null);
    await chrome.permissions.remove(permissionFor(address)).catch(() => { }); // not one that the browser's administrator gave
}

$("address-form").addEventListener("submit", (event) => {
    event.preventDefault();
    during(async () => {
        const address = parseAddress($("address").value);
        try {
            await connect(address);
        } catch (error) {
            await forget(address); // to correct it
            throw error;
        }
    });
});
$("connect").addEventListener("click", () => during(async () => connect(known)));
$("disconnect").addEventListener("click", () => during(disconnectAndSay));
$("other").addEventListener("click", () => during(async () => {
    const address = known;
    await disconnectAndSay();
    $("address").value = address;
    await forget(address);
}));

let known = await getAddress(); // at hand when a button is pressed, for the browser's question
chrome.storage.onChanged.addListener(async () => {
    known = await getAddress();
    await show();
});
const { shortcut } = (await chrome.commands.getAll()).find(({ name }) => name === "_execute_action") ?? {};
$("shortcut").textContent = shortcut ? `, or press ${shortcut}` : "";
// What Harpo knows it by. In Firefox that is not the id in the manifest, but one that Firefox makes from it.
$("id").textContent = new URL(chrome.identity.getRedirectURL()).hostname.split(".")[0];
await show();
