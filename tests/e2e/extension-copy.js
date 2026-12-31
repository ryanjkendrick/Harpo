// A copy of extension/ for a test: with an id that is known before the browser starts, and allowed to reach
// the given addresses, as nobody can answer Chrome's question whether it may.
const { createHash, generateKeyPairSync } = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");

module.exports = function copyExtension(addresses) {
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), "harpo-e2e-extension-"));
    fs.cpSync(path.join(__dirname, "..", "..", "extension"), folder, { recursive: true });
    const file = path.join(folder, "manifest.json");
    // Chrome makes the id from the key.
    const key = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "der" });
    const id = [...createHash("sha256").update(key).digest("hex").slice(0, 32)].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join("");
    fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file, "utf8")), key: key.toString("base64"), host_permissions: addresses }));
    return { folder, id, pages: `chrome-extension://${id}/`, remove: () => fs.rmSync(folder, { recursive: true, force: true }) };
};
