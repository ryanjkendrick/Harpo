// The only part that runs inside a website, and only after a click on "Fill". It finds the fields and fills them in.
// It runs apart from the website's own scripts, never sees the token, and gets a password only in the step that fills it in.
//
// A website can do as it likes with what is filled in, as if somebody had typed it. So what matters is that it is
// the right website: Harpo has checked that, and `fill` looks once more in the same moment.
globalThis.harpoPage = (() => {
    const lower = (text) => (text ?? "").toLowerCase();
    const purposes = (input) => lower(input.getAttribute("autocomplete")).split(/\s+/);
    const names = (input) => [input.name, input.id, input.placeholder, input.getAttribute("aria-label"), ...[...(input.labels ?? [])].map((l) => l.textContent)].map(lower).join(" ");

    // Every input in the order of the page, also those inside components (shadow roots).
    function inputsIn(root, found = []) {
        for (const element of root.querySelectorAll("*")) {
            if (element instanceof HTMLInputElement) {
                found.push(element);
            }
            const inside = globalThis.chrome?.dom?.openOrClosedShadowRoot && element instanceof HTMLElement ? chrome.dom.openOrClosedShadowRoot(element) : element.shadowRoot;
            if (inside) {
                inputsIn(inside, found);
            }
        }
        return found;
    }

    const parentOf = (element) => element.assignedSlot ?? element.parentElement ?? element.getRootNode().host ?? null;

    // What a person can see and type into. A hidden field that collects passwords stays empty.
    function isUsable(input) {
        if (input.disabled || input.readOnly || !input.checkVisibility({ visibilityProperty: true, contentVisibilityAuto: true })) {
            return false;
        }
        const box = input.getBoundingClientRect();
        if (box.width < 8 || box.height < 8 || box.right + scrollX <= 0 || box.bottom + scrollY <= 0) {
            return false;
        }
        let opacity = 1;
        let position = "static"; // of what is being held: a dialog is not cut off by everything around it
        for (let element = input; element; element = parentOf(element)) {
            const style = getComputedStyle(element);
            opacity *= Number(style.opacity);
            if (opacity < 0.1) {
                return false;
            }
            if (element === document.body || element === document.documentElement || position === "fixed" || (position === "absolute" && style.position === "static")) {
                continue;
            }
            const around = element.getBoundingClientRect();
            if (element !== input && style.overflow !== "visible" && style.display !== "contents" && (around.width < 8 || around.height < 8)) {
                return false;
            }
            position = style.position;
        }
        return true;
    }

    const isText = (input) => ["text", "email", "tel"].includes(input.type);
    const looksLikeCode = (input) => purposes(input).includes("one-time-code")
        || /\b(otp|totp|mfa|2fa|tfa)\b/.test(names(input).replace(/_/g, " "))
        || input.type !== "password" && /one.?time|(auth\w*|verif\w*|security|login|sms|6.?digit)[ _-]?code|passcode|token\b/.test(names(input).replace(/_/g, " "));
    const looksLikeUsername = (input) => purposes(input).some((p) => p === "username" || p === "email")
        || /user|log.?in|sign.?in|e-?mail|account|identifier|\bident/.test(names(input));

    function focused(inputs) {
        return inputs.find((input) => input.getRootNode().activeElement === input);
    }

    function signInFields() {
        const inputs = inputsIn(document).filter(isUsable);
        const passwords = inputs.filter((i) => i.type === "password" && !looksLikeCode(i));
        // Not where somebody chooses a new password, unless a website calls its only field that.
        const current = passwords.length === 1 ? passwords : passwords.filter((i) => !purposes(i).includes("new-password"));
        const password = focused(current)
            ?? current.find((i) => purposes(i).includes("current-password"))
            ?? current.find((i) => i.form && current.filter((o) => o.form === i.form).length === 1)
            ?? current[0];
        if (password) {
            const texts = inputs.filter((i) => i.form === password.form && isText(i) && !looksLikeCode(i));
            const before = texts.filter((i) => inputs.indexOf(i) < inputs.indexOf(password));
            return { password, username: texts.find((i) => purposes(i).includes("username")) ?? before.findLast(looksLikeUsername) ?? before.at(-1) };
        }
        if (passwords.length > 0) {
            return {}; // only for new ones
        }
        // The first of two pages, that asks only who somebody is.
        const candidates = inputs.filter((i) => isText(i) && !looksLikeCode(i) && looksLikeUsername(i));
        return { username: focused(candidates) ?? candidates.find((i) => purposes(i).includes("username")) ?? candidates.find((i) => !/newsletter|subscri/.test(names(i) + lower(i.form?.id) + lower(i.form?.className) + lower(i.form?.action))) };
    }

    function codeFields() {
        const inputs = inputsIn(document).filter((i) => isUsable(i) && (isText(i) || ["number", "password"].includes(i.type)));
        // One box for each digit.
        const single = inputs.filter((i) => i.maxLength === 1);
        if (single.length >= 6 && single.length <= 8) {
            return single;
        }
        const field = inputs.find(looksLikeCode) ?? focused(inputs.filter((i) => i.type !== "password"));
        return field ? [field] : [];
    }

    function put(input, value) {
        input.focus();
        input.value = value;
        // As if it had been typed: many websites look only at these.
        input.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertReplacementText" }));
        input.dispatchEvent(new Event("change", { bubbles: true }));
        return input.value === value;
    }

    return {
        /** What there is to fill in, without anything to fill in yet. */
        find() {
            const { username, password } = signInFields();
            return { origin: window.origin, username: !!username, password: !!password, code: codeFields().length > 0, focused: !!document.activeElement && document.activeElement !== document.body };
        },

        /** Fills in what it is given; says what it did. */
        fill(origin, { username, password, code }) {
            if (window.origin !== origin) {
                return { moved: true };
            }
            const done = {};
            if (code !== undefined) {
                const fields = codeFields();
                done.code = fields.length === 1 ? put(fields[0], code)
                    : fields.length === code.length && fields.map((field, i) => put(field, code[i])).every(Boolean);
                return done;
            }
            const fields = signInFields();
            if (fields.username && username) {
                done.username = put(fields.username, username);
            }
            if (fields.password && password !== undefined) {
                done.password = put(fields.password, password);
            }
            return done;
        },
    };
})();
