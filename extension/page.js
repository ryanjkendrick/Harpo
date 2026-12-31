// The only part that runs inside a website, and only after a click on "Fill". It finds the fields and fills them in.
// It runs apart from the website's own scripts, never sees the token, and gets a password only in the step that fills it in.
//
// A website can do as it likes with what is filled in, as if somebody had typed it. So what matters is that it is
// the right website: Harpo has checked that, and `fill` looks once more in the same moment.
globalThis.harpoPage = (() => {
    // A form hides what the browser offers behind fields of the same name: with <input name="action">, form.action is
    // that field. So everything is read in the way that no name in the page can change.
    const getter = (type, name) => {
        const { get } = Object.getOwnPropertyDescriptor(type.prototype, name);
        return (object) => get.call(object);
    };
    const attribute = (element, name) => Element.prototype.getAttribute.call(element, name) ?? "";
    const boxOf = (element) => Element.prototype.getBoundingClientRect.call(element);
    const rootOf = (element) => Node.prototype.getRootNode.call(element);
    const all = (root, selector) => [...(root instanceof Document ? Document : root instanceof Element ? Element : DocumentFragment).prototype.querySelectorAll.call(root, selector)];
    const slotOf = getter(Element, "assignedSlot");
    const aboveOf = getter(Node, "parentElement");
    const bodyOf = getter(Document, "body");
    const htmlOf = getter(Document, "documentElement");
    const activeIn = (root) => getter(root instanceof Document ? Document : ShadowRoot, "activeElement")(root);

    const above = (element) => { // the component that an element is in
        const root = rootOf(element);
        return root instanceof ShadowRoot ? root.host : null;
    };

    const purposes = (input) => attribute(input, "autocomplete").toLowerCase().split(/\s+/);
    const words = (texts) => texts.join(" ").toLowerCase().replace(/[_-]/g, " ");

    /** What the page calls a field, in words. */
    function names(input) {
        const host = above(input); // a component may say it for the field inside
        return words([input.name, input.id, input.placeholder, attribute(input, "aria-label"), ...[...(input.labels ?? [])].map((label) => label.textContent),
            ...(host ? ["name", "id", "label", "placeholder", "aria-label"].map((name) => attribute(host, name)) : [])]);
    }

    /** What the page calls a form, in words, with the text of the button that sends it. */
    function namesOfForm(form) {
        return form ? words([...["id", "class", "name", "role"].map((name) => attribute(form, name)),
            attribute(form, "action").replace(/^(https?:)?\/\/[^/]*/i, ""), // not the name of the website
            ...all(form, "button:not([type=button]):not([type=reset]), input[type=submit]").map((button) => button.textContent || button.value)]) : "";
    }

    const LOGIN = /log ?(in|on)\b|sign ?(in|on)\b|anmeld|einlogg|connexion|connecter|iniciar|accedi|inloggen/;
    const REGISTER = /regist|sign ?up|join|(create|new|open).{0,12}account|enrol/;
    const NEWSLETTER = /newsletter|subscribe(?!r)|subscription|mailing list/;
    const SEARCH = /\b(q|query|buscar)\b|\brecherche|(?<!\bre)search|(?<!\bbe)suche/; // not a researcher, nor a Besucher
    const WHO = /user|log ?in|sign ?in|\bident|account|member|e ?mail|benutzer|kunden|kennung|nutzer|utilisateur|usuario|utente|gebruiker/;

    // Every input in the order of the page, also those inside components (shadow roots).
    function inputsIn(root, found = []) {
        for (const element of all(root, "*")) {
            if (element instanceof HTMLInputElement) {
                found.push(element);
            } else if (element instanceof HTMLElement && !(element instanceof HTMLFormElement)) { // a form cannot have one
                // Chrome has a function for components that are closed to the page's own scripts, Firefox a property.
                const inside = globalThis.chrome?.dom?.openOrClosedShadowRoot ? chrome.dom.openOrClosedShadowRoot(element) : element.openOrClosedShadowRoot ?? element.shadowRoot;
                if (inside) {
                    inputsIn(inside, found);
                }
            }
        }
        return found;
    }

    const parentOf = (element) => slotOf(element) ?? aboveOf(element) ?? above(element);

    // What a person can see and type into. A hidden field that collects passwords stays empty.
    function isUsable(input) {
        if (input.disabled || input.readOnly || !input.checkVisibility({ visibilityProperty: true, contentVisibilityAuto: true })) {
            return false;
        }
        const box = boxOf(input);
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
            if (element === bodyOf(document) || element === htmlOf(document) || position === "fixed" || (position === "absolute" && style.position === "static")) {
                continue;
            }
            const around = boxOf(element);
            if (element !== input && style.overflow !== "visible" && style.display !== "contents" && (around.width < 8 || around.height < 8)) {
                return false;
            }
            position = style.position;
        }
        return true;
    }

    // The website's own word for a field counts before any guess from its name.
    const says = (input, ...wanted) => purposes(input).some((purpose) => wanted.includes(purpose));
    // Only what means something: many websites write "none" or "new-password" just to switch off what browsers fill in.
    const saysOther = (input) => purposes(input).some((purpose) => /^(cc-|tel|(given-|additional-|family-|nick)?name$|username$|email$|current-password$|honorific-|organization|street-address$|address-|postal-code$|country|bday|sex$|url$|transaction-)/.test(purpose));

    const isText = (input) => ["text", "email", "tel"].includes(input.type);
    const isPassword = (input) => input.type === "password" || (isText(input) && says(input, "current-password"));
    const isSearch = (input) => !says(input, "username", "email") && (SEARCH.test(names(input)) || /search/.test(attribute(input.form ?? input, "role")));

    function looksLikeCode(input) {
        if (says(input, "one-time-code")) {
            return true;
        }
        if (saysOther(input) || (input.type === "password" && !/\b(otp|totp|mfa|2fa|tfa)\b/.test(names(input)))) {
            return false;
        }
        const name = names(input);
        if (/discount|coupon|gift|promo|voucher|referral|invit|post(al)? ?code|\bzip\b|area code|country/.test(name)) {
            return false;
        }
        if (/\b(otp|totp|mfa|2fa|tfa)\b|one ?time|(auth\w*|verif\w*|login|sms|6 ?digit) ?code|passcode/.test(name)) {
            return true;
        }
        // A card has a security code, too, and an access token takes the place of a username.
        return (/security ?code/.test(name) && !inputsIn(document).some((i) => i.form === input.form && (purposes(i).some((p) => p.startsWith("cc-")) || /card/.test(names(i)))))
            || (/token\b/.test(name) && !WHO.test(name));
    }

    const focused = (inputs) => inputs.find((input) => activeIn(rootOf(input)) === input);

    /** The one with the most points, and the first of those. */
    function best(inputs, points) {
        const rated = inputs.map((input) => ({ input, points: points(input) }));
        return rated.reduce((most, one) => (!most || one.points > most.points ? one : most), null)?.input;
    }

    function signInFields() {
        const inputs = inputsIn(document).filter(isUsable);
        const texts = inputs.filter((i) => isText(i) && !isPassword(i) && !looksLikeCode(i) && !isSearch(i));
        const passwords = inputs.filter((i) => isPassword(i) && !looksLikeCode(i));
        // Not where somebody chooses a new password, unless a website calls its only field that.
        const current = passwords.length === 1 ? passwords : passwords.filter((i) => !says(i, "new-password"));
        const password = focused(current) ?? best(current, (i) => {
            const form = namesOfForm(i.form);
            return (says(i, "current-password") ? 8 : 0) + (REGISTER.test(form) ? 0 : 4) + (LOGIN.test(form) ? 2 : 0)
                + (i.form && current.filter((other) => other.form === i.form).length === 1 ? 1 : 0);
        });
        if (password) {
            const around = texts.filter((i) => i.form === password.form);
            const before = around.filter((i) => inputs.indexOf(i) < inputs.indexOf(password));
            const username = around.find((i) => says(i, "username"))
                ?? best(before.toReversed(), (i) => (says(i, "email") || /user|log ?in|e ?mail/.test(names(i)) ? 2 : WHO.test(names(i)) ? 1 : 0)); // the closest, if they are alike
            // A field that is left empty, and may well have been the one.
            const missed = !username && inputs.some((i) => isText(i) && i.form === password.form && inputs.indexOf(i) < inputs.indexOf(password) && !isSearch(i) && !says(i, "one-time-code") && !i.value);
            return { password, username, missed };
        }
        if (passwords.length > 0) {
            return {}; // only for new ones
        }
        // The first of two pages, that asks only who somebody is. Any field will do if somebody has clicked into it.
        const likely = texts.filter((i) => {
            const form = namesOfForm(i.form);
            return !NEWSLETTER.test(`${names(i)} ${form}`)
                && (says(i, "username", "email") || i.type === "email" || WHO.test(names(i)) || LOGIN.test(form)
                    || (/phone|mobile/.test(names(i)) && texts.filter((other) => other.form === i.form).length === 1));
        });
        const username = focused(texts.filter((i) => says(i, "username", "email") || purposes(i).some((p) => p.startsWith("tel")) || !saysOther(i))) ?? best(likely, (i) => (says(i, "username") ? 8 : 0) + (/user|log ?in|sign ?in/.test(names(i)) ? 4 : 0) + (LOGIN.test(namesOfForm(i.form)) ? 2 : 0));
        // A password that is being shown looks like any other text. Better to say so than to guess.
        const shown = !!username && texts.some((i) => i !== username && i.form === username.form && /passwor[dt]|passphrase|kennwort/.test(names(i)) && !/hint|forgot|reset/.test(names(i)));
        return { username, shown };
    }

    // One box for each digit: six to eight in a row that are alike.
    function codeRows(inputs) {
        const isBox = (i) => i.maxLength === 1 || (boxOf(i).width <= 80 && !saysOther(i));
        const rows = [];
        let row = [];
        for (const input of inputs) {
            if (!isBox(input) || (row.length > 0 && (input.type !== row[0].type || Math.abs(boxOf(input).width - boxOf(row[0]).width) >= 4))) {
                rows.push(row);
                row = [];
            }
            if (isBox(input)) {
                row.push(input);
            }
        }
        return [...rows, row].filter(({ length }) => length >= 6 && length <= 8);
    }

    function codeFields() {
        const inputs = inputsIn(document).filter((i) => isUsable(i) && (isText(i) || ["number", "password"].includes(i.type)));
        const rows = codeRows(inputs);
        // The first box may take the whole code, for browsers that fill it in themselves.
        const certain = rows.find((row) => row.slice(1).every((i) => i.maxLength === 1) || looksLikeCode(row[0]));
        if (certain) {
            return certain;
        }
        const likely = inputs.filter(looksLikeCode);
        const field = likely.find((i) => says(i, "one-time-code")) ?? focused(likely) ?? likely[0];
        if (field) {
            return [field];
        }
        // Narrow fields side by side can be anything, such as quantities. Not if there is something in them.
        const row = rows.find((row) => row.every((i) => !i.value));
        const clicked = focused(inputs.filter((i) => i.type !== "password" && !saysOther(i)));
        return row ?? (clicked ? [clicked] : []);
    }

    /** `isSame`: whether what the website has made of it, such as lower case, is still the same. */
    function put(input, value, isSame = (now) => now === value) {
        input.focus();
        input.value = value;
        // As if it had been typed: many websites look only at these.
        input.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertReplacementText" }));
        input.dispatchEvent(new Event("change", { bubbles: true }));
        return isSame(input.value);
    }

    return {
        /** What there is to fill in, without anything to fill in yet. */
        find() {
            const { username, password } = signInFields();
            const active = activeIn(document);
            return {
                origin: window.origin, username: !!username, password: !!password, code: codeFields().length > 0,
                focused: !!active && active !== bodyOf(document) && !(active instanceof HTMLIFrameElement), // a frame says it itself
            };
        },

        /** Fills in what it is given; says what it did. */
        fill(origin, { username, password, code }) {
            if (window.origin !== origin) {
                return { moved: true };
            }
            const done = {};
            if (code !== undefined) {
                const fields = codeFields();
                done.code = fields.length === 1 ? put(fields[0], code, (now) => now.replace(/[\s-]/g, "") === code)
                    : fields.length === code.length && fields.map((field, i) => put(field, code[i])).every(Boolean);
                return done;
            }
            const fields = signInFields();
            if (fields.username && username) {
                done.username = put(fields.username, username, (now) => now.toLowerCase().includes(username.trim().toLowerCase()));
            }
            if (fields.password && password !== undefined) {
                done.password = put(fields.password, password);
            }
            if (fields.missed && username) {
                done.username = false;
            }
            if (fields.shown) {
                done.shown = true;
            }
            return done;
        },
    };
})();
