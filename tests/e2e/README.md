# Harpo end-to-end tests

Eleven scripts, all with a real headless Chrome, and three of them also with Firefox. `offline-vault.e2e.js`,
`session.e2e.js` and `ui.e2e.js` drive the live two-site demo, and create
throwaway entries (and groups) that they delete afterwards. `offline-disable.e2e.js`
needs a stack you can spare. The others start and remove sites of their own.

- **`offline-vault.e2e.js`** — the PWA offline vault. Registers the service
  worker, syncs an encrypted snapshot, then *stops the Harpo container* and
  proves the vault still unlocks, decrypts, reveals the right password and
  generates 2FA codes offline. It also proves that another account signing in
  to the same browser cannot take the vault over, that a refresh still in
  flight when the vault is locked cannot undo the lock, and — through a small
  gateway of its own on a spare localhost port — that a proxy's 502, 503 or
  504 sends a navigation to the offline vault while a 500 or 404 is shown as
  it is, and that the offline page gives up on a proxy that never answers
  within seconds.
- **`offline-disable.e2e.js`** — what a device does when the administrator
  turns offline access off. Not part of `test:all`: the script cannot change
  the container's environment, so you give it `HARPO_RESTART_CMD`, a shell
  command that restarts the server with `Harpo__Offline__Enabled=false`
  (for example a `docker compose ... up -d --force-recreate` with the offline
  switch set to false). It syncs a copy, leaves the vault unlocked, runs the
  command, clicks Refresh, and expects the disabled message, an empty entry
  list, a deleted IndexedDB record, and an offline reload (network cut) that
  offers no unlock. It leaves the stack with offline access disabled; restore
  it yourself. Run it on a throwaway stack, never the demo:
  `HARPO_RESTART_CMD='...' npm run test:disable` — expect 10/10 checks passed.
  (Headless Chrome keeps `navigator.onLine` true while its network is cut, so
  the page shows the setup screen rather than the "no offline data" message;
  the script accepts either, since neither offers an unlock.)
- **`session.e2e.js`** — signing out ends the session on the server. One tab
  opens the vault and reveals a password; a second tab of the same browser
  signs out; the first tab, whose live connection still holds the signed-in
  user, clicks Reveal and Copy again and must be told the session has ended
  without being shown the password, then must move to the sign-in page by
  itself within 30 seconds. The cookie, copied before the sign-out, is then
  replayed: it must get neither a page, nor an offline snapshot, nor a live
  connection. It then fails some sign-ins on purpose and reads the audit log:
  the sign-out, the refused attempts, the block and the new sign-in must be
  there, and a password typed into the username box must not. Last, it asks for
  pages while the session is being ended, over and over: each must be shown or
  lead to the sign-in page, never to an error. Each run leaves
  six failures against your address, which is blocked for five minutes after 20
  in 15 minutes, so allow at most three runs in that time.
  Needs only a single site with offline access on; it adds one
  entry to the first account's personal vault and deletes it. A disabled
  directory account is not covered here (Development-mode users cannot be
  disabled without a restart): the unit tests cover it with a controllable
  clock, and it was checked by hand against the Samba AD lab.
- **`idle-tab.e2e.js`** — an open tab that nobody uses is signed out in time,
  and one that somebody uses is not. Takes three minutes, as a sign-in can't
  last much shorter than the two it sets. Starts and removes a site of its own
  on port 8098 from the image in `HARPO_IMAGE` (default `harpo:latest`).
- **`extension-api.e2e.js`** — Harpo's side of the browser extension, with no
  extension: the script takes the part of one. It connects as an extension would,
  finds an entry for a website and gets its password, and not for another website.
  The token must open no other address of Harpo's, and a cookie nothing here. Also
  *Your account*, the audit log, signing out, and the extension switched off.
  Meanwhile somebody on a second site, where a session lasts two minutes, uses only
  the extension until Harpo's pages ask them to sign in again.
  Starts and removes both sites, on port 8095, or `EXTENSION_PORT`, and the next one,
  from the image in `HARPO_IMAGE` (default `harpo:latest`). About two and a half minutes.
- **`extension.e2e.js`** — the extension itself (`extension/`), in a real browser, with
  websites that the script serves under names of its own. Connecting it from its settings
  and from its window, also with a one-time code; what the window lists; filling in, one
  page or two, similar addresses, one-time codes, copying. And where it must fill in
  nothing: other websites, their frames, fields that nobody can see, and a page that moves
  away while Harpo is asked. Also that the extension has access to no address, and gets nowhere with
  the cookie of Harpo's pages. In Chrome it is a copy with a known id. Starts and removes a site of its own on port 8097,
  or `EXTENSION_PORT`, from the image in `HARPO_IMAGE` (default `harpo:latest`). Under a minute.
  Connecting through single sign-on is in `single-sign-on.e2e.js`, in Chrome only. No test writes
  to your clipboard: Firefox has one of its own when it runs without a screen, and in Chrome the
  last step is left out.
- **`extension-forms.e2e.js`** — which fields the extension fills in, on more than eighty small
  forms: several forms on a page, components, pages that ask for the username first, one-time
  codes, fields that nobody can see. For a website it gets wrong, add its form here. Only the
  part that runs in a page, without Docker, in a few seconds.
- **`extension-window.e2e.js`** — the extension's window and settings with a server in place of
  Harpo that answers late, wrongly, from somewhere else or not at all, and the questions before
  filling in. Without Docker, in about twenty seconds.

  These three run in Chrome, or with `HARPO_BROWSER=firefox` in the Firefox that is installed (153 or
  newer; `FIREFOX_PATH` for one in another place). It gets a profile of its own and never touches
  yours. `firefox.js` drives it: Puppeteer can't open an extension's window there. It can reach only
  this computer. All three clean up after themselves also when you stop them with Ctrl+C.
- **`accounts.e2e.js`** — accounts kept in Harpo, from an empty install: setup
  with the code from the log (and not before the peer has answered), an
  invitation link opened in another browser, signing in on both sites, changing
  and resetting the password, disabling, which must close open pages on both
  sites, one-time codes (set up, asked for on the other site, a recovery code,
  removal by a site admin, and required ones on the way in), and recovery. No
  link secret, password, key or recovery code may be in a server log. It
  starts two throwaway sites from `accounts-compose.yml` on ports 8087 and 8088
  and removes them with their data, so it needs only an image: `harpo:latest`,
  or `HARPO_IMAGE`. `HARPO_HQ_PORT` and `HARPO_BRANCH_PORT` change the ports,
  and `HARPO_SHOTS` names a folder for screenshots. About 100 seconds, most of
  it waiting for open pages to notice.
- **`single-sign-on.e2e.js`** — signing in with OpenID Connect, against a real Keycloak and three
  sites behind a proxy with HTTPS (`single-sign-on/compose.yml`): the way there and
  back, a site admin by role, somebody renamed at the provider (who keeps their vault, at both
  sites) and somebody else who gets the old name (who is refused, and then linked by a site admin),
  somebody with an account from before who proves it, and somebody who has none, signing out, somebody
  disabled there and somebody who loses the role, and the provider being down. The third site has a real
  Active Directory (Samba, built from `dev/samba-ad`): people prove their name there, and it says who is a site admin, who is disabled or has expired, and whose a name is after it went to somebody else. No token or
  secret may be in a server log. Everything is on one port, 8443 or `SSO_PORT`, under names
  that only the containers and the browser know, so nothing has to be added to a hosts file.
  Needs `openssl`, and an image as above. About four minutes, most of it waiting for
  the next check with the provider.
- **`quick-start.sh <image>`** (no browser) — the README's quick start, followed with the
  `docker-compose.yml` people download: its command for the master key, the setup code,
  the first account, and then the file's Active Directory and HTTPS blocks,
  uncommented. It uses port 8080 and the container name `harpo`, as the file does, and
  refuses to run where a container of that name exists. About 10 seconds.
- **`ui.e2e.js`** — the interactive UI: dialog keyboard behaviour (focus moves
  in, Tab stays in, Escape closes, focus returns), validation shown at the
  field it concerns, the password and 2FA controls, notes through the editor,
  copying from history, importing a Bitwarden-style CSV through the Import
  dialog (columns mapped without a click, secrets masked in the preview, a
  summary of created, skipped and failed rows) and exporting the group (the
  CSV header and its formula guard, the JSON holding the 2FA secrets, a
  Viewer refused with 403, a personal vault's export audited without names),
  the entry details dialog as a Viewer on a 390px touch
  screen (notes as selectable text with a copy button, a notes indicator on
  the row, "No notes" when empty), the entries layout at seven widths (nothing may
  overflow or sit under another element, at rest or with secrets revealed),
  links from the health report, the vault search finding an entry in another
  vault (the personal vault, named and linked, with no secret in the result,
  fitting at 1280px and 390px, and the link opening that vault filtered), the Administration page's navigation and
  audit-log filters, its all-groups export (the dialog's warning, counts and
  links; the download a zip whose central directory and inflated files are
  read in the page — the test group's file and a README in it, the personal
  vault not; a group admin who is not a site admin refused with 403; one
  `site.export` audit event without names — which needs
  `Harpo__Export__AllGroupsEnabled=true`, as the demo compose file sets),
  and personal vaults as two accounts see them: one each,
  closed to the other (the site administrator included), described in the
  audit log without entry names, and taken over from the Administration page
  — after which the second account gets a fresh one — plus a site admin who
  is given an explicit Viewer membership keeping the edit controls; purging,
  in a throwaway group of its own: a Member is offered Restore but no Purge,
  the same account made the group's admin purges one deleted entry behind a
  confirmation (it leaves the recycle bin for good) and empties the bin, the
  deleted group is purged from the Administration page, and the audit log
  shows `entry.purge`, `bin.empty` and `group.purge`. It also holds the
  content security policy to its word:
  every page must be served with it, nothing the app does may be blocked by
  it, and an injected inline script or style must have no effect — so a
  change that quietly needs something the policy forbids fails here.

Two more scripts are no tests. **`manual-screenshots.js`** fills a throwaway
site with example groups, passwords, members and an offline copy, and captures
the screenshots in `docs/manual/` for the [user manual](../../docs/user-manual.md).
Run it against a fresh stack with alice, bob and carol as Development-mode
users and offline access on (`npm run shots`, or set `HARPO_BASE_URL`); it
leaves the data behind. **`extension-screenshots.js`** takes those of the browser extension
(`npm run shots:extension`), also the ones for the [browsers' stores](../../docs/extension-stores.md). It starts and removes a Harpo of its own, from the image in `HARPO_IMAGE`,
and needs openssl.

## Prerequisites

- The two-site demo running: `docker compose -f docker-compose.multisite.yml up -d`
  (from the repo root)
- Node 22.12+ and the `docker` CLI on PATH
- Note: the offline suite **stops and restarts a container** mid-run:
  `harpo-alpha` (the demo's site alpha) by default, or `HARPO_CONTAINER`.

## Run

```bash
npm install
npm test          # offline vault — expect 28/28 checks passed
npm run test:ui   # interactive UI — expect 84/84 checks passed
npm run test:session  # sign-out ends open tabs and copied cookies, and the log shows it — expect 13/13 checks passed
npm run test:idle  # an unused tab is signed out, a used one is not — expect 4/4 checks passed
npm run test:accounts  # accounts kept in Harpo, on two sites of its own — expect 67/67 checks passed
npm run test:all  # all of them but the offline switch
```

Environment overrides: `HARPO_BASE_URL`, `HARPO_CONTAINER`, `HARPO_USER`
(a site administrator), `HARPO_PASSWORD`, and `HARPO_OTHER_USER` /
`HARPO_OTHER_PASSWORD` (a second account that is not a site administrator,
used by both suites). The UI suite takes over the second account's personal
vault, so point it at a throwaway stack, not at one whose second account
keeps real passwords there.

`HARPO_CONTAINER` is the container the offline suite stops and restarts. It
defaults to `harpo-alpha` only while `HARPO_BASE_URL` is unset or
`http://localhost:8081`. Point the suite anywhere else and you must name the
container behind that URL too, or it exits with a message before doing
anything — otherwise it would stop the demo while testing another stack:

```bash
HARPO_BASE_URL=http://localhost:8091 HARPO_CONTAINER=harpo-e2e-alpha npm test
```

`offline-disable.e2e.js` does not use `HARPO_CONTAINER`: it runs no docker
command of its own, only the `HARPO_RESTART_CMD` you give it, so make sure
that command restarts the stack at `HARPO_BASE_URL`.

The offline suite also runs through a reverse proxy: point `HARPO_BASE_URL` at
the proxy and set `HARPO_CONTAINER` to the container behind it. While the
container is stopped the proxy answers with a gateway error, which the suite
counts as down. With a self-signed certificate, run Node with
`NODE_TLS_REJECT_UNAUTHORIZED=0` and point `PUPPETEER_EXECUTABLE_PATH` at a
small wrapper that starts Chrome with `--ignore-certificate-errors`.

Re-running the offline suite within 30 seconds hits the per-user snapshot
cooldown; the script waits it out automatically once. The UI suite exports
three times, and exports have a 10-second per-user cooldown of their own,
which it waits out the same way. It downloads the all-groups archive once;
that has a one-minute cooldown, so a re-run within a minute waits it out.

## Things headless Chrome does differently

Worth knowing before changing these scripts — each cost an afternoon once.

- **Use synthetic events.** Interactions with Blazor pages use `el.click()` and
  value-set + `input`/`change` dispatch rather than trusted CDP input: headless
  Chrome's trusted events stop reaching pages once a Blazor Server circuit has
  attached in the session. Forms are submitted with `form.requestSubmit()`.
- **Stub `confirm()`.** Native `confirm()` dialogs opened without user
  activation (all our clicks are synthetic) are auto-cancelled before a CDP
  dialog handler can answer them — stub `window.confirm` via
  `evaluateOnNewDocument` instead of using `page.on("dialog")`.
- **Bring a tab to the front before waiting on it.** A background tab gets no
  animation frames, which is what `waitForFunction` polls on.
- **One browser context per site.** Both demo sites are on `localhost`, and
  cookies ignore the port: signing in to `:8082` replaces the `:8081` session
  in the same context.
