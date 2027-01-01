# Design: a browser extension (0.13.0)

Status: agreed 2026-12-31, written against 0.12.0. Harpo's side and the
extension for Chrome, Edge and Firefox are built, the documents written (steps 1 to 4), and the
security review is done. The stores are left. For using it, see the [guide](browser-extension.md).

**Goal:** people sign in to websites with the passwords in Harpo without copying and pasting, and
without making it easier to steal them.

Today somebody opens Harpo, finds the entry, copies the username, goes back, copies the password.
Nothing checks that the website is the right one: a password can be pasted into a fake page as
easily as into the real one. An extension knows which page it is on, so it can check.

## In short

- Click Harpo's icon in the browser, or press a shortcut. A small window lists the entries that were
  saved **for this website**. Click one, and the username and password are filled in.
- **It does nothing until you click.** It can't see the pages you visit, and adds nothing to them.
- Its sign-in **belongs to your sign-in to Harpo**. When that ends, so does the extension's, and after
  a week in any case.
- It can **look things up, but not change anything**: no editing, exporting or administration.
- For Chrome, Edge and Firefox. A site admin can turn it off.

## What it looks like

| The window shows | When |
| --- | --- |
| **For this website:** entries whose address matches, each with **Fill**, **Copy** and, if it has one, the one-time code | always first |
| **Similar address:** saved for `example.com`, but this is `login.example.com` | filling asks first |
| **Search** in all your vaults, with **Copy** only | for everything else, such as a desktop program |

- **Fill** puts the username and password into the sign-in form. It doesn't send the form: you press
  the website's own button. If the website asks for the username first and the password on the next
  page, click twice.
- The one-time code can be filled or copied in the same way.
- **The name** of an entry opens its vault in Harpo at that entry, to read its notes or change it. The
  link has the entry's id and not its name, as browsers keep a history of addresses.

## What it may do in the browser

This is the choice that matters most. Many password managers ask for the right to read and change
**all websites**. They need it to put an icon into every sign-in form, or to offer to save a new
password. Then a mistake in the extension, or a stolen update, reaches everything the person does in
the browser. Icons inside the page have also been attacked directly: in 2025 a researcher showed
that [a website can make them invisible](https://kb.cert.org/vuls/id/516608) and get people to click
on them, and so collect what a password manager fills in.

Harpo's extension asks for much less:

| Permission | What for |
| --- | --- |
| `activeTab` | The page you are on, from the moment you click the icon until you leave that website. The browser shows no warning for it |
| `scripting` | Filling in the form on that page |
| `storage` | Remembering Harpo's address, and the sign-in while the browser is open |
| `identity` | The window for connecting to Harpo |

**No permission for Harpo's address,** although the extension talks to it. At first it asked for that
one. But a browser adds a website's cookies to the requests of an extension that has access to it. So a
bad update could have used the person's whole session, with the offline copy of all their passwords and
the administration pages, and none of the limits below would have held. Instead, Harpo tells browsers
that extensions may read what its addresses for them answer, without cookies (CORS). It says so to
every extension and to no website: Firefox makes up another address for the extension in each browser,
so Harpo can't know them, and without a token there is nothing to get. What is left is a click on the
icon at one of Harpo's own pages: `activeTab` can't leave out an address.

In a private window it works only if you allow that in the browser's settings for extensions. It then
uses the same sign-in as the other windows. So it does in Firefox's container tabs.

The price: no icons inside forms, no number on the toolbar icon, and no offer to save a password you
have just typed.

I tried this in Chrome 160 with a small test extension, and in Firefox 162 with Harpo's own:

| Question | Chrome | Firefox |
| --- | --- | --- |
| Can it reach the page before you click the icon? | No, Chrome refuses | No, Firefox refuses |
| And after moving on to another website? | No, Chrome refuses | No. Also not on the next page of the same website, until you click again |
| Can it reach a frame of another website inside the page? | No, only the page and frames of the same website | The same |
| Can the piece that fills in the form, which runs inside the page, read the extension's sign-in? | No, Chrome refuses | No, it isn't there at all |
| Does the window for connecting know that you are signed in to Harpo? | Yes | Yes |
| Does it work with a Harpo on a private address (`192.168.…`)? | Yes, without a question | The same |
| Without a permission for Harpo's address, can it send Harpo's cookie and read the answer? | No, Chrome refuses | No, Firefox refuses |

**Differences in Firefox.** It needs version 153, which is also the one with long-term support: older
ones can't name the exact page to fill in. If Harpo's page for connecting can't be opened, Firefox
leaves its window open and shows its own error there. That window is never in a container: somebody
who is signed in to Harpo only in a container tab signs in once more.

Firefox also wants every extension to declare what leaves the browser. Mozilla makes no exception for
a server of one's own, so Firefox tells people that this one sends sign-in details and the websites
they visit. Both go only to their own Harpo, and the website's name only when they open the window.

## Connecting it to Harpo

1. You type Harpo's address into the extension, once.
2. A window with Harpo opens. If you aren't signed in, you sign in as always: with a password, a
   one-time code, Active Directory or single sign-on. The extension never sees your Harpo password.
3. Harpo asks: **"Connect the Harpo extension in this browser?"** Nothing happens without your
   click.
4. The extension gets a key of its own, called a token.

**How the token gets there safely.** Harpo sends a code to an address that only the extension can
receive, which the browser itself guarantees. The extension exchanges the code for the token, and
has to show a secret that it made up before step 2 (the standard way, OAuth's authorization code
with PKCE). A code works once and for one minute. So nobody can get connected by sending you a link
and hoping that you agree: the code never reaches them.

Harpo accepts only the official extensions' addresses. People who build their own can add theirs
with a setting, and the page says then that it isn't one of Harpo's own. Taking an extension out of
the setting disconnects it at the next start. There are no official ones yet, as the stores give out
their ids, so until then the setting is the only way.

**The token**

- belongs to the session you signed in with. Signing out of Harpo, a disabled account or a removed
  single sign-on link ends both. Changing your password or setting up one-time codes ends it too,
  also in the browser you do that in, which stays signed in itself. So Harpo's checks every 15
  minutes with Active Directory or the provider cover the extension without anything new.
- lasts 7 days at most. Using it keeps the session going, so without that somebody who has stolen it could
  keep it alive for good.
- is kept in the browser's memory, never on disk, and pages can't read it.
- is stored in Harpo only as a hash. Somebody who gets hold of the database or a backup can't use
  it.
- allows less than your session: see the next part.

Using the extension counts as using Harpo, so the session doesn't end while somebody is working with
it. Disconnecting only the extension is possible on **Your account** and in the extension. A browser
has one connection: connecting it again replaces the one before.

Using the extension keeps the session going, but not the cookie of Harpo's pages. After hours with the
extension only, they ask people to sign in again, and that ends the session from before and
disconnects the extension. If the cookie is gone altogether, because somebody cleared it, Harpo can't
know that it is the same browser. So the extension ends its old connection itself when it is connected
again (step 2), and until then it is on **Your account**.

**Harpo has to be on HTTPS**, with a certificate the browser trusts, for every request. The only
exception is `localhost`, without a proxy. Behind a proxy, Harpo has to be told that it is
(`ASPNETCORE_FORWARDEDHEADERS_ENABLED`, which the compose file sets). Harpo can't always tell how the
browser got to the proxy, so the extension refuses other addresses itself as well (step 2).

## What Harpo offers the extension

Four requests, under `/api/extension/`, besides connecting and disconnecting:

| Request | Answer |
| --- | --- |
| Entries for this website | Name, username, vault, the way to it on Harpo's pages, whether there is a one-time code. **No passwords** |
| Search | The same. Both give 50 entries at most, and say if there are more |
| The password of one entry | The password, after the checks below |
| The one-time code of one entry | The code |

- **Harpo checks the address itself**, not only the extension. A request for filling names the
  website, and is refused if the entry was saved for another one. One for copying says so: a request
  that names no website and doesn't say that is refused.
- **Site admins get no more than everybody else.** On Harpo's pages they can open every shared
  vault. In the extension they see their own vault and the groups they are a member of. That is also
  more useful: otherwise every search would list the whole organisation's passwords.
- **Every password is in the audit log,** as filled or copied with the extension, and for filling
  with the website. **For an entry in a personal vault the website is left out,** as its name is
  today: site admins read the log. The same one-time code asked for again within two minutes is
  recorded once, as today. Looking for entries isn't recorded, as today. Filling
  is the same event as copying on Harpo's pages, with a note, so that *Passwords to rotate* counts
  it, also at a site that is still on 0.12.
- **A limit per minute** on passwords and codes, so that a stolen token can't empty a vault in
  seconds: 20 for each person, however many browsers they have. A refused one counts, too.
- Cookies aren't used or accepted here, so another website can't make requests in your name.

Of the page, only the name of the website goes to Harpo (`https://shop.example.com`), never the whole
address, and only when you open the window. What you type into the search goes there as you type it.

## Which entries match

The address of an entry is one line of free text. Harpo adds `https://` if it has none.

| Saved | Page | Result |
| --- | --- | --- |
| `https://example.com/login` | `https://example.com/account` | Match: only the website counts |
| `https://example.com` | `https://www.example.com` | Match: `www.` makes no difference |
| `https://example.com` | `https://login.example.com` | Similar: filling asks first |
| `https://login.example.com` | `https://example.com` or `https://shop.example.com` | No match |
| `https://www.example.com` | `https://login.example.com` | No match, see below |
| `https://example.com` | `http://example.com` | No match: the password would travel unencrypted |
| `http://example.com` | `https://example.com` | Match: many entries are from before the website had HTTPS |
| `http://example.com` | `http://example.com` | Match, but filling asks first: the page isn't encrypted |
| `http://192.168.1.5:8080` | `http://192.168.1.5:8080` | Match: it was saved that way |
| `https://router.local` | `http://router.local` | No match, see below |
| `https://nas.local:5001` | `https://nas.local:5000` | No match: a different port can be a different program |

**Devices on the network** often have no HTTPS. If somebody typed `router.local`, Harpo saved it as
`https://router.local`, which doesn't match. The window says so, and that changing the entry to
`http://router.local` helps. For a public website it says to open it with `https` instead.

"Similar" goes in one direction only, from an address to the ones below it. It asks because some
addresses are shared: on `github.io`, everybody can have a page below the same address. When it
asks, it shows both addresses. For similar addresses, `www.` is part
of the name: an entry for `www.gov.uk` is for one website, and the names below `gov.uk` belong to many.

An entry that doesn't match can still be found with the search and copied. The window then says that
it was saved for another website.

## What can go wrong, and what stops it

| Danger | What stops it |
| --- | --- |
| A fake website | It has another address, so no entry is offered |
| A page that covers or hides the extension's buttons | They are in the browser's own window, not in the page |
| The page changes between the click and the filling | The address is checked again in the page, in the same step as the filling |
| A frame with somebody else's form | The browser keeps the extension out of other websites' frames |
| Hidden fields that collect passwords | Fields that are switched off, transparent, without a size or outside the page aren't filled in. That doesn't find everything: a website can still cover a field, or make the frame around it transparent. But then it is the right website, and gets the password anyway |
| Somebody on the network puts up a fake page at an address saved with `http://` | On a page without encryption, filling asks first. Not on your own network: at private IP addresses such as `192.168.1.5`, and names such as `nas` or `router.local`. Those exist on every network, so on somebody else's Wi-Fi another device can have the same one |
| A stolen token | It ends with the session and after a week at most, can't change or export anything, and has the limit per minute. The audit log shows what was taken |
| A stolen update of the extension | Two-step verification on the store accounts, no code from elsewhere, no third-party packages, and few permissions. It could list the person's entries, get passwords within the limit per minute, and do anything in a page on which somebody clicks the icon. Only if that is one of Harpo's own pages does it get at their whole session |
| Another extension that pretends to be Harpo's | Harpo sends the code only to the official ones |

**What it can't prevent:** the real website sees the password once it is filled in, and so does any
script in it, as when somebody types it. Malware on the computer, or another extension that may read
all websites, can read it there too.

## Settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `Harpo__Extension__Enabled` | `true` | Whether the extension can be connected. `false` also ends the connections there are |
| `Harpo__Extension__AllowedIds` | the official ones | For extensions that people build themselves |

It is on by default, like the offline vault. Nothing happens until somebody installs the extension
and connects it, and it gives nobody a password they couldn't copy already.

The connections need a table of their own in the database. Harpo makes a backup before it adds that.
The table isn't replicated, because a session belongs to one site. A site on 0.12 and one on 0.13
can work together, and the extension talks to the site it was connected to.

## How people get it

Chrome on Windows and macOS installs extensions only from the Chrome Web Store, unless a company
manages the browser. Firefox installs only what Mozilla has signed.

- **Chrome Web Store:** a developer account with two-step verification and a one-time fee (5 US
  dollars when it was last announced). New extensions are usually reviewed within days, but it can
  take weeks. Asking for access to all websites makes that slower, and Harpo's doesn't.
- **Firefox Add-ons:** an account. Mozilla's pages mention no fee.
- **Edge:** its own store is free too. Edge can also install from the Chrome Web Store, so that can
  wait.
- **From GitHub,** for people who want to check or build it themselves.

What to do in the stores, with the texts for them, is in [Publishing the browser extension](extension-stores.md).

**The package** is one zip file for all of them: the browsers read the same manifest, and each
ignores the parts that are for the other. GitHub packs it from the repository for every pull request
and every change to `develop` (*Extension package* in the checks). Nothing is built or added, so
anybody can make one from the same commit and compare:

```bash
TZ=UTC git -C extension archive --format=zip --output=../harpo-extension.zip HEAD
```

The one from GitHub has the commit in its name. The two are usually the same to the last byte. Another
version of Git may compress differently, so if they aren't, unpack both and compare the files. GitHub
packs a pull request from a merge of its own, so take the zip of a commit on `develop`.

The accounts would have to be **the maintainer's**: they are in a person's name, and whoever holds
them can send an update to everybody. The stores also want a privacy statement. That is short: the
extension talks to your own Harpo and to nobody else. It sends the website's name, what you search
for and its sign-in.

The code goes into this repository, in `extension/`. It is plain JavaScript without packages, so
that it can be read in full. It has its own version number, because a store may take weeks to
approve it. Harpo tells it what it supports, so that an old one and a new one get along.

## Not in 0.13.0

- **Saving new passwords and changing them.** It needs either access to all websites or a form of
  its own. A form for "add this website to Harpo" could come next, without more permissions.
- **Emptying the clipboard** some time after copying, as Harpo's pages do while they are open. The
  extension's window closes as soon as somebody clicks elsewhere, and doing it after that needs two
  more permissions.
- Several addresses for one entry. That would help with "Similar", but every entry, import and
  export changes.
- Filling when the page loads, or without a click. Not planned at all.
- Working without a connection to Harpo. The offline vault stays separate.
- Several Harpos in one browser profile.
- Setting the address for everybody from a central place.
- Safari, which needs a paid Apple developer account. Phones, which work in another way.
- Passkeys and credit cards.

## Order of work

Each step is a pull request of its own:

1. **Harpo's side:** connecting, tokens, the four requests, matching, the audit log, the setting,
   and the extension's connection on *Your account*.
2. **The extension** for Chrome and Edge.
3. **Firefox,** and packages for both stores, built on GitHub.
4. **The guide,** README, user manual and the privacy statement.

Then a security review of all of it by somebody who didn't write it, before anything goes to a
store.

## Testing

- **Unit:** matching, with the table above and many more addresses, among them foreign alphabets,
  ports, IP addresses and tricks such as `https://example.com@evil.test`. Codes used twice, too late
  or with the wrong secret. That a token ends in every way a session can.
- **End to end in CI:** the real extension in Chrome, connected to a real Harpo with each way to
  sign in; filling, similar addresses, two-page forms, frames of other websites, hidden fields, and
  a page that moves away in the middle.
- **Attacks:** every other address in Harpo refuses the token, and these four refuse a cookie.
- **Upgrade** from 0.12.0 and back again, and two sites on different versions.
- **By hand,** on a list of well-known websites. Sign-in forms differ too much to promise that all
  of them work. Copying always does.
- **Firefox** in CI, with the same tests as Chrome.

## Decisions

Agreed on 2026-12-31, the last one after a review of the extension, and the 7 days on 2027-01-01:

1. **Only on a click, without access to all websites.** People who know other password managers will
   miss the icons in forms and the offer to save new passwords. In return, a mistake in the
   extension can't reach everything they do in the browser. More can be added later as an option.
   Taking a permission back is harder.
2. **It stays connected as long as Harpo's pages do:** until the browser is closed, or after 8 hours
   without use (`Auth__SessionHours`). Since the security review also for 7 days at most. So most
   people connect once a day, with one click if they are signed in to Harpo already. The other way was
   to stay connected for weeks behind a PIN. That is more convenient, but the token would have to be on
   the disk, and somebody with the computer could try to guess the PIN.
3. **It may fill at a similar address, after asking.** Many websites have their sign-in at an address
   such as `login.example.com`, while the entry says `example.com`. Refusing would be stricter, but
   then people copy the password, and nothing is checked at all.
4. **It will be in the Chrome Web Store and at Firefox Add-ons, in the maintainer's name,** once the
   security review is done. Without the stores only companies with managed browsers and developers
   could use it. It means the fee, the privacy statement, and publishing each update. That is done by
   hand at first, so that no key to the store account lies at GitHub.
5. **On a page without encryption it asks before filling,** unless the page is on one's own network.
   Many old entries begin with `http://`, also for public websites, and anybody on the way could put
   up a fake page there.
