# The browser extension

It fills in usernames, passwords and one-time codes from Harpo on the websites they belong to, in Chrome,
Edge and Firefox. This guide is for whoever runs Harpo, and for anybody who wants to know what the
extension can and can't do. How to use it is in the [user manual](user-manual.md#the-browser-extension).

- [In short](#in-short)
- [What you need](#what-you-need)
- [Getting it](#getting-it)
- [What it can do in the browser](#what-it-can-do-in-the-browser)
- [What it can do in Harpo](#what-it-can-do-in-harpo)
- [Which entries it offers where](#which-entries-it-offers-where)
- [How long it stays connected](#how-long-it-stays-connected)
- [With several sites](#with-several-sites)
- [Switching it off](#switching-it-off)
- [What it doesn't protect against](#what-it-doesnt-protect-against)
- [When something doesn't work](#when-something-doesnt-work)
- [Settings](#settings)

## In short

- **It does nothing until somebody clicks its icon** or presses its shortcut. It can't see the pages
  people visit, and puts nothing into them by itself.
- **It checks the address.** A password is offered only on the website that it was saved for, so a fake
  page at another address is offered nothing.
- **It belongs to the sign-in in Harpo**, and ends with it, or after a week. There is no other password
  to remember.
- **It can look things up, but not change, export or administer anything.**
- **The passwords and one-time codes that it fills in or copies are in the audit log**, unless you have
  switched that off (`Harpo__Audit__Enabled`).

You don't have to set anything up in Harpo. The extension can be used as soon as Harpo is on 0.13 and
people have installed it, and you can [switch it off](#switching-it-off).

## What you need

- **Harpo 0.13** or newer.
- **HTTPS**, with a certificate that the browsers trust. The extension refuses any other address, except
  `localhost` on the same computer.
- **Behind a reverse proxy:** `ASPNETCORE_FORWARDEDHEADERS_ENABLED=true`, as in the compose file that
  comes with Harpo. The proxy has to say in `X-Forwarded-Proto` that people came with HTTPS. Caddy does
  so by itself.
- **Chrome or Edge 126, or Firefox 153**, or newer. Not on phones, and not in Safari.

If the proxy asks people to sign in before they reach Harpo (HTTP basic authentication, or a service such
as Authelia or Cloudflare Access), let the addresses that begin with `/api/extension` through without
that. The extension can't sign in at the proxy. Harpo checks itself who asks for an entry, a password or
a code. Without a sign-in it says only that it is a Harpo, and whether the extension is switched on.

The proxy also has to pass on `OPTIONS` requests to these addresses, with which browsers ask first
whether an extension may read the answers, and the headers in Harpo's answer that begin with
`Access-Control-`. Proxies do so unless somebody has set them up differently.

## Getting it

**It isn't in the stores yet.** It will be in the Chrome Web Store, from which Edge can install it as
well, and at Firefox Add-ons. Until then you can try it from the source code. That is for trying out and
not for a whole team: Chrome warns about such extensions, and Firefox forgets them when it closes.

1. Get Harpo's source code, of the same version as your Harpo.
2. Load the folder `extension`:
   - **Chrome:** open `chrome://extensions`, turn on *Developer mode*, choose *Load unpacked* and then
     the folder.
   - **Edge:** the same at `edge://extensions`.
   - **Firefox:** open `about:debugging#/runtime/this-firefox`, choose *Load Temporary Add-on* and then
     the file `manifest.json` in the folder.
3. The extension's settings open. At the bottom is its id. Harpo accepts only extensions that it knows,
   so add the id to its settings and start it again:

   ```yaml
   Harpo__Extension__AllowedIds: "abcdefghijklmnopabcdefghijklmnop"
   ```

   Several ids are separated by commas. In Chrome and Edge the id depends on where the folder is, so it
   is another one on each computer. In Firefox it is always the same.
4. Type Harpo's address into the extension's settings and choose **Connect**.

Harpo then warns that this is not one of its own extensions. That is right: whoever has an extension with
an allowed id can ask people for access to their passwords. Allow only what you have built or checked
yourself, and take ids out again that you no longer need. That also disconnects them at the next start.

## What it can do in the browser

| It asks the browser for | What for |
| --- | --- |
| `activeTab` | The page somebody is on, from the click on the icon until they leave that website, in Firefox until they leave that page |
| `scripting` | Finding the sign-in form on that page and filling it in |
| `storage` | Remembering Harpo's address, and the sign-in while the browser is open |
| `identity` | The window for connecting to Harpo |

It doesn't ask for access to all websites, as many password managers do. The price is that there are no
icons in sign-in forms, no filling without a click and no offer to save a password that somebody has just
typed.

**It has no access to your Harpo's pages either.** It can use only the few addresses that Harpo offers to
extensions, with the key that it got when it was connected, and the browser never sends Harpo's cookie
along. That limits what a bad update of the extension could do. It could list a person's entries and get
their passwords, up to [20 a minute](#what-it-can-do-in-harpo), and do anything in a page on which
somebody clicks the icon. **If that is one of Harpo's own pages, it could do there whatever that person
can.** So there is no reason to click the icon on those. An update gets access to more websites only if
people allow it, or if an organisation has installed the extension by policy.

**On a page** it fills in the sign-in form, and never sends it. It leaves frames of other websites alone.
It skips fields that are hidden in the usual ways, but a website can still hide one so that it isn't
noticed. And it tries to leave alone pages where somebody chooses a new password. It can tell only if
there are several such fields and the website marks them. Otherwise the saved password can end up in
them, so look at such a page before you send it.

**In a private window** it works only if people allow that in the browser's settings for extensions. It
then uses the same sign-in as in the other windows, and so it does in Firefox's container tabs. Harpo is
told about websites there as in any other window, and what is filled in is in the audit log with the
website, except for personal vaults.

## What it can do in Harpo

Four things, for the person who has connected it:

- list the entries that were saved for a website
- search
- get the password of one entry
- get the one-time code of one entry

It sees that person's own vault and the groups that they are **a member of**. Site administrators get no
more than that, although they can open every group on Harpo's pages. Notes and old passwords stay in
Harpo.

**In the audit log** there are:

- `extension.connect` and `extension.disconnect`. The second is there when somebody disconnects it or
  chooses **Use another Harpo**. It isn't there when the connection ends in any other way, for example
  with their sign-in, when they quit the browser, or because you switched the extension off.
- `password.copy` for each password, whether it was filled in or copied, and `totp.reveal` for one-time
  codes. The detail says that it was the extension and, when filling in, at which website. For an entry
  in a personal vault the website is left out. A one-time code that is asked for again within two
  minutes, for the same use, is recorded once.

So [Passwords to rotate](../README.md#passwords-to-rotate) counts what somebody got with the extension.
Looking for entries isn't recorded, as on Harpo's pages, and neither is copying or filling in only a
username.

**20 passwords and codes a minute** are the limit for each person at each site, however many browsers
they use. It slows down somebody who has stolen the extension's key. It doesn't stop somebody who sits at
the open browser: that is usually signed in to Harpo as well, and the limit doesn't apply to Harpo's own
pages and [exports](../README.md#import-and-export).

What it sends and keeps is in the [privacy statement](extension-privacy.md).

## Which entries it offers where

The address of the entry decides. If it doesn't say `http://` or `https://`, Harpo takes it as
`https://`.

| Saved in Harpo | The page | What happens |
| --- | --- | --- |
| `https://example.com/login` | `https://example.com/account` | It is offered: only the website counts, not the page |
| `https://example.com` | `https://www.example.com` | It is offered |
| `https://example.com` | `https://login.example.com` | It is offered, and **asks first**: both have to belong to the same website. On some domains, such as `github.io`, each name below belongs to somebody else |
| `https://login.example.com` | `https://example.com` | Nothing |
| `https://www.example.com` | `https://login.example.com` | Nothing. To have it offered there, save `https://example.com` |
| `http://example.com` | `https://example.com` | It is offered: the page is safer than what was saved |
| `http://example.com` | `http://example.com` | It is offered, and **asks first**: the page isn't encrypted |
| `https://example.com` | `http://example.com` | It is listed only to copy, and says why |
| `https://nas.local:5001` | `https://nas.local:5000` | It is listed only to copy: another port can be another program |

**Devices on your own network** often have no HTTPS. For names such as `nas` or `router.local`, and
private addresses such as `192.168.1.5`, the extension doesn't ask first. It goes by the address alone
and can't tell [whose network it is on](#what-it-doesnt-protect-against). The entry has to say `http://`:
`router.local` alone is taken as `https://router.local`. The window tells people to change it.

An entry without an address, or for something that isn't a website, can be found with the search and
copied.

## How long it stays connected

As long as the sign-in to Harpo, no longer than the browser is open, and **7 days at most**, however much
it is used. So a stolen key is of no use after that. It also ends when somebody

- signs out of Harpo in that browser, or signs in to it again. Harpo's pages can ask for that after some
  hours in which only the extension was used. Signing out in one of Firefox's container tabs or in a
  private window may end only the sign-in there, so use **Disconnect**
- quits the browser. On a Mac, closing its windows isn't enough. Only the browser forgets the connection
  then: it stays on their account page in Harpo until their sign-in there runs out
- gets an update of the extension. The browsers install those by themselves, and people have to connect
  it again
- doesn't use Harpo or the extension for 8 hours (`Auth__SessionHours`). With
  `Auth__SlidingExpiration=false`, or with a provider that gives no refresh token, it ends 8 hours after
  signing in
- changes their password in Harpo or sets up one-time codes, or uses a link for a new password that a
  site administrator has made
- loses their account: it is disabled in Harpo or the directory, or the provider refuses them
- becomes or stops being a site administrator
- chooses **Disconnect** in the extension, or on their account page in Harpo

Harpo notices a lost account, or other rights, as it does for everybody's session: by default within a
quarter of an hour, and with Active Directory without a service account only at the next sign-in. The
connection also ends if the directory or the provider can't be reached for more than about four hours.
See [Who can sign in](../README.md#who-can-sign-in).

Connecting again is quick for those who are signed in to Harpo already: they only have to agree.

## With several sites

The extension is connected to one site, as is the browser. Its connection isn't replicated. If that site
is down, people can choose **Use another Harpo** in the extension's settings and connect it to another
one.

Each site has its own settings, so to switch it off everywhere, do so at each. During an upgrade a site
on 0.13 works together with one on 0.12 as usual. The extension works at the one on 0.13.

## Switching it off

```yaml
Harpo__Extension__Enabled: "false"
```

After the restart nobody can connect an extension, and the connections that there were have ended. What
people have installed stays in their browsers, but does nothing. A password that was filled in or copied
before is known, of course, and [may still be on the clipboard](#what-it-doesnt-protect-against).

## What it doesn't protect against

- **The website itself, once a password is filled in.** The website and every script on it can then read
  it, as when somebody types it.
- **A computer with malware**, or another extension that may read all websites. Both can see what is
  filled in.
- **An open browser.** Whoever sits down at it can use the extension as long as it is connected, and
  usually Harpo itself. Lock the computer when you leave it.
- **Somebody on the network, at an address without HTTPS.** There the extension can't tell a fake page
  from the real one. That is why it asks first on the internet. At private addresses, and names such as
  `router.local`, it doesn't. **On somebody else's network, such as a café's Wi-Fi, another device can
  have the same address as yours at home**, and if somebody clicks **Fill** there, the extension doesn't
  ask first. Save the entry with `https://` if your device can do that.
- **Copying.** It puts the password wherever somebody pastes it, on a fake page as well. Filling in is
  the safer way. The extension doesn't clear the clipboard, as Harpo's pages try to do after a minute. A
  copied password stays there until somebody copies something else, and longer if the computer keeps a
  history of the clipboard. Some also share it with other devices.

Have you found a way around what this guide promises? Please [report it privately](../SECURITY.md).

## When something doesn't work

| It says | What to do |
| --- | --- |
| **Harpo does not answer at …** | Open that address in a tab. If Harpo works there, see whether it is 0.13 or newer, and look at the certificate and [the proxy](#what-you-need). It may want people to sign in, hold back `OPTIONS` requests, or send people to another address: type the address that they end up at |
| **There is no Harpo at …, or it is older than 0.13** | Something else answers there. Check the address, with the port if there is one |
| **The browser extension is switched off at this Harpo**, or **on this site** | `Harpo__Extension__Enabled` is `false` |
| **The request did not come from an extension that this site knows** | The extension isn't one of Harpo's own. See [Getting it](#getting-it) |
| **Harpo has to be opened with https for this** | Harpo can't tell that people come with HTTPS. See [What you need](#what-you-need) |
| **Harpo's page for connecting could not be opened** (Firefox shows an error of its own) | Open Harpo in a tab. If it works there, see whether the proxy blocks `/connect-extension` |
| **This Harpo needs a newer version of the extension**, or **is too old for the extension**, or the two versions don't work together | Update the one that is older |
| **The extension is not connected to Harpo any more** | Connect it again. See [how long it stays connected](#how-long-it-stays-connected) |
| **There is no sign-in form on this page that the extension recognises** | Click into the first field on the page and try again, or copy the password. Some websites build their forms in a way that it can't read. Please [open an issue](https://github.com/ryanjkendrick/Harpo/issues) and say which one, without your password |
| **The extension cannot reach this page** | The page has changed since the click. Close the window and click the icon again. On the browser's own pages and in its store, no extension works |
| **Too many passwords were requested in a short time** | Wait a minute: see [the limit](#what-it-can-do-in-harpo) |
| Nothing is offered, but there is an entry | Compare its address with the page's, in [this table](#which-entries-it-offers-where). A site administrator who isn't a member of the group sees it only on Harpo's pages |
| The shortcut does nothing | Another program or extension may have it. People can change it at `chrome://extensions/shortcuts`, or in Firefox under *Add-ons and themes*, in the menu with the gear: *Manage Extension Shortcuts* |

## Settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `Harpo__Extension__Enabled` | `true` | Whether people can connect the extension. `false` also ends the connections there are |
| `Harpo__Extension__AllowedIds` | *(empty)* | Ids of extensions that you have built yourself, separated by commas. Taking one out ends its connections |

Both take effect when Harpo starts. Why it is built as it is, is in the
[design](browser-extension-design.md).
