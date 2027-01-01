# Publishing the browser extension

For the maintainer: what to do in the Chrome Web Store and at Firefox Add-ons, with the texts to paste. How
to use the extension is in the [user manual](user-manual.md#the-browser-extension), and how it works in the
[guide](browser-extension.md).

What the stores ask for was read from their guides on 1 January 2027. Some of it is only on their forms,
which need an account to see. Those points are marked with **(check)**: if the form says something else, the
form is right. Please correct this page then.

- [The order](#the-order)
- [1. The accounts](#1-the-accounts)
- [2. The draft in the Chrome Web Store](#2-the-draft-in-the-chrome-web-store)
- [3. The ids in Harpo, and the release](#3-the-ids-in-harpo-and-the-release)
- [4. Submitting it to Chrome](#4-submitting-it-to-chrome)
- [5. Submitting it to Firefox](#5-submitting-it-to-firefox)
- [6. Once it is in the stores](#6-once-it-is-in-the-stores)
- [Updates](#updates)
- [Texts for both stores](#texts-for-both-stores)

## The order

Harpo accepts only extensions that it knows, and Chrome gives out the id. The reviewers also need a Harpo
that they can download. So the order matters:

1. Create both accounts.
2. Upload the extension to Chrome **as a draft**, and note the id.
3. Put the ids into Harpo, and release Harpo 0.13.0.
4. Submit the extension to both stores.
5. Once it is there, change "It isn't in the stores yet" in the documents.

**Don't upload anything to Firefox before the release.** It can be public within a day, and nobody could
connect it.

## 1. The accounts

Both are in a person's name, and whoever gets into one can send an update to everybody who uses the
extension. Use a password of its own for each, and two-step verification, if possible with a security key
or passkey. Keep the recovery codes somewhere else.

**Chrome Web Store:** [register here](https://chrome.google.com/webstore/devconsole) with a Google account.

- The account's email address can't be changed later. A Google account only for this is a good idea.
- There is a one-time fee, 5 US dollars when it was last announced.
- Google wants two-step verification before anything is published.
- **Publisher name:** people see it as "Offered by".
- **Contact email: people see this one too.** Choose an address that may be public. Google sends a link to
  it that has to be clicked.
- **Trader or non-trader:** the law in the EU wants this to be declared. A trader is somebody who acts for
  their trade, business, craft or profession. Google doesn't decide that for anybody, and neither can this
  page. The address and phone number of a trader are public. For a non-trader the store says that consumer
  rights don't apply.

**Firefox Add-ons:** [sign in here](https://addons.mozilla.org/developers/) with a Mozilla account.

- Mozilla's pages mention no fee, and it has wanted two-step authentication since 2021.
- Set a **display name** in the profile at Firefox Add-ons. The one from the Mozilla account isn't used.

## 2. The draft in the Chrome Web Store

1. Make the package, in Harpo's folder and from the commit that is to be released:

   ```bash
   TZ=UTC git -C extension archive --format=zip --output=../harpo-extension.zip HEAD
   ```

2. In the [dashboard](https://chrome.google.com/webstore/devconsole) choose **Add new item** and upload
   `harpo-extension.zip`. **Don't submit it for review yet.**
3. Note the **Item ID**: 32 letters from a to p. It isn't secret.

If a file in `extension` changes before the release, upload the package again. The id stays the same.

## 3. The ids in Harpo, and the release

`ExtensionAddress.Official` in
[`ExtensionOptions.cs`](../src/Harpo/Extension/ExtensionOptions.cs) gets two ids:

- the Item ID from Chrome
- for Firefox `d2381dfc119dcf177c8095ccbfef34583b7527e4`, which Firefox makes from the extension's id in the
  manifest, `harpo@ryanjkendrick.github.io`

**The id in the manifest is for good.** Once it is at Firefox Add-ons, another id would be another
extension, and Mozilla doesn't allow one to be used again, even after it has been deleted. So change it
before the first upload or never.

Then release Harpo 0.13.0. The privacy statement that the stores link to is on `main` from then on.

## 4. Submitting it to Chrome

Open the draft in the dashboard and go through its pages.

**Store listing**

| Field | What to enter |
| --- | --- |
| Title and summary | Come from the manifest |
| Description | The [description](#description) below |
| Category | **Privacy & Security (check)** |
| Language | English |
| Store icon | `extension/icons/128.png` |
| Screenshots | All five from [`docs/store`](store), in the order of their numbers |
| Small promo tile | `docs/store/small-tile.png`. Extensions without one are listed after those with one |
| Marquee promo tile, video | Leave empty |
| Official URL | Leave empty |
| Homepage URL | `https://github.com/ryanjkendrick/Harpo` |
| Support URL | `https://github.com/ryanjkendrick/Harpo/issues` |
| Mature content | No |

The pictures come from `npm run shots:extension` in `tests/e2e`, which uses made-up names. In the first three
the extension's window is enlarged and placed on the page, so that it can be read in the store.

**Privacy**

Single purpose:

```text
Filling in and copying the usernames, passwords and one-time codes that a person has saved in their organisation's own Harpo server, on the websites they belong to, when the person clicks the extension.
```

`activeTab`:

```text
When the person clicks the icon or presses the shortcut, the extension reads the address of the current tab, to find the entries saved for that website, and fills in the sign-in form on that page if they choose "Fill". activeTab limits this to the page they are on, and to the time after a click. The extension asks for no access to other websites.
```

`scripting`:

```text
Puts a script from the package (page.js) into the current page after the person has clicked "Fill" or "Fill code". It finds the sign-in form and fills in the username, password or one-time code. It is not put into any page before that.
```

`storage`:

```text
Keeps the address of the person's own Harpo server, and, in memory only until the browser closes, the key that the server gave the extension when it was connected. Passwords are never stored.
```

`identity`:

```text
Only for chrome.identity.launchWebAuthFlow: it opens the sign-in page of the person's own Harpo server, where they agree to connect the extension. The Google account is not used.
```

- **Remote code:** no. All code is in the package. **(check)**
- **Data usage (check):** tick **Authentication information** and **Web history**. The first is the sign-in
  at Harpo, and the usernames, passwords and codes that it fills in. The second is the name of the website
  that is sent to the person's Harpo when they click. Chrome has no smaller choice for that. The rest stays
  empty: the extension looks at the form on the page, but sends nothing of it. This has to say the same as
  the [privacy statement](extension-privacy.md) and the manifest's entry for Firefox.
- **Certifications (check):** that the data isn't sold or given to others, isn't used for anything else, and
  isn't used to judge whether somebody is creditworthy. All of that is true.
- **Privacy policy:**
  `https://github.com/ryanjkendrick/Harpo/blob/main/docs/extension-privacy.md`

**Distribution:** public, all regions, free.

**Test instructions:** the [short instructions](#for-the-reviewers) below. No username and password are
needed in the fields for them.

**Submit for review.** In the last window, take out the tick for publishing by itself. Then it waits for up
to 30 days after the approval, and can come out together with the one for Firefox. After that it becomes a
draft again. Most reviews take a few days, some a few weeks. After three weeks, ask Google's support.

## 5. Submitting it to Firefox

1. At [Firefox Add-ons](https://addons.mozilla.org/developers/addon/submit/distribution) choose **On this
   site**, and upload the same `harpo-extension.zip`.
2. Mozilla's check runs by itself. Errors stop it, warnings don't. Read them before you go on.
3. **Platforms:** Firefox for desktop only, not Android.
4. **Source code:** no, it isn't needed. Nothing in the package is minified, bundled or generated.

| Field | What to enter |
| --- | --- |
| Name | Harpo |
| Add-on URL | `harpo`. If somebody has that already: `harpo-passwords` |
| Summary | The [summary for Firefox](#summary-for-firefox) below |
| Description | The [description](#description) below |
| Experimental | No |
| Requires payment | No |
| Category | Privacy & Security |
| Support email | The same public address as at Chrome, or empty if the form allows that |
| Support website | `https://github.com/ryanjkendrick/Harpo/issues` |
| License | MIT |
| Privacy policy | Yes, with the whole text of [`extension-privacy.md`](extension-privacy.md) as it is in the file. A link alone isn't enough |
| Notes for reviewers | The [long instructions](#for-the-reviewers) below |

**Submitting it publishes it**, usually within 24 hours and without another question. Mozilla may look at it
by hand at any time after that. Add the homepage and the five screenshots on its page afterwards.

## 6. Once it is in the stores

1. Install it from both stores and connect it to a Harpo 0.13.0. Harpo must not warn that it isn't one of
   its own extensions.
2. Try it in Edge, from the Chrome Web Store. Edge asks once whether to allow extensions from other stores.
3. Change "It isn't in the stores yet" in the [README](../README.md#browser-extension), the
   [guide](browser-extension.md#getting-it), the [user manual](user-manual.md#the-browser-extension) and the
   [design](browser-extension-design.md).
4. **Turn on verified uploads at Chrome** (*Package → Verified CRX uploads*). From then on Chrome accepts
   only updates that are signed with a key that it doesn't have. Somebody who gets into the account can't
   send out an update without it.
   - Google's [guide](https://developer.chrome.com/docs/webstore/update) says how to make the key and how to
     sign an update.
   - Keep the key away from the repository, GitHub and the Google account, with a copy in a second place.
   - If it is lost, only Google's support can help, and that can take a week. Google's guide doesn't say
     whether this can be turned off again.

## Updates

1. Raise `version` in [`manifest.json`](../extension/manifest.json). The stores don't take the same one twice.
2. Make the package from `main`, and upload it to the existing extension in both stores.
3. If it reads, sends or keeps something else than before, or needs another permission, change the
   [privacy statement](extension-privacy.md) **first**, and the entries in both stores with it.
4. People have to connect again after an update, and the browsers install it by themselves. So don't send
   one out without a reason.

## Texts for both stores

### Description

```text
Fill in the usernames, passwords and one-time codes that your team keeps in Harpo, on the websites they belong to.

You need a Harpo of your own, version 0.13 or newer. It is a free, open-source password manager for teams that runs on your own server. Without one, this extension can't do anything for you: https://github.com/ryanjkendrick/Harpo

WHAT IT DOES
• Click the icon on a sign-in page, or press Alt+Shift+H. It lists what is saved for that website, and fills it in with one more click.
• It fills in or copies one-time codes as well.
• It searches your own vault and those of your groups.

HOW IT PROTECTS YOU
• It does nothing until you click it. It doesn't ask for access to all websites.
• It checks the address. A fake page at another address is offered nothing. At a similar address, and on a page on the internet without encryption, it asks first.
• It talks to your own server and to nobody else. There is no advertising, no tracking and no statistics.
• It can look things up, but can't change, export or delete anything.
• It stays connected no longer than you are signed in, and for a week at most.

WHAT IT DOESN'T DO
• It doesn't save new passwords, and fills in nothing by itself.
• It doesn't work on phones.

The code is open and contains nothing from others: https://github.com/ryanjkendrick/Harpo/tree/main/extension
What it sends and keeps: https://github.com/ryanjkendrick/Harpo/blob/main/docs/extension-privacy.md
```

### Summary for Firefox

Up to 250 characters. Chrome takes the shorter one from the manifest.

```text
Fill in the usernames, passwords and one-time codes that your team keeps in its own Harpo, a password manager that runs on your own server. It does nothing until you click it, and talks to your server only.
```

### For the reviewers

The extension can't be tried without a Harpo. There is no public one, because the maintainer runs no server.
So the reviewers get a command that starts one on their own computer, with an account for trying it. If a
store insists on a Harpo that is on the internet, start one for the time of the review, with made-up data
only.

The short one, for Chrome, where there may be room for only 500 characters **(check)**:

```text
It needs a Harpo server. Start one with Docker:
docker run --rm -p 8080:8080 -e Harpo__SiteId=review -e Harpo__MasterKey=review-only -e Auth__Mode=Development -e Auth__DevUsers__0__Username=alice -e Auth__DevUsers__0__Password=alice ryanjkendrick/harpo:0.13.0
Sign in at http://localhost:8080 as alice / alice. In the vault Personal add a password for https://github.com. In the extension's settings connect to http://localhost:8080. Open https://github.com/login, click the icon, then Fill.
```

The long one, for Firefox:

```text
The extension is the companion of Harpo, a self-hosted, open-source password manager. It talks only to the Harpo server that the person enters in its settings, so you need one to try it. This starts one on your computer with Docker. It contains nothing, and is gone when you stop it:

docker run --rm -p 8080:8080 -e Harpo__SiteId=review -e Harpo__MasterKey=review-only -e Auth__Mode=Development -e Auth__DevUsers__0__Username=alice -e Auth__DevUsers__0__Password=alice ryanjkendrick/harpo:0.13.0

1. Open http://localhost:8080 and sign in as alice, with the password alice.
2. In the vault "Personal" choose "New password": any name, the address https://github.com, and a made-up username and password.
3. In the extension's settings enter http://localhost:8080 and choose Connect. A window of Harpo opens. Choose Connect there as well.
4. Open https://github.com/login and click the extension's icon. It lists the entry. "Fill" puts the username and password into the form, and never sends it.
5. Open any other website and click the icon: nothing is offered there.

An address without HTTPS is accepted only for localhost.

Data: authenticationInfo is the key that the server gives the extension, and the usernames, passwords and codes that it sends to the extension. browsingActivity is the name of the current website (scheme, host and port), sent to that server when the person clicks the icon. Nothing is sent to the developer or to anybody else.

Code: plain JavaScript, not minified or bundled, and without libraries. It is the folder "extension" of https://github.com/ryanjkendrick/Harpo, and the package is made from it with git archive.
```
