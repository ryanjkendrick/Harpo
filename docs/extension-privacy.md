# Privacy statement of the Harpo browser extension

Last changed on 31 December 2026. It applies to the extension *Harpo* for Chrome, Edge and Firefox.

**In short:** the extension talks to the Harpo that you connect it to, and to nobody else. Harpo is a
password manager that your organisation, or you yourself, run on a server of your own. The maintainer of
the extension runs no server for it, and receives nothing: no passwords, no statistics, no error reports.

## What it reads

Nothing, until you click its icon or press its shortcut. Then, on the page you are on:

- the address of the page
- when you choose to fill something in, the page's fields and what they are called, to find the sign-in
  form. This stays in your browser

## What it sends to your Harpo

| What | When | Why |
| --- | --- | --- |
| The name of the website, such as `https://shop.example.com`, and never the rest of the address | When you open the extension's window, search or fill something in | To find the entries that were saved for it, and to check that a password goes to the right website |
| What you type into the search | As you type it | To find entries |
| Which entry you want to fill in or copy | When you click the button | To get its password or one-time code |
| Its sign-in, a random key that your Harpo gave it | With every request | So that Harpo knows whose passwords to look in |

All of it is encrypted on the way (HTTPS). The only exception is a Harpo on the same computer.

Your Harpo sends back the names, usernames and vaults of the entries it finds, and a password or one-time
code when you ask for one. The extension fills it into the page or puts it on the clipboard, and doesn't
keep it. Once it is filled in, the website can read it.

## What your Harpo records

By default Harpo writes down when you connect the extension and which passwords and one-time codes you
fill in or copy, with your name, the time, your network address and, when you fill one in, the website.
For entries in your personal vault it leaves out the name of the entry and the website. Site
administrators of your Harpo can read this, and it is copied to your organisation's other Harpo sites, if
there are any. How long it is kept is up to whoever runs your Harpo, by default a year. Ask them if you
want to know more, or want something deleted.

What you search for, and which websites you only open the window on, isn't written down there.

## What it keeps in your browser

- **On the disk:** the address of your Harpo.
- **In memory, until the browser closes:** its sign-in, your username, the name of the Harpo site, and
  why connecting failed the last time, if it did.
- **On the clipboard:** what you copy, until you copy something else.

**To delete it,** choose **Use another Harpo** in the extension's settings, which disconnects it and
forgets the address, and then remove the extension from the browser.

## What it never does

- It doesn't collect or keep a history of the websites you visit.
- It contains no advertising, no tracking and no code from others, and loads none.
- Nothing it handles is sold, given to anybody else, or used for anything but finding, filling in and
  copying your passwords and codes.

The extension's use of the data it handles complies with the [Chrome Web Store User Data
Policy](https://developer.chrome.com/docs/webstore/program-policies/limited-use), including the Limited
Use requirements.

**Why Firefox says that it sends "authentication information" and "browsing activity":** Mozilla wants
every extension to declare what leaves the browser, also if it goes to a server of your own. These are
the sign-in details and the names of the websites in the table above.

## Questions and changes

The extension is open source, and its code is in the folder
[`extension`](https://github.com/ryanjkendrick/Harpo/tree/main/extension). Ask questions as an
[issue](https://github.com/ryanjkendrick/Harpo/issues), and report security problems
[privately](https://github.com/ryanjkendrick/Harpo/security/advisories/new). If this statement changes,
the date at the top does as well, and every earlier version stays in the [history of this
file](https://github.com/ryanjkendrick/Harpo/commits/main/docs/extension-privacy.md).
