# Privacy statement of the Harpo browser extension

Last changed on 1 January 2027. It applies to the extension *Harpo* for Chrome, Edge and Firefox.

**In short:** the extension talks to the Harpo that you connect it to, and to nobody else. Harpo is a
password manager that your organisation, or you yourself, run on a server of your own. The maintainer of
the extension runs no server for it, and receives nothing: no passwords, no statistics, no error reports.

## What it reads

Nothing, until you click its icon or press its shortcut. Then, on the page you are on:

- the address of the page
- when you choose to fill something in, the page's forms and fields: what they and their buttons are
  called, and whether some fields are empty. That is to find the sign-in form, and stays in your browser

If you have allowed the extension in private windows, it does the same there.

## What it sends to your Harpo

- **A code and a random secret for this one time, and the extension's own address in your browser,** when
  you connect it. So only this extension gets the key that is mentioned below.
- **The name of the website,** such as `https://shop.example.com`, and never the rest of the address, when
  you open the extension's window, search or fill something in. That is to find the entries that were saved
  for it, and to check that a password goes to the right website.
- **What you type into the search,** as you type it, to find entries.
- **Which entry you want to fill in or copy,** when you click the button, to get its password or one-time
  code.
- **The ids of an entry and its vault,** when you click its name, to show it on Harpo's pages. They are part
  of the address that opens, which your browser keeps in its history and a server in front of Harpo may
  write down. The name of the entry isn't.
- **Its sign-in, a random key that your Harpo gave it,** each time the window asks Harpo for something, and
  when you disconnect it. So Harpo knows whose passwords to look in.

As with any website, your browser also tells Harpo your network address and which browser it is. All of
it is encrypted on the way (HTTPS). The only exception is a Harpo on the same computer.

Your Harpo sends back your username and its own name when you connect. For the entries it finds, it sends
their names, usernames and vaults, the website each was saved for and whether it has a one-time code, and
a password or one-time code when you ask for one. The extension fills it into the page or puts it on the
clipboard, and doesn't keep it. Once it is filled in, the website can read it.

## What your Harpo records

By default Harpo writes down in its audit log when you connect the extension and with which kind of
browser, when you disconnect it, and which passwords and one-time codes you fill in or copy, with your
name, the time, your network address and, when you fill one in, the website, and the one it was saved for
if that is a similar one. That is the same for private windows. For entries in your personal vault it
leaves out the name of the entry and the website. Site administrators of your Harpo can read this, and it
is copied to your organisation's other Harpo sites, if there are any. How long it is kept is up to
whoever runs your Harpo, by default a year. Ask them if you want to know more, or want something deleted.

While the extension is connected, Harpo also keeps which browser it is in, when you connected it and when
it was last used, and shows you that on your account page. The server's own log names who connected an
extension and who asked for too many passwords in a short time.

Harpo doesn't write down what you search for, or on which websites you only open the window.

## What it keeps in your browser

- **On the disk:** the address of your Harpo.
- **In memory, until you quit the browser or the extension is updated:** its sign-in, your username, the
  name of the Harpo site, and why connecting failed the last time, if it did.
- **On the clipboard:** what you copy. The extension doesn't clear it. It stays there until you copy
  something else, and longer if your computer keeps a history of the clipboard. Some computers also share
  the clipboard with your other devices.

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

**Why the browsers say that it handles "authentication information" and "browsing activity" or "web
history":** the stores want every extension to declare what it handles, also if that goes only to a server
of your own. These are the sign-in details and the names of the websites in the list above.

## Questions and changes

The extension is open source, and its code is in the folder
[`extension`](https://github.com/ryanjkendrick/Harpo/tree/main/extension). Ask questions as an
[issue](https://github.com/ryanjkendrick/Harpo/issues), and report security problems
[privately](https://github.com/ryanjkendrick/Harpo/security/advisories/new). If this statement changes,
the date at the top does as well, and every earlier version stays in the [history of this
file](https://github.com/ryanjkendrick/Harpo/commits/main/docs/extension-privacy.md).
