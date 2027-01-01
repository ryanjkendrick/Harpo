# Harpo user manual

Harpo is your team's password manager. It keeps shared passwords in **groups**
that only the right people can open, remembers every password an account has
ever had, generates 2FA codes for shared accounts, and gives you a **personal
vault** for the passwords that are yours alone.

This manual is about using Harpo in the browser. Setting a Harpo site up (HTTPS,
Active Directory, single sign-on, replication) is covered in the
[README](../README.md), and restoring a backup in the [backup guide](backups.md). If you are the
person running the server, read those too.

## Contents

1. [The ideas in one minute](#the-ideas-in-one-minute)
2. [Signing in and out](#signing-in-and-out)
3. [The vault page](#the-vault-page)
4. [Adding and editing a password](#adding-and-editing-a-password)
5. [Revealing, copying and 2FA codes](#revealing-copying-and-2fa-codes)
6. [Details and notes](#details-and-notes)
7. [Password history](#password-history)
8. [Searching](#searching)
9. [Deleting and restoring](#deleting-and-restoring)
10. [Importing and exporting](#importing-and-exporting)
11. [Your personal vault](#your-personal-vault)
12. [Groups and members](#groups-and-members)
13. [Vault health](#vault-health)
14. [The browser extension](#the-browser-extension)
15. [The offline vault](#the-offline-vault)
16. [On a phone or tablet](#on-a-phone-or-tablet)
17. [Administration](#administration) (site administrators)
18. [Who can do what](#who-can-do-what)

## The ideas in one minute

- **Groups hold passwords.** A group has members, and only its members (plus the
  site administrators) can see what is in it. "Infrastructure", "Marketing" and
  "Finance" are typical groups.
- **Members have a role in each group.** *Viewers* can see and copy; *members*
  can also add and change passwords; *admins* additionally run the group and
  decide who is in it.
- **Site administrators** see every group and look after the Harpo site as a
  whole. Where people sign in with Active Directory or single sign-on, that
  usually decides who they are; otherwise other site administrators do, in Harpo.
- **Your personal vault** is for passwords only you should see. Nobody else can
  open it, site administrators included.
- **Nothing is forgotten by accident.** Every password an entry has ever had
  stays in its history, deleted passwords sit in a recycle bin until restored,
  and revealing, copying or deleting anything is written to an audit log the
  administrators can read. Only a deliberate **purge** by a group's admin
  erases a deleted password for good.

## Signing in and out

Open Harpo in your browser and sign in. How depends on how your organisation runs
Harpo; the sign-in page says so:

- **A button such as "Sign in with Contoso"** takes you to the page where you sign in
  for work anyway, and back. See [Single sign-on](#single-sign-on).

- **An account made in Harpo.** A site administrator gives you a link. It opens a
  page where you choose your password, works only once and expires after three
  days. The page also shows your username. To change the password later, click your
  name at the top right. If you have forgotten it, ask a site administrator for
  another link.
- **Your Active Directory account**: the short username you use at work (not your
  e-mail address) and your usual password. Harpo does not keep that password;
  when you change your Windows password, you use the new one here too.

![The sign-in page](manual/sign-in.png)

A few things to know:

- After several wrong passwords in a row, sign-in for that account pauses for a
  while. Wait a few minutes and try again.
- Your session ends after a period of inactivity set by your administrator
  (eight hours by default). When it ends, or when your account is
  disabled, any Harpo page you still have open sends you back to the sign-in
  page by itself.
- **One-time codes**, for those who sign in with a password, make it useless to anybody who finds it out:
  signing in then also takes the six digits an authenticator app on your phone
  shows. Click your name at the top right, then **Set up one-time codes**, scan
  the picture with the app and enter the code it shows, with your password. Harpo then shows ten
  **recovery codes**, once: print them or write them down, since each lets you in
  once if the phone is lost. If both are gone, ask a site administrator. Your
  organisation may require codes; Harpo then leads you through this when you sign
  in.
- **Sign out** is at the top right. It ends your session everywhere: another
  tab you left open is signed out too.

### Single sign-on

If the sign-in page has a button that names your organisation or its provider, use
that. You sign in there, with whatever it asks for, and come back to Harpo signed in. If
you are signed in there already, it may not ask for anything.

![The sign-in page with single sign-on and a password form](manual/sso-sign-in.png)

A password form below the button is for accounts made in Harpo or, if it says so,
for Active Directory passwords.

**The first time**, Harpo may have a question, because it does not know yet whether you
are somebody it knows:

![Have you used Harpo before?](manual/sso-first-time.png)

- **Have you used Harpo before?** If you have, give the username and password you had, and a
  one-time code if you used those. You keep your personal vault and your groups, under your old username.
  If you have not, choose *I am new here*. Take care with that: if you did use Harpo before,
  you would find an empty vault, and a site administrator has to link you to your old
  username.
- **Who are you in Active Directory?** Give your Active Directory username and password. Without such a password,
  because you use a smart card for example, ask a site administrator to link you.

You are asked only once. From then on the button is your way in, and your old password no
longer opens Harpo.

- **Changing your password, and one-time codes**, are matters for the provider, not for Harpo. Your
  account page says how you sign in.
- **If your name changes** there, your username in Harpo stays as it is.
- **If it says that somebody already has your username**, or that your account is not one of those that may use Harpo, ask
  a site administrator.
- **Signing out** of Harpo does not sign you out of the provider. On a computer that others
  use too, follow *Sign out there as well* on the page you come to or, if there is no such link,
  sign out at the provider.
- **A notice that somebody linked your username** to single sign-on means that a site
  administrator said that the username is yours. If you did not ask for that, find
  out why. It goes away once you have said on your account page that you have read it.

## The vault page

Vault is the first thing you see after signing in. The top panel lists your
vaults; the lower panel shows the passwords in the one you have selected.

![The vault page with a group selected](manual/vault.png)

**Personal** is your personal vault, marked *only you*. **Groups** lists the
groups you belong to, each with its password count and a badge for your role:
*admin* if you administer it, *site admin* if you see it only because you are
a site administrator, no badge if you are an ordinary member. **Manage** takes
you to the Groups page.

Select a vault and its passwords appear as a table, one row per entry:

| Column | What it shows |
| --- | --- |
| **Name** | The entry's icon and name. A small note icon means the entry has notes. |
| **Username** | The account the password belongs to, with a copy button. |
| **URL** | Where the account is used. Web addresses are links that open in a new tab. |
| **Password** | Hidden by default. Reveal, hide and copy buttons, and a **2FA** chip when the entry has a 2FA secret. |
| **Last updated** | Who last changed the password and how long ago. Hover for the exact time. |
| Actions | Edit, details and notes, password history, delete. Viewers see only details and history. |

A vault with more than 50 passwords shows them 50 at a time. **First**,
**Previous**, **Next** and **Last** under the table move between pages, and the
count between them says which passwords you are looking at. The page is part
of the address, so reloading keeps it and the browser's Back button returns to
the page before. Searching always covers the whole vault and starts again at
the first match.

![The pager under a long vault](manual/vault-pager.png)

The toolbar above the table has the search box and, if you may add passwords
here, the **Import…** and **New password** buttons; group admins also see
**Export…** (see [Importing and exporting](#importing-and-exporting)). If you
are a viewer, the buttons are replaced by a *viewer* badge and the edit and
delete buttons are not shown.

![The same group as a viewer sees it](manual/viewer.png)

## Adding and editing a password

Click **New password** in a vault you can write to.

![The New password dialog](manual/new-password.png)

- **Name** is the only required field besides the password. Use the name
  people will search for ("Core router", not "cisco-01-mgmt").
- **Icon** picks the emoji or image shown in the list. Choose a preset, type
  any emoji, pick one of the images your organisation has uploaded, or upload
  a new image (up to 64 KB), which then becomes available to everyone. When
  the URL you type matches an uploaded image's host, that icon is chosen for
  you.
- **URL** and **Username** are optional but make the entry findable and let the
  details view link straight to the site.
- **Password**: type one, or click **Generate** for a random 20-character
  password. The sliders button opens the generator options: length from 8 to
  64, which character classes to use, and whether to avoid characters that
  look alike (0/O, 1/l). A badge under the field rates the password from
  *very weak* to *strong* as you type.
- **2FA secret** is optional. Paste the base32 secret or the whole
  `otpauth://` link from the service's "can't scan the QR code?" option, and
  the entry will show 2FA codes (see below).
- **Notes** are for anything that does not fit elsewhere: recovery codes,
  which port the console is on, who owns the contract. Notes are encrypted like
  passwords and are only shown on request, in the details view.

Click **Create**. The dialog checks what it can before saving and points at the
field that needs attention. **Escape** or **Cancel** closes it without saving.

**Editing** uses the same dialog, from the pencil button on the row. The
password field starts empty: leave it empty to keep the current password, or
enter a new one to change it (the old one goes into the history). If the
entry has a 2FA secret, leave the 2FA field empty to keep it, paste a new
secret to replace it, or tick **Remove 2FA**.

If somebody else changes the entry while you have the dialog open, both changes are
kept as long as you changed different fields. If you both changed the same one,
nothing is saved at first: the dialog shows what the field holds now, and you decide
whether to save yours over it.

## Revealing, copying and 2FA codes

Passwords are shown as dots until you ask for them.

- The **eye** button reveals the password in place; the crossed eye hides it
  again.
- The **copy** button puts the password on your clipboard without showing it. A
  short message confirms the copy. The copy buttons next to usernames work the
  same way.
- Entries with a 2FA secret show a **2FA** chip. Click it and the current
  code appears with a countdown ring showing how long it stays valid,
  a copy button, and a hide button. The code refreshes itself at each rollover
  and disappears on its own after two minutes.

To sign in to a website, the [browser extension](#the-browser-extension) is quicker, and safer than copying:
it checks that you are on the right one.

Each reveal and copy of a password or 2FA code is recorded in the audit log
with your name. That is not a reason to avoid them, it is the point: shared
passwords are shared, and the team can see who used what.

## Details and notes

The **i** button on a row opens a read-only view of the entry: the full URL as
a link, the username with a copy button, who last changed the password and
exactly when, whether 2FA is configured, and the notes with a **Copy notes**
button. The password itself is not shown here; use the row's reveal button, so
every reveal is still recorded.

![The details dialog with notes](manual/details.png)

Everyone who can see the entry can open its details, viewers included. This is
where recovery codes belong: in the notes, visible when you need them, not in
a chat message.

## Password history

The **clock** button on a row shows every password the entry has ever had,
newest first, with who set it and when. Each old value can be revealed or
copied like a current one (and is recorded the same way). Nothing is ever
removed from the history.

![Password history](manual/history.png)

This is how you recover from a change that should not have happened, and how
you answer "what was the password before Tuesday?" without asking around.

## Searching

Type in the search box above the table and the list narrows to entries whose
name, URL or username contains what you typed. Once you have typed two or more
characters, Harpo also looks through your **other** vaults and lists any
matches under **Also in other vaults**, each with the vault it lives in.
Clicking the vault name opens that vault with the same search applied.

![Searching one group, with a match found in another](manual/search.png)

Search results from other vaults never show passwords or notes, only the
name, username and site, so you still go to the vault to reveal a password.

## Deleting and restoring

The **bin** button on a row deletes the entry after a confirmation. Deleting
hides the entry everywhere; it does not destroy it. Below the table,
**Recently deleted** lists what has been deleted from this vault, by whom and
when, with a **Restore** button that brings the entry back, history and all.
Nothing is purged automatically, and the recycle bin is shown only to people
who can edit the vault.

![The recycle bin at the bottom of a vault](manual/trash.png)

Deleting a whole group works the same way, from the group's page (see below);
a site administrator can restore it from the Administration page.

### Purging: erasing for good

Sometimes a deleted password must not stay restorable: a secret pasted into
the wrong vault, or test data. **Purge…** on a row of *Recently deleted*
erases that entry for good, and **Empty recycle bin…** above the list does the
same to every deleted entry of the vault at once. Both ask first, and the
confirmation says plainly what happens:

- the entry's whole password history, its notes and its 2FA secret, and its
  name, URL, username and icon, are erased;
- it disappears from every site, and can never be restored — not by you, not
  by an administrator;
- each site also rewrites its database file, so the erased values are not
  left behind in the file itself. A large recycle bin takes a few seconds; a
  spinner shows while it runs.

Only the group's **admins** (and site administrators) see these buttons; in
your personal vault, you do. Members and viewers can delete and restore, but
not purge. Only what is already in the recycle bin can be purged: delete an
entry first.

The audit log records each purge (`entry.purge`, or `bin.empty` with the
number of entries), and the audit log itself is never purged: an earlier
event that named the entry — its deletion, say — still names it. In your
personal vault, as always, no event names your entries.

Backups of the site made before the purge still contain what was erased, until Harpo
deletes them: usually after four weeks. The confirmation names the date. After a restore on the server,
older files can stay there longer; whoever runs it finds them in the [backup guide](backups.md#what-to-know-about-safety). A purge doesn't
reach other copies either: a file someone exported, a copy of the backups kept somewhere else, or
an offline copy on a device that has not refreshed since the entry was deleted.
If a secret must not be usable any more, change it where it is used.

## Importing and exporting

### Bringing passwords in from another manager

If your team's passwords live in Bitwarden, 1Password, KeePass, LastPass or a
browser today, export them from there as a **CSV file**, open the Harpo vault
they belong in, and click **Import…**. Anyone who can add passwords to the
vault can import into it.

![The import dialog, before anything is imported](manual/import.png)

Choose the file and Harpo shows what it found before anything is created:

- **One drop-down per column** says what that column becomes: name,
  username, password, URL, notes, 2FA secret, or *Ignore*. Exports from the
  managers above are recognised by their column names, so usually there is
  nothing to change. A name and a password column are required.
- **The first few rows** are shown so you can check the columns line up.
  Passwords and 2FA secrets are shown as dots.
- **Folders are not used.** Other managers' folder or group columns are
  shown but ignored: everything goes into the vault you have open. Import
  each folder into its own group if you want them apart.
- **Skip rows whose name and username are already in this vault, or appear earlier in
  the file** is on by
  default, so importing the same file twice does not give you every entry
  twice. Untick it to create them anyway. This also holds across sites: if
  the same file is imported on two Harpo sites while they can't reach each
  other, the entries become one set when the sites reconnect.

Click **Import** and a summary says how many entries were created, how many
were skipped because the vault already had them, and which rows could not be
imported and why: a row with no name or no password (a secure note, say), or
a 2FA secret that is not one. The row number is the line in the file, so you
can find it. Imported passwords are ordinary entries from then on, with you as
the person who set them.

The file you imported from holds those passwords in plain text. Delete it once
you are done, and empty your computer's recycle bin.

### Taking a copy out

Group admins and site administrators can download a whole group as a file
with **Export…**, and you can download your own personal vault the same way
(nobody else can, site administrators included). Members and viewers cannot; they reveal
passwords one at a time.

![The export dialog](manual/export.png)

Choose a format:

- **CSV** is what other password managers import (it uses Bitwarden's column
  names). It holds each entry's name, URL, username, password, notes and 2FA
  secret. Values that a spreadsheet would treat as a formula, such as a
  password starting with `-` or `=`, are written with an apostrophe in front
  so opening the file in Excel cannot run anything. Harpo recognises its own
  file when you import it back and removes the apostrophe again, so nothing
  changes on a round trip; files from other managers are imported exactly as
  they are. Other managers may keep the apostrophe.
- **JSON** is Harpo's own format, with icons too. Use it to move entries into
  another Harpo vault or site.

Only the current passwords are exported, not their history. Take the dialog's
warning seriously: **the file is not encrypted**, and anyone who gets hold of
it can read every password in it. Every export is recorded in the audit log
under your name. Use the file for what you needed it for, then delete it.
Your administrator can turn exporting off for the whole site, in which case
the button is not there. Where it is switched on, site administrators can
also export every group at once (see [Administration](#export)).

## Your personal vault

The first time you open the vault page, Harpo creates your **personal vault**
and lists it above your groups with an *only you* badge. It behaves like any
other vault: add passwords, keep 2FA secrets, see history, use the recycle
bin, include it in your offline copy.

![A personal vault](manual/personal-vault.png)

What makes it personal:

- **Only you can open it.** Not your colleagues, not the group admins, not the
  site administrators. It has no members to add and no settings to change.
- **The audit log keeps the names to you.** When you reveal or copy something
  here, the log records that you did, but describes the entry only as "an
  entry in a personal vault".
- **It follows you to every site.** If your organisation runs Harpo in more
  than one location, you have the same personal vault everywhere.

Personal does not mean work passwords should not go there. It is the right
place for the account only you use at work. Be aware, though, that **when
someone leaves, a site administrator can take their personal vault over** so
that company accounts kept in it are not lost. The vault then becomes an
ordinary group with that administrator in it, the takeover is written to the
audit log, and the former owner stays a member, so if this ever happened to you
while you still worked there, you would see it in your vault list. (The people
who run the server could in principle read any vault from the database; a
personal vault is private from colleagues and administrators in Harpo, not
from the server's operators.)

## Groups and members

**Groups** in the sidebar lists the groups you belong to, with member and
password counts and your role.

![The Groups page](manual/groups.png)

**New group** asks for a name and an optional description. You become the new
group's admin, and you are its only member until you add people. Anyone can
create a group.

Click a group to open its page. What you see depends on your role: a member or
viewer sees the member list; a group admin sees the settings, the member list
with controls, and the danger zone. **Open in vault** jumps to the group's
passwords.

![A group's page as its admin sees it](manual/group-detail.png)

### Members and roles

The **Members** table lists everyone in the group, their role and who added
them. Group admins can change a member's role with the drop-down or remove a
member with the bin button.

In a group with more than 25 members the table shows 25 at a time, with
**First**, **Previous**, **Next** and **Last** under it. Above the table, the
chips show only the **Admins**, **Members** or **Viewers**, each with its count,
and the box finds people by username or display name. Someone you have just added is
shown straight away, on whichever page they fall.

| Role | Can |
| --- | --- |
| **Viewer** | See, reveal and copy passwords and 2FA codes, read details and notes, see history. Change nothing. |
| **Member** | Everything a viewer can, plus add, edit, delete and restore passwords. |
| **Admin** | Everything a member can, plus purge deleted passwords, rename the group, manage members, and delete the group. |

To add someone, type their **username** (the account name they sign in with).
As you type, Harpo offers matching accounts; pick one and the display name is
filled in. Choose a role and click **Add member**. Harpo refuses a name that has
no account or a disabled one, so a typo cannot quietly give access to nobody or
to the wrong person. Someone without an account in Harpo or the directory needs
one first: ask a site administrator.

![Suggestions while adding a member](manual/member-suggestions.png)

If your organisation uses Active Directory and it cannot be asked at that moment
(your site may not have a directory service account configured, or the directory
may be down), the form says so, the name is stored exactly as typed, and the member is shown with an
*unverified* badge until someone checks it. The person can still sign in and
use the group as long as the name matches their account.

A group must keep at least one admin. Should a group end up without one (this
can happen when two sites change roles while they are out of contact), the
members keep their access and a site administrator can appoint a new admin.

### Renaming and deleting a group

Group admins change the name and description under **Group settings** and
click **Save**. **Delete this group** in the danger zone hides the group and
all its passwords from everyone. Like a deleted password, a deleted group is
not destroyed: the Administration page lists deleted groups with a **Restore**
button, and with **Purge…** for a site administrator who must erase it for
good.

## Vault health

**Vault health** in the sidebar grades the passwords you are responsible for:
group admins see the groups they administer, site administrators see
everything, and nobody sees anyone else's personal vault.

![The vault health report](manual/health.png)

- **Weak** lists passwords that score *very weak* or *weak*: too short, too
  predictable, or on the list of passwords everybody tries first.
- **Reused** groups entries that share one password. A breach of any of them
  exposes all of them. Harpo finds these without decrypting anything, by
  comparing fingerprints. If a password is also used by an entry in a group
  outside your scope, you see "+1 outside your groups" rather than its name.
- **Stale** lists passwords unchanged for longer than your organisation's
  limit (a year by default).

Every entry name is a link that opens the vault with that entry filtered, so
fixing a finding is a click and an edit away. **Refresh** recalculates the
report.

### Passwords to rotate

Someone who leaves a group can no longer open its passwords, but may remember
or have kept the ones they used. **Passwords to rotate**, at the bottom of the
page, lists those that are still in use. Pick a person, or follow the link the
group page shows after you remove a member.

![The passwords a former member still knows](manual/rotate.png)

- **How they know it:** they set it, saw it (revealed or copied it, or filled it in with the
  browser extension), exported it, or had it in an offline copy. *Same password as …* means the entry shares
  its password with one they know.
- **2FA too:** they also have the entry's 2FA secret, from an export, an offline
  copy or because they set it. Set up 2FA again as well as changing the password.
- **Lost access** shows groups the person is not in now. **Everything** adds the
  groups they are still in, for someone who is about to leave.
- **Could have seen** lists passwords that were in use while they were a member
  but that they are not recorded as opening.

Change a password in its account *and* in Harpo, and it leaves the list: work
through it until it is empty.

The list is only as complete as the audit log, which is why it says how far back
the log goes. Harpo does not record who reads notes, so recovery codes kept there
cannot be listed, and site administrators can open every group. If in doubt,
rotate.

## The browser extension

Harpo's extension for Chrome, Edge and Firefox fills in usernames, passwords and one-time codes on
the websites they belong to, so that you don't have to copy and paste them. It is also safer: it
offers a password only on the website that it was saved for, and nothing on a fake one at another
address.

The extension isn't in the browsers' stores yet. If your organisation already lets people try it,
ask your administrator how to install it. Administrators can also switch it off.

**Connecting it.** After installing it, its settings open. Type the address of your Harpo, as you
open it in the browser, and choose **Connect**. A window with Harpo opens. Sign in there as always,
unless you are signed in already, and choose **Connect**.

<img src="manual/extension-settings.png" alt="The settings of the extension, before connecting" width="560">

**Filling in a password.** Go to the website's sign-in page and click Harpo's icon in the toolbar,
or press Alt+Shift+H (on a Mac, Option+Shift+H). If you don't see the icon, look in the browser's
menu for extensions and pin it there. A small window lists the entries that were saved for this
website:

<img src="manual/extension-window.png" alt="The extension's window at a website with one entry" width="360">

- **Fill** puts the username and password into the page. Then press the website's own button to sign
  in: the extension never does that for you. Where you choose a **new** password, don't use it: it
  can't always tell, and would put in the saved one. If the website asks for the username first and
  for the password on the next page, open the window and click **Fill** on both.
- **Fill code** puts in the one-time code, if the entry has one.
- **Copy username**, **Copy password** and **Copy code** are for when filling in doesn't work. The
  extension doesn't clear the clipboard: a copied password stays there until you copy something
  else, and longer if your computer keeps a history of the clipboard.
- The **name** of the entry opens its vault in Harpo, for example to read its notes or change it.

**When it asks first.** If an entry was saved for `example.com` and you are at `login.example.com`,
the extension shows both and asks. Choose **Fill in here** only if both belong to the same website.
It also asks on websites without encryption (`http`), where somebody on the network could read what
you send. It doesn't ask for devices with a private address, such as your router at home. Don't fill
in their passwords on somebody else's network.

<img src="manual/extension-similar.png" alt="The question at a similar address" width="360">

**Searching.** The box at the bottom finds entries in all your vaults, by name, address or username.
You can only copy those, for example for a program that isn't a website. **Be careful if a website's
own entry is missing**: look at the address of the page before you paste a password into it. It may
not be the website you think it is.

Good to know:

- It does nothing until you click its icon or press the shortcut, and doesn't see the pages you
  visit before that.
- It stays connected as long as you are signed in to Harpo, no longer than the browser is open, and
  for a week at most. Usually that means connecting it once a day, which is quick if you are signed
  in to Harpo already. Changing your password, signing in to Harpo again or an update of the
  extension disconnects it as well.
- **Lock your computer** when you leave it. While the extension is connected, whoever uses your
  browser can use it.
- It finds your personal vault and the groups you are a member of. Site administrators don't find
  every group they can see on Harpo's pages.
- The passwords and codes you fill in or copy are in the audit log, and at which website you filled
  them in, also in a private window. For your personal vault, the log names neither the entry nor
  the website.
- You can't add or change anything with it. When you have a new password, save it in Harpo as
  before, with the website's address: without one, the extension can't offer it there.
- To disconnect it, click your name at the top right in Harpo, or open the extension's settings.
  **Use another Harpo** there also forgets the address.

If an entry isn't offered, compare the address in it with that of the page. For a device on your
network, such as a router, it often has to begin with `http://`. An entry for `www.example.com`
isn't offered at `login.example.com`, but one for `example.com` is. The
[guide](browser-extension.md#which-entries-it-offers-where) has a table of what matches what, and
[what to do](browser-extension.md#when-something-doesnt-work) when something doesn't work. What the
extension sends and keeps is in its [privacy statement](extension-privacy.md).

## The offline vault

If your administrator has enabled it, **Offline vault** in the sidebar lets
you keep an encrypted, **read-only** copy of the passwords you can see on the
device you are using, so you can still get to them when the Harpo server is
unreachable (an outage, a train, the server room whose door code is in
Harpo).

![Setting up the offline vault](manual/offline-setup.png)

**Setting it up.** Choose an **offline passphrase** of at least ten characters.
It protects the copy on this device and is separate from your sign-in
password; Harpo cannot recover it for you, so if you forget it, wipe the copy
and set it up again. Click **Enable & sync now** and the device downloads your
entries, encrypts them with your passphrase, and shows them.

![The offline vault, unlocked](manual/offline-vault.png)

**Using it.** Open the same page (or the app, if you installed Harpo, see
below) and enter your passphrase. You get your entries grouped by vault, with
search, reveal and copy, and 2FA codes generated on the device. You cannot add
or change anything offline; changes are made online, in the normal vault.

The offline list also shows 50 passwords at a time, with the same buttons
under it; search covers everything, and locking starts again at the first page.

Good to know:

- The copy covers the groups you are an explicit member of and your personal
  vault. Site administrators do not get a copy of every group they can see.
- **Refresh from server** updates the copy whenever you are online. A copy
  that has not been refreshed for a while (seven days by default) stops
  unlocking until you sync again.
- The vault **locks itself** after ten minutes without activity; **Lock** does
  it at once.
- **Wipe offline data** deletes the copy from the device. Do this on a shared or borrowed
  computer when you are done, and before handing a device in.
- The copy belongs to your account. If a colleague signs in to Harpo in the
  same browser, their refresh is refused rather than mixing their passwords
  into your copy; wipe it to set up one for them.
- If your administrator turns offline access off, the device deletes its copy
  the next time it talks to the server.
- Taking a copy is recorded in the audit log, like a reveal.

**Installing Harpo as an app.** Harpo is a web app you can install: look for
"Install app" in your browser's address bar or menu, or "Add to Home Screen"
on a phone. The installed app opens in its own window and, when the server is
unreachable, lands on the offline vault.

## On a phone or tablet

Every page works on a small screen. The entry table becomes a list of cards
with the same buttons, dialogs fill the screen, and the details view is the
easiest way to read notes on a phone.

<img src="manual/mobile-details.png" alt="The details dialog on a phone" width="390">

## Administration

Site administrators have one more page, **Administration**. The chips under
the title jump to its sections.

![The Administration page](manual/admin.png)

**This site** shows the site's name, how many groups and passwords it holds,
whether the database file is encrypted, and whether offline copies are allowed
and for how long. "Not encrypted" refers to the file as a whole: passwords, 2FA
secrets and notes are always encrypted, but the rest, such as entry and group
names, URLs, usernames, membership and the audit log, can be read by anyone who
gets a copy of it. If the master key is being rotated, a
notice says so.

**Cross-site replication** appears when your organisation runs Harpo in more
than one location. It lists the other sites, when each was last reached, and
a *healthy*, *waiting* or *error* badge; hover an error for the reason. A
*drift* warning means the sites' clocks disagree by more than 30 seconds,
which matters because the newest change wins when two sites edit the same
thing.

### Accounts

Shown where Harpo keeps accounts of its own. People from Active Directory are not
listed here.

![The accounts kept in Harpo](manual/admin-accounts.png)

- **Add an account…** asks for a username, which cannot be changed later, and a name,
  and gives you a link. Send it to that person yourself, some way that only they can
  read: whoever opens it chooses the password. It works once, on this site, for
  three days, and is shown only once. **New link…** makes another and cancels it.
- **Reset password…** gives such a link to someone who has forgotten theirs, valid for
  one day. They are told that you made it.
- **Make admin…** and **Remove as admin…** decide who is a site administrator. Somebody
  who can sign in always has to remain one.
- **Disable…** is for someone who leaves. It signs them out everywhere at once, and
  their groups and vault stay as they are. See also
  [Passwords to rotate](#passwords-to-rotate).
- **Remove…** appears once an account is disabled. It is meant for typing errors: groups
  and the personal vault belong to the username, so the next person to get that name
  would get those too. Harpo shows what there is before it goes ahead.

Your own row says *you* and leads to your account page, where you change your password.
Another site administrator has to do the rest, such as disabling your account.

If two accounts have the same name, made on two sites before those had synced, neither
can sign in until you remove one. Ask both people first.

### Single sign-on

Shown where people sign in through a provider, or do at another of your sites. It lists
everybody who has signed in that way, and which username is theirs in Harpo.

![Single sign-on on the Administration page](manual/admin-sso.png)

- **Refused** lists people who signed in with the provider in the last 14 days but got no username
  here, mostly because somebody already has it. With Active Directory it is called **Not linked yet**
  and has everybody who has not said yet who they are there.
- **Link to…** says which username in Harpo is a person's, such as the one they had before.
  Harpo first shows what goes with it: a personal vault, for example, which that person can read from then on.
  Only go on if you are sure that it is the same person. It is audited, and whoever signs in
  with the username is told that you did it.
- **Remove…** is for a link that was a mistake. It signs the person out, and they cannot sign in with
  that username again until you choose **It is theirs…** or, where Active Directory is used too,
  they give the password of that name there.
- **Not settled** marks a username that may belong to two people, which can happen when two sites
  had not synced. Nobody can use it until you have asked them and chosen **It is theirs…** for one
  of them.
- **Free the username…**, with Active Directory only, is for a username that has gone to another person
  there. Until you choose it, that person does not get what is stored under the name; after it, they do.

When someone leaves, disable them where they sign in, or in Active Directory if that is used too. Their session
in Harpo ends within minutes. With Google it can last for hours: choose **Remove…** as well. See also
[Passwords to rotate](#passwords-to-rotate).

You cannot remove your own link; another site administrator has to.

### One-time codes

Who has set up one-time codes for signing in, with a password of either kind, and how
many recovery codes they have left. **Remove…** is for someone who has lost both their
phone and their recovery codes. Make sure it is really that person who asks: afterwards
their password alone is enough. They are told that you did it. You cannot remove your
own here; use your account page.

### Backups

![Backups on the Administration page](manual/admin-backups.png)

Harpo makes a backup of the whole site every night, and before an upgrade that changes the database. It checks
each one by decrypting every password in it. The section shows when the last one was made, when the
next one is due and which ones there are. Old ones are deleted by themselves.

- **Back up now** makes one at once, for example before a big clean-up. It goes on if you leave the page, and
  is recorded in the audit log as `backup.make`.
- **A red message**, here and at the top of the page, means that the last backup failed, and says why. It goes
  away by itself once a backup has worked again. Tell whoever runs the server: until then
  there is no new backup.
- **A yellow one** is about something to know, such as passwords in the backup that can't be decrypted.
- **The note about the same disk** means that the backups would be lost together with the server. Whoever runs it can
  send them somewhere else.

Only the master key opens a backup, and Harpo can't show it to you. Make sure that somebody has a copy
that isn't on the server.

Backups are restored on the server, not in the browser. How that works is in the
[backup guide](backups.md). To get back a single password that somebody deleted, you don't need one: see
[Deleting and restoring](#deleting-and-restoring).

### Audit log

![The audit log](manual/admin-audit.png)

The audit log records who revealed, copied or deleted what, when, from which
site and address, with sign-ins, membership changes, 2FA events, offline syncs
and report views alongside. Events from every site are shown together,
newest first.

- The chips narrow the list to **Reveals** (passwords and 2FA codes shown,
  copied or filled in with the browser extension, vaults or all groups exported), **Changes** (membership, icons, takeovers,
  imports, the browser extension connected or disconnected), **Deletions**, **Sign-ins** (sign-ins and sign-outs, refused and
  blocked attempts, and sessions Harpo ended because an account was disabled, its
  role changed or it could not be re-checked in time), or **Background** (offline syncs and report views). In the
  full list, background events and ordinary sign-ins and sign-outs are dimmed.
- A refused sign-in shows the account only if Harpo knows it. Otherwise it says
  "(unknown account)", because what was typed might have been a password. The
  name is only what was typed: anyone can try to sign in as someone else. If it was
  typed with an unexpected domain, the event says which account it matches. A dash
  means the event belongs to an address rather than to one account.
- The filter box matches on the person, the action, the target, the detail or
  the address, across the whole log, not only the events on screen.
- The log is shown 50 events at a time. **First**, **Previous**, **Next** and
  **Last** under it move between pages, and the count between them says how
  many events match.
- A run of the same person doing the same thing to the same object from the same
  address is folded into one row with a count (×2, ×3) so routine use does not bury the event
  you are looking for; hover the time to see the span. A run is folded within
  the page shown.

Password *changes* are not audit events; each entry's history already records
them permanently. Events in personal vaults name the person and the action but
describe the entry only as "an entry in a personal vault".

### Icon catalogue

Images that people have uploaded for entry icons. You can rename an icon, set
the **matched URLs** (hostnames whose entries pick the icon up automatically),
or delete it; entries that use a deleted icon show the default icon instead. You
can also add icons here directly, and import any images the server operator
has placed in the site's icon folder with **Import now**. A long catalogue is
shown 25 icons at a time, and the box above the table finds icons by name or
matched URL.

### Groups

- **Groups without an admin** lists groups that only site administrators can manage now, with a
  link to appoint one.
- **Deleted groups** lists groups that have been deleted, with **Restore**.
  Restoring a group brings back its passwords, except those that had been
  deleted individually before. **Purge…** beside it erases the group for good
  after a confirmation: every password in it (deleted or not) as described in
  [Purging](#purging-erasing-for-good), and the group's name and description.
  A purged group disappears from every site, is no longer listed, and cannot
  be restored. It is recorded as `group.purge`, with the number of entries.
- **All groups** lists every group on the site with its creator and counts,
  20 at a time, and a box to find one by name, description or creator.
  Personal vaults are not listed; they are not groups.

### Personal vaults

![The personal vaults table](manual/admin-personal-vaults.png)

Everyone who has opened Harpo has a personal vault, listed here by owner with
the number of passwords in it, 25 at a time. The box above the table finds
someone by username or display name. You cannot see inside them. Your own is marked
*you* and cannot be taken over: that would only show your private passwords to
every other site administrator. What you can do,
when someone leaves and company accounts may be in their vault, is **take it
over**.

![Taking over a personal vault](manual/takeover.png)

Give the resulting group a name and confirm. The vault becomes an ordinary
group with you as an admin and the former owner as a member, the takeover is
written to the audit log, and the person gets a fresh, empty personal vault
on their next visit. This cannot be undone, and if the person still has access
they will see it happen. Use it for departures, not curiosity.

### Export

**Export all groups…** downloads every shared group on the site in one go, as
a zip archive — for a move to another system, or a copy kept somewhere safe
offline. It is off unless the server operator has turned it on
(`Harpo__Export__AllGroupsEnabled`); until then this section says so, and
there is no button.

The dialog says how many groups and passwords the archive will hold and lets
you choose CSV or JSON. Inside the archive is one file per group, the same
file that group's own **Export…** gives, so any of them can be imported back
into a Harpo vault as it is, and a `README.txt` that says what the archive is,
when you made it, from which site, and which group is in which file. A group
with no passwords is there as an empty file; deleted groups and deleted
passwords are not. **Personal vaults are not included** — nobody's, yours
included; export yours from your own vault.

Treat the archive like the master key: **it is not encrypted**, and anyone
who gets hold of it can read every shared password on the site. The download
is recorded in the audit log under your name (as `site.export`, with the
numbers of groups and passwords but no names), and you can make one a
minute. Delete the archive and everything you extracted from it as soon as
you have used it.

## Who can do what

| | Viewer | Member | Group admin | Site admin |
| --- | --- | --- | --- | --- |
| See, reveal and copy passwords and 2FA codes | ✓ | ✓ | ✓ | ✓ (all groups) |
| Read details and notes, see history | ✓ | ✓ | ✓ | ✓ |
| Add, edit, delete and restore passwords | | ✓ | ✓ | ✓ |
| Purge deleted passwords, empty the recycle bin | | | ✓ | ✓ (not personal vaults) |
| Import passwords from a file | | ✓ | ✓ | ✓ |
| Export the whole vault to a file | | | ✓ | ✓ (not personal vaults) |
| Export every group on the site as one archive (when switched on) | | | | ✓ (never personal vaults) |
| Rename the group, manage members, delete the group | | | ✓ | ✓ |
| Create a new group | ✓ | ✓ | ✓ | ✓ |
| Vault health report | | | own groups | whole vault |
| Offline copy | own groups | own groups | own groups | own groups |
| Fill in and copy with the browser extension | own groups | own groups | own groups | own groups |
| Open someone else's personal vault | | | | |
| Accounts, single sign-on, others' one-time codes, audit log, icon catalogue, backups, restore or purge deleted groups, take over a personal vault | | | | ✓ |

Roles are per group: the same person can be an admin of one group and a viewer
of another. In your personal vault you can do everything in the first six rows,
importing, exporting and purging included. Who is a site administrator is decided under
*Administration → Accounts*, by membership of a group in Active Directory, or by a role or group at
the provider or a list on the server with single sign-on.

---

*The screenshots in this manual come from a throwaway demonstration site with
made-up accounts and passwords. They are regenerated with
`tests/e2e/manual-screenshots.js`, except the one of the accounts, which
`tests/e2e/accounts.e2e.js` takes, those of single sign-on, from `tests/e2e/single-sign-on.e2e.js`, and those of the
browser extension, from `tests/e2e/extension-screenshots.js`.*
