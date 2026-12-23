# Design: local accounts and one-time codes (0.10.0)

Status: agreed 2026-12-22, written against 0.9.0. Built in the order below, for 0.10.0.
The wider plan is in [auth-methods-plan.md](auth-methods-plan.md).

**Goal:** someone with no directory can install Harpo, create real accounts, and keep
using it. Sites on Active Directory (AD) see no change unless they turn something on.

## In short

- A new install prints a **setup code** in its log. That code creates the first site admin.
- Site admins add people and hand them a **one-time link** to choose their own password.
- A **one-time code** from a phone can be added to any account, local or AD.
- Accounts replicate, so one account works at every site.
- The three choices behind it are under **Decisions**, at the end.

## Turning it on

| `Auth__Mode` | Who can sign in |
| --- | --- |
| `Local` | Local accounts |
| `Ldap` | AD accounts, plus local ones if `Auth__LocalAccounts` is `true` (off by default) |
| `Development` | The listed demo users, as today |
| not set | `Ldap` if `Auth__Ldap__Server` is set, otherwise `Local` |

Today a site with neither setting refuses to start, so the last row changes nobody's
running site. An unknown value will stop Harpo at startup; today it silently means `Ldap`.

AD with `Auth__LocalAccounts=true` is for an emergency admin account that works while
the domain controller is down, or for a contractor who isn't in AD.

## First start

1. With no accounts, Harpo logs a random setup code. Every page leads to **Set up Harpo**.
2. The operator enters the code, a username, a display name and a password.
3. That creates a site admin, signs them in and closes the setup page for good.

The code changes at every start, and wrong attempts count towards the sign-in limits, per
address: nobody can block setup for everyone else.
Without it, whoever reached a new server first would own it.

**A site with replication peers** waits before offering setup, or a second site would
get its own unrelated admin. It must first have pulled from a peer and found no accounts.
If a peer already has accounts, they arrive and setup never opens. A peer older than 0.10
doesn't count, because it can't say whether there are any.

**Locked out:** starting once with `Auth__RecoverAdmin=<username>` logs a code that lets
the holder set a new password for that account and makes it an enabled site admin. This is
audited. Harpo warns at each start until the setting is removed. If two accounts share that
name, the older one is kept: both are blocked, and there may be nobody else left to choose.

## Accounts

**Usernames** are lower-case letters, digits, `.`, `-` and `_`. They can't be changed,
because memberships, history and the audit log all store them. There is no `@`: with AD
switched on, `sam@corp.example.com` already means an AD account.

**One name, one person.**
- With AD on, a local account can't take a name the directory has. If AD can't be asked,
  it can't take a name Harpo already knows.
- A name with a local account is never tried against AD.
- Taking a name that already has a vault or memberships (moving off AD, for example) is
  allowed only in `Local` mode, the first site admin's own included. It shows what the person will get, and is audited.

**Two sites create the same name before they sync.** These could be two different people,
so neither may win by being newer. Both accounts are blocked until a site admin removes
one. Each account has a random id, so both rows survive and the clash is always visible.

**Sites that use only a directory** still receive the accounts of the sites they sync
with. Someone from the directory with the same username is refused there, or they would open
the other person's vault. The Administration page lists those accounts and who was refused.

If it is the same person, the username is handed over by removing the account (below). A
site that moves from `Local` to `Ldap` is in the same position with its own accounts, so
it does this with `Auth__LocalAccounts=true` for a while: each admin signs in with their
Harpo password and removes the accounts, their own last. Harpo warns at the start while a
site with only a directory has such names.

**Disabling, not deleting.** A deleted name could be given to someone new, who would
inherit the old person's passwords. So removing an account shows what stays with the name
(a personal vault, memberships, even of a deleted group that could be restored) and has to
be confirmed; the audit log says what stayed. It has to be disabled first, except beside a
directory, where an admin may have to hand over their own name. Adding that name again
shows the same things and has to be confirmed too. Removing is for typing errors, and for
the clash above.

**Site admin** becomes a switch on the account. The last enabled one can't be switched
off or disabled. One who hasn't chosen a password yet doesn't count. With AD on this rule
doesn't apply, because the directory has site admins of its own.

## Passwords

- **Length:** at least 15 characters by default, with a setting that goes down to 8. No symbol rules.
  The commonest passwords and patterns are refused (well-known words, years, keyboard runs,
  repeats, the username), but there is no list of leaked passwords. These follow NIST SP
  800-63B-4, except that it asks for such a list.
- **Hashing:** ASP.NET Core's own hasher, already in the image, at 220,000 rounds (OWASP's
  figure for this algorithm). I measured about 80 ms per sign-in on an Apple laptop; a
  small server will be slower. An unknown username costs the same time, so it can't be
  told apart.
- **Storage:** the hash is also encrypted with the master key. A stolen database without
  that key gives an attacker nothing to guess against.
- **Changing it** needs the current password and ends the person's other sessions.

## One-time links

Used for new accounts (valid 3 days) and forgotten passwords (valid 1 day).

- Harpo sends no email. The admin copies the link and passes it on themselves.
- It works once, and only on the site that made it. Replicated links could be used twice.
- The secret part comes after a `#`, so it never reaches the server's or proxy's logs, and
  a chat app previewing the link can't use it up.
- Only a hash of it is stored. Making a new link cancels the old one.
- It is tied to the versions of the account's password and state, and of its maker's role
  and state, at the time it was made. Once any of those changes, by whatever way and at
  whatever site, the link is void, and stays void if the change is undone.
- Recovery from the server also cancels the links that admin had made for others.

**Making a reset link** ends nothing by itself. **Using one** ends all the person's sessions.

### Personal vaults

Harpo promises that site admins can't open a personal vault. A site admin who makes a
reset link and uses it themselves can sign in as that person. No rule in the software
fully prevents this, so Harpo makes it visible:

- Making and using a link are both audited.
- The person sees who made a reset link and when, on every page until they say they have
  read it. It shows as soon as the link is made, used or not. Their account page goes on
  listing the last ten with when each was marked as read, since whoever used a link could
  have marked it.
- A reset leaves the second factor in place. Removing that is a separate audited action.

An admin willing to do both still gets in, and the README will say so. The same is already
true of anyone who can reset AD passwords.

## One-time codes

`Auth__SecondFactor` is `Off`, `Optional` (the default) or `Required`, for local and AD
accounts alike. With `Optional`, site admins who have none are reminded to set one up.

- **Signing in:** after a correct password Harpo asks for the six-digit code. Until it is
  right there is no session, only a pending sign-in that lasts 5 minutes, or 15 where codes
  must be set up first.
- **Limits:** wrong codes have a count of their own, per person and site, which applies even
  where the sign-in lockout is switched off. Only a right code or a recovery
  code clears it. After the fifth wrong one no code from the app is accepted for 5 minutes,
  doubling with each further one up to an hour, which leaves someone who knows the password
  about 25 guesses a day. This limit does not apply to recovery codes. Wrong codes count as
  failed sign-ins too, which the right password alone does not clear. A wrong code after a correct password
  gets its own audit detail, since it may mean the password is known to someone else.
- **Each code works once** per site, and so does no earlier one. A code counts for the 30
  seconds before and after its own.
- **Setting it up:** scan a QR code or type the key, then confirm with a code. With
  `Required`, people without one do this at their next sign-in, before they get in.
- **Ten recovery codes** are shown once and stored as hashes. The same browser can load the
  page again for five minutes, or 15 while signing in, so that a double click or a reload
  doesn't lose them. While signing in, the browser gets its session only when the person says
  they have saved the codes. Otherwise signing out would leave them on view behind it.
- **The key, the recovery codes and each used one are separate rows.** If making or using
  recovery codes changed the row with the key, it could bring back a key that was replaced or
  removed at another site moments earlier. Recovery codes belong to one key, so those made
  for an earlier one never count again.
- **Turning them on** takes the current password, or somebody at an unlocked computer could
  put their own phone on the account. It ends the person's other sessions on that site.
- **Changing them** (another app, new recovery codes, turning them off) takes a code or a
  recovery code, so an unlocked computer is not enough.
- **Lost phone and codes:** a site admin can remove the factor, which is audited. The person
  is told, as for a reset link, and their account page goes on listing it whatever happens to
  the codes later. An admin can't remove their own that way: it takes a code like everybody else's.
- **Recovery from the server** (`Auth__RecoverAdmin`) removes the factor of that account too.
- **Removing an account** leaves the factor with the username, like groups and the personal
  vault, and says so first: it may be the same person moving to the directory.
- The page advises against keeping Harpo's own code in Harpo.

The QR code is drawn by a small encoder of our own. The usual library, QRCoder, now brings
in a Windows drawing package that Harpo doesn't need.

## When something changes

| Change | On this site | On other sites |
| --- | --- | --- |
| Account disabled | Sessions end at once | Within 30 seconds of the change arriving |
| Site admin switched on or off | Same, and they sign in again | Same |
| Password changed or reset | Other sessions end at once | Same |

Each session records which version of the password it was opened with, by the site and
sequence number of that row. Comparing times instead would trust two sites' clocks. A
session also ends when the way it was opened is switched off (`Auth__Mode`,
`Auth__LocalAccounts`), before the restarted site answers its first request.

The newest version of a row wins, so an edit is always dated later than what it replaces,
even if that came from a site whose clock is ahead. Without that, a disable could be lost.

Offline copies already on a device keep working until they expire, as today.

## What gets stored

| Table | Holds | Replicates |
| --- | --- | --- |
| `Accounts` | Name, display name, site admin | Yes |
| `AccountStates` | Whether the account is disabled | Yes |
| `AccountPasswords` | Encrypted hash, when and by whom it was set | Yes |
| `SecondFactors` | Encrypted secret, by username | Yes |
| `RecoveryCodeSets` | The hashes of the recovery codes that go with one secret | Yes |
| `UsedRecoveryCodes` | One row for each recovery code that was used | Yes |
| `CodeRemovals` | One row for each time a site admin removed someone's codes, and whether it was marked as read | Yes |
| `AccountNotices` | One row for each reset link: who made it and when, and whether it was marked as read | Yes |
| `AccountLinks` | Hash, expiry, who made it, what it was made for | No |

They are separate because the newest version of a row wins. In a single table, changing a
password or removing admin rights at one site could undo a disable made at another moments
earlier.

The encrypted values join master key rotation.

## Older sites

A 0.9 site ignores rows it doesn't know, but still counts the ones after them as received.
It would never ask for them again, and would pass that gap on to sites that sync through it.

- The account tables keep their own record of what has been received. Rows that couldn't
  pass through an older site are fetched as soon as it is upgraded, and nothing else is
  fetched again. (The first version of this design had every site fetch everything once
  more, which could still miss rows if a neighbour asked before the upgraded site had them.)
- Sites tell each other whether they know about accounts, and an older one is sent none.
- **Accounts can't be created while a known peer is older than 0.10.** Nobody could sign in
  there with one, and disabling an account wouldn't reach the sites beyond it. The
  Administration page says which peer it is. A peer that is down counts as it was last seen,
  and one never heard from blocks adding too, except when setting up the first site admin.
- **Going back:** an AD site can return to 0.9. A `Local` site can't, because 0.9 has no
  way to sign in.

## Screens

- **Set up Harpo**, **Choose a password** and **Enter your code**: plain forms, like the
  sign-in page.
- **Your account** (from the name in the top bar): change password, second factor.
- **Administration → Accounts:** add, disable, site admin, reset link, name clashes. Paged
  and searchable like the other lists.
- **Administration → One-time codes:** who has them, and removing them. Not under Accounts,
  because people from the directory are not listed there.
- **Adding group members** suggests local accounts, so they are never "unverified".
- "AD username" and "Sign in with your Active Directory account" change to suit the mode.

New audit events, under *Changes*: accounts created, disabled, enabled, made or unmade site
admin; links made and used; passwords changed; second factors added, removed; recovery.

## Known limits

- Someone who can read the container log before setup finishes can claim the site.
- Two sites can each accept the same one-time code while it is valid, and a site that
  restarts in that minute can accept it again. Two sites out of contact can each accept the
  same recovery code. Each site also keeps its own count of wrong codes, in memory.
- Someone's codes changed at two sites before they sync: the later change wins. So whoever
  has the old phone can still move or turn off the codes at a site that has not yet heard of
  the new one.
- Someone who knows the password can block the account for a few minutes at a time with wrong
  codes, recovery codes included, as anybody can with wrong passwords. From ten addresses or
  more they can also push the owner's sign-in out of the 50 per person that may wait for a
  code. The owner then has to start again.
- Turning codes on ends the person's other sessions on that site only, and `Required` ends
  nobody's. Sessions opened without a code go on until they expire.
- With `Required`, whoever first signs in as someone without codes sets them up. The person
  notices at their next sign-in, and a site admin can remove them.
- A site older than 0.10 does not ask for codes. The Administration page says which.
- A session at another site can still change a password in the seconds before a reset
  reaches it, and the newer change wins.
- If someone from the directory first uses Harpo while two sites are out of contact, and the
  other site adds a local account of that name in the meantime, nothing warns either site.
  After they sync the local account opens the vault, and the directory person is refused.
- If two site admins settle a name clash at two sites at the same moment and each keep a
  different account, neither is left. Adding it again shows what belongs to the name.
- One-time codes can be phished. Security keys resist that, and come later.

## Order of work

Each is its own pull request into `develop`:

1. **Separate the jobs** of sign-in, re-checking and people lookup. Nothing visible changes.
2. **Tables and replication**, with peers reporting what they understand.
3. **Setup, sign-in and accounts**, with links and the new pages.
4. **One-time codes.**
5. **Quick start and README.** The sample compose file and quick start move to local
   accounts, and the README stops leading with Active Directory.

This is smaller than the plan in one way: matching full names containing `@` moves to
0.11.0 with OpenID Connect, since local names can't contain one.

## Testing

- **Unit:** each rule above, especially name clashes, disabling against a later password
  change, links used twice or late, and codes used twice.
- **End to end, new suite:** empty install, setup code, invitation, sign-in with a code,
  reset, disable. The QR code was read back by an independent decoder (Apple's) for every
  length it can have, and a unit test holds on to what was drawn then.
- **Two and three sites:** accounts arriving, a name clash, a peer on 0.9 and then upgraded,
  including one that syncs through it.
- **AD:** the Samba lab with an emergency account and codes for an AD user, and an
  unchanged AD site upgraded from 0.9.

## Decisions

Agreed on 2026-12-22:

1. **Site admins can reset passwords**, with the safeguards under *Personal vaults*. The
   alternative was to give the person a new, empty personal vault at every reset and lock
   the old one, which would punish everyone who forgets a password.
2. **One-time codes are optional by default**, with a reminder for site admins. Requiring
   them is safer, but would make Harpo harder to try out.
3. **Passwords need at least 15 characters by default.** That is what NIST asks for when a
   password is the only protection. Each site can lower it to 8.

## Sources

- [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html): password length, no
  composition rules, blocklists, an extra secret-key step for stored hashes, codes used once
- [OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html):
  PBKDF2 rounds
- [QRCoder on NuGet](https://www.nuget.org/packages/QRCoder): dependencies of 1.10.0
