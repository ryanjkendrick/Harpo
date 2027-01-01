<p align="center"><img src="src/Harpo/wwwroot/icons/harpo.svg" alt="Harpo — the Eye of Horus with a keyhole pupil" width="104"></p>

# Harpo

A simple self-hosted team password manager, named after **Harpocrates** — the god
of silence and secrets. The mark is his own emblem: Harpocrates is Horus the
child, and the **wedjat** — the Eye of Horus — was worn as an amulet of
protection. Harpo's pupil is a keyhole.

People sign in with **accounts kept in Harpo**, with **single sign-on** (OpenID Connect) or with their **Active Directory**
account. Built with **ASP.NET Core + Blazor** (interactive server rendering),
shipped as a **Docker** container, with built-in **cross-site replication**.

![The vault](docs/screenshot-vault.png)

Want to run it? Start with the [quick start](#quick-start). Using Harpo rather than
running it? Read the **[user manual](docs/user-manual.md)**.

## Features

- **Its own accounts** — no directory needed. A site admin adds people and gives
  each a one-time link to choose a password that nobody else ever knows. An
  account works at every site, and disabling it ends its sessions everywhere.
- **Or Active Directory sign-in** — users log in with their AD credentials via a
  direct LDAP(S) bind from the app; membership of a configurable AD group grants
  site-admin rights. Works from Linux containers (no domain-joined host needed),
  and can have a few accounts of Harpo's own beside it.
- **Groups gate access** — passwords live inside groups, and only users who have
  been added to a group, and site administrators, can see its passwords. Group admins manage membership;
  any user can create a group and becomes its admin. New members are picked
  from suggestions and checked before they are added — an unknown or disabled
  account is refused (with Active Directory that needs a service account, see
  "Active Directory settings").
- **One-time codes for signing in** — a code from an authenticator app on top of
  the password, for everybody or for those who want it, with recovery codes for
  a lost phone.
- **Personal vaults** — everyone also gets a vault of their own, created the
  first time they open Harpo, for the passwords that are theirs alone. Only
  its owner can open it: site admins' see-everything right stops at it, and
  its entries appear in the audit log without their names. When someone
  leaves, a site admin can take their vault over as an ordinary group — an
  audited, one-way step the owner would see.
- **Named, decorated entries** — every password has a name, an icon, the URL it
  belongs to, an account username, and free-text notes. A **details view**,
  open to read-only members too, shows the full URL and the notes as
  selectable, copyable text; a small mark on the row says an entry has notes.
  The vault's search box also looks in your **other vaults** (from two
  characters on), listing matches below the open group's with the vault named
  and linked, so an account can be found without remembering its group.
  Icons come from emoji
  or an org-wide **custom icon catalogue**: anyone can upload small images
  (PNG/JPEG/GIF/WebP/SVG, ≤64 KB, content-validated) straight from the icon
  picker, they replicate to every site, and site admins fully manage the
  catalogue from the Administration page — upload, rename, attribute, delete,
  with per-icon usage counts. Icons can be **attributed to URLs** (hostnames,
  subdomains included): typing a matching URL on an entry selects the icon
  automatically, picking an attributed icon fills an empty URL field, and
  uploading while the URL field is set attributes the new icon to that host. The built-in generator
  is configurable (length 8–64, character classes, ambiguous-character
  avoidance; preferences remembered per browser) and the editor shows a live
  strength rating as you type.
- **Full password history** — every password change is an immutable revision
  recording *who* changed it and *when*; old values remain viewable.
- **Recycle bin, and purge** — a deleted password stays restorable, history
  and all, until a group's admin purges it: a purge erases a deleted entry
  (or a whole deleted group) for good, on every site and from the database
  file itself. Audited, and final.
- **Cross-site replication** — multiple sites (offices, datacenters) each run
  their own Harpo with their own database and continuously merge changes, AD-style.
- **Encrypted at rest** — passwords, 2FA secrets and entry notes are
  AES-256-GCM encrypted under a master key that never lives in the database.
- **Audit log** — who signed in, and who revealed, copied, or deleted what, when, from where;
  append-only, replicated to every site, browsable by site admins, with
  configurable retention — and an admin kill switch.
- **Backups that are checked** — every night, and before an upgrade that changes the
  database, Harpo makes an encrypted backup and decrypts every password in it to be
  sure that it works. Restoring is one command.
- **2FA codes (TOTP)** — entries can hold an authenticator secret and show the
  live 6-digit code with a countdown, so shared accounts with 2FA are fully
  usable by exactly the people in the group. Works in the offline vault too.
- **Vault health report** — weak, reused, and stale passwords across the org,
  computed from keyed fingerprints and stored strength scores so nothing is
  decrypted to build the page. Site admins see everything; group admins see
  their groups (cross-scope reuse appears as a count, never as names).
- **Passwords to rotate** — when someone leaves a group, the passwords they know
  that are still in use, from the password history and the audit log.
- **Import and export** — bring passwords in from a CSV export of Bitwarden,
  1Password, KeePass, LastPass or Chrome/Edge (columns recognised from the
  header, previewed before anything is created), and take a vault out as
  Bitwarden-compatible CSV or lossless Harpo JSON. Exports are plain text,
  so they are limited to group admins, audited, rate-limited and can be
  switched off for the whole site. Site admins can also be allowed (opt-in,
  off by default) to download every shared group at once as one zip archive;
  personal vaults never go in.
- **A browser extension** for Chrome, Edge and Firefox — fills in usernames, passwords
  and one-time codes on the websites they were saved for. It does nothing until it
  is clicked, asks for no access to all websites, and is connected only as long as
  the person is signed in to Harpo.
- **Installable PWA with an offline vault** — users can keep an encrypted,
  passphrase-protected, read-only copy of their passwords on their device for
  when the server (or the network) is down. Admins can forbid this org-wide
  with one Docker environment variable.

## Quick start

One site with its own accounts, on any computer with Docker. It is a real
installation: what you put in can stay. You need no clone and no build, only
`docker-compose.yml`, because releases are published to Docker Hub as
[`ryanjkendrick/harpo`](https://hub.docker.com/r/ryanjkendrick/harpo) (amd64 + arm64).

1. Get the compose file, in a folder of its own:

   ```bash
   mkdir harpo && cd harpo
   curl -fsSLO https://raw.githubusercontent.com/ryanjkendrick/Harpo/main/docker-compose.yml
   ```

2. Make a master key. It encrypts everything secret in Harpo, and this leaves one
   that is already there alone:

   ```bash
   [ -e .env ] || (umask 077; echo "HARPO_MASTER_KEY=$(openssl rand -base64 32)" > .env)
   ```

   **Keep a copy of the key somewhere else.** Without it nobody can read the
   passwords again, not from a backup either.

3. Start Harpo and look up the **setup code** in its log:

   ```bash
   docker compose up -d
   docker compose logs harpo
   ```

   It takes a few seconds to appear. If it is not there yet, run the second line again.

4. Open <http://localhost:8080> on the same computer, enter the code and create your
   account, which is the first **site administrator**. (Harpo on a server? Come in
   through SSH for now, with `ssh -L 8080:localhost:8080 your-server`, and open the
   same address.)

5. Create a group and put passwords in it. The others are added under
   **Administration → Accounts**, which gives each a link to choose a password. The link
   has the address you have open yourself, so see to the next section first.

The code stops anybody else from claiming the new site. It changes at every start, so
use the last one in the log. If the container keeps restarting on an old x64 machine,
its CPU may be the reason: SSE4.2 and POPCNT are needed (x86-64-v2, any x64 server
made after about 2009). Any Arm64 machine will do.

Your people are in Active Directory? Fill in that block of `docker-compose.yml`
before step 3. There is then no setup code: see "Active Directory settings".

### What the server needs

| | CPU | Memory | Free disk (SSD) |
| --- | --- | --- | --- |
| Up to about 40 people at the same time | 1 core | 1 GB | 5 GB |
| Recommended | 2 cores | 2 GB | 10 GB |
| 100 at the same time, in vaults with thousands of entries | 4 cores | 4 GB | 10 GB |

That is for one site, with Linux and Docker on the same server. It is people with Harpo open that
count, not accounts, because every open page takes memory. In a test on one core, 40 people
opening vaults and revealing passwords took Harpo to 450 MB. Half of the vaults opened within 0.12
seconds, and one in twenty took 2.3 seconds or longer. In the last row's test a site took 1.3 GB.
Both ran on a fast computer, so expect an old server to be slower.

The database itself is small: 5,000 entries take about 8 MB, and the backups of it about
100 MB. Making a backup, encrypting the database or changing its key needs room for one or two
more copies for a moment. The x64 processors that work are described
[above](#quick-start).

## Before others use it

- **HTTPS.** The container serves plain HTTP, and the compose file lets only the same
  computer reach it. For everybody else put a reverse proxy in front that handles
  HTTPS. If the site has a domain name, the **Caddy** block at the end of
  `docker-compose.yml` is enough: uncomment it, enter the name and run
  `docker compose up -d`. nginx, Traefik or IIS ARR on the same computer pass
  requests on to port 8080, including WebSockets. The compose file sets
  `ASPNETCORE_FORWARDEDHEADERS_ENABLED=true`, so redirects, secure cookies, the
  sign-in limits and the audit log go by what the proxy says about the visitor.
- **Backups.** Harpo makes one every night, but on the same disk. Three things are left
  to you: keep the master key and your compose file somewhere else, get the backups onto
  another disk, and restore one for practice. See the [backup guide](docs/backups.md).
- **One-time codes.** Set them up for your own account at least: see "One-time codes".
- **A second site administrator**, so that a lost password is not a lost site.
- **Updates.** `docker compose pull && docker compose up -d` brings fixes for the
  version in the compose file. A new minor version means changing the image tag
  there: read its release notes first.

### Keys from Docker secrets

Every configuration value also accepts a `__File` variant pointing at a file,
so keys can come from Docker/Kubernetes secrets instead of environment
variables (which leak via `docker inspect` and process listings):

```yaml
services:
  harpo:
    environment:
      Harpo__MasterKey__File: /run/secrets/harpo_master_key
    secrets:
      - harpo_master_key
secrets:
  harpo_master_key:
    file: ./secrets/master_key.txt
```

The file's content (trimmed) becomes the value; this works for
`Harpo__DatabaseKey`, `Replication__Key`, and any other key. A configured
secret file that doesn't exist fails startup loudly rather than silently
running with an empty key.

## Who can sign in

| `Auth__Mode` | Accounts |
| --- | --- |
| `Local` | Kept in Harpo |
| `Ldap` | From Active Directory, and also ones kept in Harpo if `Auth__LocalAccounts` is `true`. With `Auth__Oidc__*` set, people from there can sign in through an OpenID Connect provider |
| `Oidc` | From an OpenID Connect provider such as Entra ID, Google Workspace, Okta, Keycloak, Authentik or Authelia, and also ones kept in Harpo if `Auth__LocalAccounts` is `true` |
| `Development` | Made-up ones from the configuration, for trying out only |
| *(not set)* | `Ldap` if `Auth__Ldap__Server` is set, `Oidc` if only `Auth__Oidc__*` is, otherwise `Local` |

### Accounts kept in Harpo

- **The first one** is made on the setup page with the code from the log. A site with
  replication peers offers that only once a peer has answered and has no accounts
  either. Otherwise it gets the accounts from there.
- **Adding people**: *Administration → Accounts → Add an account…* gives a link that
  works once, for three days, and only on that site. Harpo sends no e-mail: pass it on
  yourself, some way that only they can read, because whoever opens it chooses the
  password.
- **Usernames** are lower-case letters, digits, `.`, `-` and `_`, and cannot be changed.
- **Passwords** have at least 15 characters (`Auth__MinPasswordLength`, not below 8) and
  no rules about symbols. Very common ones are refused. Only a salted hash is stored, itself
  encrypted with the master key.
- **Forgotten**: *Reset password…* gives another such link, for one day. Whoever makes one
  could use it themselves and sign in as that person, personal vault included. So the
  person is told who made it on every page until they have read it, and both making and
  using it are audited.
- **Someone leaves**: disable the account, which ends their sessions, on other sites
  within 30 seconds of the change arriving there. Better not to remove it: groups and
  the personal vault belong to the username, so whoever gets that name next would get
  those too. "Passwords to rotate" lists what they still know.
- **Locked out**, with no site admin who can sign in: set `Auth__RecoverAdmin` to the
  username of an account and restart. The log then has a code for `/recover`, which sets a
  new password, removes that account's one-time codes and makes it a site admin. Take the
  setting out again afterwards.
- **Several sites**: an account made at one works at all of them. All must run 0.10 or
  later before any can be added. If two sites make the same username before they have
  synced, neither account can sign in until a site admin removes one.
- **Beside Active Directory** (`Auth__LocalAccounts=true`): for an emergency account that
  works while the directory is down, or for somebody who is not in it. A username has
  one way in, so such an account cannot take a name the directory has. A site that uses
  only the directory refuses anybody whose name is an account of another site, and the
  Administration page says who.

### Single sign-on (OpenID Connect)

**[Step-by-step guides](docs/single-sign-on.md)** cover Entra ID, Google Workspace, Keycloak, authentik and
Authelia. This project has tested the last three so far; each guide says so.

The sign-in page gets a button that leads to your provider and back. At the provider, make
an application (a "client") of the kind that has a secret, and register the address
`https://<your Harpo>/signin-oidc`. Then:

```yaml
Auth__Mode: "Oidc"
Auth__Oidc__Authority: "https://login.microsoftonline.com/<tenant-id>/v2.0"
Auth__Oidc__ClientId: "..."
Auth__Oidc__ClientSecret__File: "/run/secrets/harpo_oidc"
Auth__Oidc__PublicUrl: "https://harpo.example.com"     # where people open Harpo
Auth__Oidc__UsernameClaim: "preferred_username"
Auth__Oidc__AdminClaim: "roles"                         # who is a site admin
Auth__Oidc__AdminValue: "Harpo.Admin"
Auth__Oidc__Name: "Contoso"                             # "Sign in with Contoso"
```

- **Who is who.** `Auth__Oidc__UsernameClaim` says what a new person is called in Harpo. After
  the first sign-in only the provider's permanent id counts: somebody renamed there keeps
  their name and vaults here, and somebody else who gets the old name there does not get
  them. Choose a claim that people cannot change themselves, because the first to arrive
  with a name gets it, along with any group it was added to in advance.
- **People who used Harpo before** keep their account. With `Auth__LocalAccounts=true`, whoever
  signs in this way for the first time is asked "Have you used Harpo before?". They give their
  old username and password, and a one-time code if they had one, and are that person from then on,
  whatever the provider calls them. The old password stops working and the local account is
  removed, so nobody should do this with the emergency account. Once everybody has moved, you can
  take the setting out.
- **A name that already belongs to somebody in Harpo** is refused at a first sign-in. A site
  admin finds that person under *Administration → Single sign-on → Refused*, for 14 days, and can
  link them to a username. Harpo first shows all that happens: what goes with the name, such as a personal
  vault, which the person can read from then on, which account or other username goes, and whether the name
  is a site admin's. If any of that changes before you say yes, you are asked again. It is audited, and whoever signs in with the name is told who did
  it, on every page until they have read it and on their account page after that. If it was the
  wrong person, the owner finds that their password no longer works, and sees the notice
  once the name is theirs again.
- **The same page lists everybody** who signs in this way. *Link to…* gives somebody another username,
  such as the one they had before; *Remove…* takes a wrong link away. A name that somebody else signs in
  with has to be taken away from them first. Usernames that may belong to
  two people, from two sites that had not synced, come first: nobody can use them until you
  say whose they are.
- **Who may sign in** is everybody the provider lets through to Harpo. To narrow it down, use the
  provider's own assignment, or `Auth__Oidc__RequiredClaim` and `Auth__Oidc__RequiredValue`.
  Where anybody can have an account (Google), Harpo insists on the latter: with
  Google Workspace, `hd` and your domain.
- **Site admins** are those with the claim above, or those named in
  `Auth__Oidc__AdminUsers` for a provider that sends no roles. These are usernames in Harpo: for somebody
  who keeps the account they had before, the old one. Add that before they sign in this way, as Harpo
  does not let a site admin move to a name that is not listed.
- **One-time codes** are the provider's part. Harpo asks nobody for one who signs in this way,
  even with `Auth__SecondFactor=Required`, so require them there.
- **Someone leaves.** Every `Auth__RevalidateMinutes` (15) Harpo asks the provider
  whether each person may stay. If it says no, or they are no longer allowed in or
  no longer a site admin, the session ends. If it does not answer, sessions carry on for
  `Auth__RevalidateGraceMinutes`. Harpo needs a refresh token for this. If the provider sends none, which is
  the rule with Google, a session ends `Auth__SessionHours` after signing in, however busy.
- **Changing who may sign in, or who is a site admin,** in these settings signs everybody out
  who came through the provider.
- **Signing out** ends the session in Harpo, and the page that follows leads on to signing
  out of the provider.
- **If the provider is down** nobody new gets in. An account kept in Harpo
  (`Auth__LocalAccounts=true`), with one-time codes switched on, is the way around it.
- **Several sites** must all use the same provider, and must all run 0.11 or later before
  anybody new can sign in. Register the address of each. Set this up at every site, with
  `Auth__LocalAccounts=true` at each that had accounts, before the first person moves: their old password
  then stops working at all sites, and one that does not have the provider yet would shut them out,
  its site admins included.
- **A provider with a certificate of your own authority:** mount the authority's certificate
  and set `SSL_CERT_FILE` to its path.

**Together with Active Directory.** To sign in through the provider, for its multi-factor sign-in,
while Active Directory goes on deciding who is who, keep your `Auth__Ldap__*` settings and
`Auth__Mode=Ldap`, and add the `Auth__Oidc__*` ones from above. Four of them do nothing here:
`UsernameClaim`, `AdminClaim`, `AdminValue` and `AdminUsers`. It needs a service
account (`Auth__Ldap__ServiceUser`).

- **Everybody gives their Active Directory username and password once**, at their first sign-in through
  the provider. They keep their vault and groups. From then on their password alone no longer opens Harpo,
  at any site, so set up every site first. Sites with different directories each ask, and the username has to be
  the same in all of them: somebody has one username in Harpo.
- **Somebody without such a password**, who only ever uses a smart card or a passkey, is linked by a site
  admin under *Administration → Single sign-on → Not linked yet*. Harpo shows who has the
  username in Active Directory before you say yes.
- **Active Directory decides** who is a site admin (`Auth__Ldap__AdminGroup`), who is disabled or has expired, and who can be
  added to groups. It is asked at every sign-in and every `Auth__RevalidateMinutes`. When someone leaves, disable them there: the
  provider is not asked about people who are signed in. A locked account, or a password that has expired or must be
  changed, keeps nobody out who comes through the provider.
- **`Auth__Ldap__PasswordSignIn=false`** takes Active Directory passwords off the sign-in form. Until you set it, a password
  alone still opens Harpo for everybody who has not been through the provider, and the log says so at the
  start. The passwords still work for that one question. Do this last, once a site admin has signed in through the provider.
- **Somebody renamed in Active Directory** (a new `sAMAccountName`) is refused until a site admin links them to the
  new name. What they stored stays with the old one, as it does without a provider. Harpo remembers the account
  itself (its `objectGUID`). If the old name goes to somebody else, they don't get what is stored under it until a
  site admin links them or chooses *Free the username…* in the list of people. The same goes for the username of somebody
  who has left, also after you remove their link, and for an account that was deleted and made again after that. Freeing a
  username also removes the one-time codes set up under it. Harpo can only tell for people who have confirmed their name at a site with Active
  Directory, or were linked there by a site admin: if somebody is renamed before their first sign-in through the provider, whoever gets the
  old name gets their vault and groups, as at a site without a provider. Remove them from their groups first.
- **Going back to passwords alone:** first set `Auth__Ldap__PasswordSignIn` back to `true` or leave it out, as Harpo doesn't start with
  `false` and no provider. Then remove everybody's link under *Administration → Single sign-on*, with your own last by another
  site admin, or keep a site admin with an account kept in Harpo. Also choose *Free the
  username…* for every name that more than one person has had, and for everybody if your sites have different directories, or their
  passwords stay refused. Only then take the `Auth__Oidc__*` settings out. A linked
  person's password is refused also without them, and the log says at the start how many that shuts out. Putting
  the settings back undoes it.
- **If you rebuild Active Directory** or move to a new domain, every account gets a new `objectGUID`. People who are linked are asked for
  their password once more. If you have gone back to passwords alone by then, the passwords of everybody who was linked are refused, those
  of site admins too, until you free their usernames: so free them all before the change. If it has happened already, sign in as a
  site admin with an account kept in Harpo, or put somebody who was never linked into `Auth__Ldap__AdminGroup`, and free them.
- **If the provider or Active Directory is down**, nobody gets in through the provider. An account kept in Harpo
  (`Auth__LocalAccounts=true`), with one-time codes switched on, is the way around it. Such an account stays
  as it is: only names from Active Directory can be linked here.

### Active Directory settings

| Setting | Meaning | Example |
| --- | --- | --- |
| `Auth__Ldap__Server` | Domain controller host | `dc01.corp.example.com` |
| `Auth__Ldap__Port` | LDAP port | `636` |
| `Auth__Ldap__UseSsl` | Use LDAPS (strongly recommended — plain LDAP sends the bind password in clear text) | `true` |
| `Auth__Ldap__SkipCertificateValidation` | Accept any DC certificate (labs only) | `false` |
| `Auth__Ldap__UpnSuffix` | Appended when users type a bare account name, so `jsmith` binds as `jsmith@corp.example.com` | `corp.example.com` |
| `Auth__Ldap__SearchBase` | Where to look up the user's display name and groups — must contain every account that signs in | `DC=corp,DC=example,DC=com` |
| `Auth__Ldap__AdminGroup` | AD group whose members are Harpo **site admins** — they see and manage every group (personal vaults excepted). Use its full DN (see below) | `CN=Harpo Admins,OU=Groups,DC=corp,DC=example,DC=com` |
| `Auth__Ldap__ServiceUser` | *Optional.* Read-only account used to re-check signed-in users and to look up the accounts group admins add (see below) — UPN, `DOMAIN\name` or DN | `svc-harpo@corp.example.com` |
| `Auth__Ldap__ServicePassword` | Its password — prefer `Auth__Ldap__ServicePassword__File` | — |
| `Auth__Ldap__PasswordSignIn` | `false` refuses these passwords on the sign-in form. Only together with single sign-on (see "Together with Active Directory") | `true` |

**Set `Auth__Ldap__AdminGroup` to the group's full DN.** A short name such as
`Harpo Admins` matches a group of that name in any OU, so anyone who can create
a group anywhere in the directory could make its members site admins. Short
names still work, but Harpo logs a warning at every start. There is no default:
if the setting is left out nobody is a site admin, which is also logged. A full DN has to match the directory's
`memberOf` value exactly apart from case, so a stray space after a comma means
nobody is an admin; check with `dsquery group -name "Harpo Admins"`. Only direct
members count: AD's `memberOf` does not list groups nested inside the admin group
or a user's primary group, so add people to the group itself.

Users sign in with their own AD credentials; Harpo performs a simple bind **as
the user** to validate them, then reads `displayName` and `memberOf` from their
directory entry. No service account is required to sign in. Inside Harpo,
people are identified by their `sAMAccountName` — that's the username group
admins type when adding members.

How a sign-in becomes that identity:

- The sign-in form takes `jsmith`, `jsmith@corp.example.com` (any UPN the
  directory accepts, including alternate UPN suffixes) or `CORP\jsmith`. A bare
  name is bound as `name@UpnSuffix`; anything with `@` or `\` is bound exactly as
  typed.
- What was typed is used **only for the bind**. After the bind succeeds, Harpo
  asks the domain controller which account it just authenticated (the LDAP
  "Who am I?" operation, which AD answers with `CORP\sAMAccountName`) and reads
  that account's entry under `SearchBase`. The identity, display name and
  site-admin membership all come from that one entry. A UPN's prefix is never
  taken as an account name: `ada.admin@corp.example.com` signs in as `ada` if
  that is the account it belongs to, and a UPN such as `ada@other.example` that
  belongs to someone else signs in as *them*, not as `ada`.
- It fails closed: if the directory gives no usable answer, or the account is
  not found under `SearchBase` exactly once, the sign-in is refused with the
  normal "Invalid username or password" message and a log line
  ("Could not resolve the signed-in account …"). So `SearchBase` must cover
  everyone who signs in — accounts outside it can no longer sign in as a plain
  user.
- Because the identity is the bare `sAMAccountName`, accounts with the same
  `sAMAccountName` in different domains of one forest would be the same Harpo
  user. Point Harpo at a single domain's DC and `SearchBase`.

**Disabling someone in AD, and the service account.** Harpo never keeps a
user's password, so once they are signed in it cannot ask the directory about
them on its own. With `Auth__Ldap__ServiceUser` set, it re-checks every
signed-in account every `Auth__RevalidateMinutes` (15): it binds as the service
account and reads the user's `userAccountControl`, `accountExpires` and `memberOf`. An account
that is **disabled** (or past its end date, deleted, or moved out of `SearchBase`) loses all its
sessions — every tab, every request, the offline snapshot API — within that
interval plus 30 seconds; one whose **site-admin membership changed** is
signed out so the new role applies at the next sign-in. Any domain user can
read those attributes, so an ordinary unprivileged account will do — give it a
long random password that does not expire, and nothing else. If the directory
refuses the service account (wrong or expired password), Harpo logs an error
at every check and treats it like an unreachable directory: sessions carry on
for `Auth__RevalidateGraceMinutes`, then end. Without a service account, a disabled
user keeps a session they already have until it expires (`Auth__SessionHours`,
8 hours idle by default) or they sign out; a fresh sign-in is refused
immediately either way. If that is too long for you and a service account is
not an option, shorten `Auth__SessionHours` or set
`Auth__SlidingExpiration=false`. Only the disabled flag and the end date are read: an account
that is merely locked out or whose password expired keeps its session.

**Adding members, and the service account.** The same service account lets
Harpo check who a group admin is adding. As the admin types two or more
characters of a username, the field suggests up to ten directory accounts
whose `sAMAccountName` starts with, or whose `displayName` contains, what was
typed (computer accounts are left out; disabled accounts are shown with a
"disabled" badge). Choosing one fills in the account name and its display
name. Whether chosen or typed, the name is looked up again when **Add member**
is pressed, under `SearchBase`, and:

- an account that exists and is enabled is added under its `sAMAccountName`
  with the **directory's display name** — a display name typed in the form is
  ignored;
- an account that does not exist is refused ("No account named '…' in the
  directory."), and so is a disabled one ("'…' is disabled in the
  directory.") — a typo can no longer grant access to nobody today and to
  whoever is given that name tomorrow;
- only group admins and site admins can search or get those answers, so the
  feature does not turn Harpo into a directory browser for every user.

Without a service account (or while the directory cannot be reached, or
refuses the service account) the directory cannot be asked. The page says so
in one line under the form, and members are added as before: the name and
display name exactly as typed. Such a membership is recorded as **unverified**:
its audit entry reads `jsmith as Member (unverified: directory not available)`
instead of `jsmith as Member`, and the members table shows an "unverified"
badge whose tooltip says it was not checked against the directory. That is a
deliberate choice, not a fallback that hides a fault: the service account is
optional, adding members has to keep working for deployments without one, and
whether verification is enforced is the operator's decision, made by
configuring it. Memberships made before this check existed are recorded as
*not known*, not as unverified, and show no badge — an upgrade does not flag
every existing member; the same goes for memberships that arrive from a site
still on an older version, which does not send the field. Removing and
re-adding a member while the directory answers verifies them. The group's
creator (and a site admin taking over a personal vault) is never marked: their
identity came from their own sign-in. In Development mode the configured
`Auth__DevUsers` are the directory (`Auth__DevUsers__N__Disabled=true` stands in
for a disabled account).

## One-time codes

A stolen or guessed password is not enough to get in as someone who has set up
**one-time codes**: signing in then also takes the six digits an authenticator
app on their phone shows. They work the same for Active Directory accounts and
for accounts kept in Harpo. (Not to be confused with the codes an *entry* can
hold, see "2FA codes (TOTP)": these protect Harpo itself.)

| `Auth__SecondFactor` | Who is asked for a code |
| --- | --- |
| `Optional` *(default)* | Those who have set codes up, on their account page (their name, top right). Site admins who have not are reminded on the Administration page |
| `Required` | Everybody. Those without codes set them up at their next sign-in, before they get in |
| `Off` | Nobody on this site, whatever they have set up. Harpo logs a warning at the start if anybody has |

- **Setting up**: scan the QR code, or type in the key, and enter the code the
  app shows and your password. Your other sessions on that site end. Harpo then
  shows **ten recovery codes**, once. Each signs in once in place of the app. Keep
  them away from the phone, and neither them nor the key in Harpo: they are what
  gets you in.
- **Lost the phone**: sign in with a recovery code, then move the codes to
  another app on the account page.
- **Lost the recovery codes too**: a site admin removes the codes under
  *Administration → One-time codes*, for anybody but themselves. Make sure it is
  really that person who asks: until they set codes up again, their password is
  enough. They are told who removed them, on every page until they have read it,
  and their account page goes on listing it.
  A locked-out admin of a site with its own accounts can use
  `Auth__RecoverAdmin`, which removes the codes as well. If the only site admin of
  an Active Directory site is locked out, put a second person in the
  `Auth__Ldap__AdminGroup` group and have them remove the codes.
- **Limits**: a wrong code counts as a failed sign-in. Wrong codes are also counted
  on their own, even with `Auth__Lockout__Enabled=false`, and only a right
  one, a recovery code or a restart clears that count: after the fifth no code from
  the app is accepted for 5 minutes, and every further one doubles that, up to an
  hour. Recovery codes are too long to guess, so this limit does not apply to them.
  The one on failed sign-ins does, so whoever knows the password can still block
  the account for a few minutes at a time, as anybody can with wrong passwords.
- **Timing**: after the password there are five minutes to give the code. A code
  counts for 30 seconds before and after its own, so the clocks of server and
  phone must agree roughly. It works once.
- **Sessions already open**: turning codes on ends the person's others on that site
  only, not at other sites, and setting `Required` ends nobody's. Those go on
  without a code until they expire or the person signs out.
- **Audited**: `account.codes` when codes are set up, moved, renewed, turned off or
  removed, or a wrong code or password is given to do so. `login.success` says
  when a code or recovery code was used, and `login.failure` when the password was
  right and the code wrong, which can mean that somebody else knows the password.
- **Several sites**: codes set up at one site count at all of them, and the key is
  encrypted with the master key like every other secret. The setting is per site,
  so set it alike everywhere. **A site older than 0.10 never asks for a code**, so
  until it is upgraded a password alone still opens Harpo there. The
  Administration page names such sites.

Resetting someone's password leaves their codes in place. What they do not stop is
phishing: someone lured to a false sign-in page can be made to give away the code
along with the password.

## Browser extension

The extension fills in passwords from Harpo on the websites they belong to. People click its icon,
and it lists the entries saved for the website they are on. The [guide](docs/browser-extension.md)
has everything about it, and the [user manual](docs/user-manual.md#the-browser-extension) says how
to use it. In short:

- **It isn't in the browsers' stores yet.** Until then it can be [tried from the source
  code](docs/browser-extension.md#getting-it).
- **It does nothing until it is clicked**, and then sees only the page that the person is on. It has
  no access to other pages, those of Harpo included.
- **It checks the address**, and so does Harpo. A fake page at another address is offered nothing.
  At a similar address, and on a page without encryption, it asks first.
- **Its access ends with the session** in Harpo, whatever ends that, and after 7 days at most. It
  can't change or export anything, and gets at most 20 passwords and codes a minute. Site admins get
  no more with it than as members of their groups.
- **The passwords and codes it fills in or copies are in the audit log**, with the website where
  they were filled in (not for personal vaults).
- **It needs HTTPS**, and a proxy in front of Harpo has to say so
  (`ASPNETCORE_FORWARDEDHEADERS_ENABLED`).
- **It talks to your own Harpo and to nobody else**: see its [privacy
  statement](docs/extension-privacy.md).

It is allowed by default. To forbid it, which also ends the connections there are:

```yaml
Harpo__Extension__Enabled: "false"
```

## Offline access (PWA)

Harpo is an installable PWA (browser "Install app" / add-to-home-screen), and
ships an optional **offline vault**: a read-only copy of the passwords a user
can see, stored on their device encrypted under an *offline passphrase* they
choose. Reachable from the sidebar ("Offline vault") or `/offline.html`.

How it works, honestly:

- While online and signed in, the device downloads the user's entries from
  `/api/offline/snapshot` (an audited, rate-limited bulk decrypt, scoped to the
  groups the user is **an explicit member of** — site admins don't get an
  everything-snapshot). A signed-out, expired or disabled session gets no
  snapshot (see "Security model"); a copy the device already holds stays
  until it expires or is wiped.
- The browser re-encrypts the snapshot locally with WebCrypto — a random
  AES-256-GCM data key wrapped by a key derived from the offline passphrase
  (PBKDF2-SHA256, 600k iterations) — and stores it in IndexedDB. **The server's
  master key never reaches the device.**
- Offline, the passphrase unlocks a read-only list with search, reveal, and
  copy. No editing — writes always happen online against the server.
- Snapshots expire after `SnapshotMaxAgeDays` (default 7) without a refresh;
  expired copies refuse to unlock until the device syncs again. The vault also
  auto-locks after 10 minutes of inactivity. Locking (or wiping) cancels
  anything still in flight — a refresh that completes after a lock is
  discarded rather than shown.
- The copy belongs to the account that created it. If someone else signs in
  to Harpo in the same browser, a refresh is refused — on the server and
  again on the device — instead of storing their passwords under your
  offline passphrase. Wipe it to set up a copy for the other account.

The admin switch, in any compose file / environment:

```yaml
Harpo__Offline__Enabled: "false"   # forbid offline password storage org-wide
```

Disabling it hides the feature, turns the snapshot API dark (404), and makes
devices **wipe their local copy the next time they contact the server**: a
device opening the offline page, or refreshing a vault it already has
unlocked, is told offline access is off, drops the keys and passwords from
memory and the screen, deletes the stored copy, and stops any sync still in
flight from writing it back. A sign-in prompt, a network failure or a
different account being signed in do not count as that answer and wipe
nothing. Be
honest about the physics: a device that never reconnects keeps its encrypted
copy until it expires — no server can remotely erase a disconnected laptop.
That copy is protected by the user's passphrase (and their disk encryption),
which is exactly the trade-off you accept by enabling offline access. The
demo stacks show both settings: multisite has it on, the AD lab has it off.

One more piece of honesty: **expiry, auto-lock and the wipe are carried out by
the offline page itself, on the device.** They keep honest devices tidy; they
are not a control over whoever holds the device. Someone with the device *and*
the passphrase can set its clock back, or read the stored copy with their own
code, for as long as they like — no offline design can prevent that, so Harpo
does not pretend to. Treat whatever a person could see as theirs to keep: when
someone leaves, change the passwords of the groups they were in rather than
waiting for their offline copy to expire. The audit log's `offline.sync`
events show who has taken a copy, and when.

Also worth knowing: the service worker only ever caches the static offline
page and PWA assets — never authenticated pages or API responses. It opens the
offline vault when a page can't be loaded because the server is unreachable:
a network error, or — behind a reverse proxy, while Harpo is stopped — the
proxy's 502, 503 or 504. Harpo's own errors (a 500, a 404) are shown as they
are. With nginx in front of a container, set `proxy_connect_timeout 5s;`: nginx
keeps a stopped container's old address and can otherwise wait up to its
default 60 seconds for it before answering 504. The offline page itself stops waiting
after 5 seconds, but a page of the main app (or the installed app opening)
takes that full minute to fall back. Caddy answers 502 at once. On iOS,
the OS may evict PWA storage under disk pressure; treat the offline copy as
disposable (it re-syncs on the next online visit).

## Backups

Harpo backs itself up every night at 02:00 UTC, and before an upgrade that changes the
database. Nothing has to be set up. Each backup is one encrypted file in `/data/backups`, and
Harpo checks it by decrypting every password in it. The [backup guide](docs/backups.md)
has everything about them. In short:

- **The master key opens them, and nothing else does.** Without it they are worthless.
  It isn't in them, so keep a copy that isn't on this server, and your compose file with it.
- **They are on the same disk as the database** until you name a folder elsewhere with
  `Harpo__Backup__Path`, such as a network share, or have a tool of yours collect them.
- **About 12 are kept**, going back four weeks.
- **`/healthz/backup`** answers 503 when they stop working, for your monitoring. The
  Administration page warns as well. `/healthz` is for the site itself.
- **To restore**, look at a backup from before the trouble started. If it is the right one, stop Harpo,
  restore it and start Harpo again. The newest isn't always the right one: see
  [Restoring](docs/backups.md#restoring), also for a new server and for undoing a restore.

  ```bash
  docker compose run --rm harpo backups    # lists them
  docker compose run --rm harpo check harpo-main-7f3a9c-20261230T020000Z.backup
  docker compose stop harpo
  docker compose run --rm harpo restore harpo-main-7f3a9c-20261230T020000Z.backup
  docker compose up -d
  ```

- **Replication is no backup**, because a mistake reaches every site within seconds.

Don't copy `harpo.db` yourself while Harpo runs, as such a copy can be damaged. Take the
files in the backup folder, which are complete at any time.

## Cross-site replication

Each site runs its own container and database, so every site keeps working when
links between sites are down. Replication is modeled on AD's own USN scheme:

- Every row carries `(OriginSiteId, OriginSeq)` — the site that last wrote it and
  that site's change number, which only ever goes up. Since 0.11 it follows the
  clock (milliseconds since 2026 began), so that a site restored from a backup
  does not give a number out twice.
- Every site keeps a **high-watermark vector**: the highest sequence it has seen
  from each origin. On a timer it sends that vector to each peer, which replies
  with only the rows the caller hasn't seen. Each peer has its own timer, so a
  peer that stops answering (a link that drops packets makes every request
  wait out the 30-second timeout) delays only its own sync, never the others'.
- Conflicts resolve **last-writer-wins** (timestamp, with a deterministic
  tie-break), so all sites converge to identical data. Password revisions are
  append-only, which means *concurrent password changes on two sites both survive
  in history* — the newer one becomes current.
- Deletes are tombstones, so they replicate like any other change. A
  **purge** is a tombstone too, but a final one: it wins over every version
  of the row that is not purged, whatever the timestamps (see "Purging").
- A delete and an edit made on two sites that can't reach each other also
  resolve by time. If the edit is the later one, the entry comes back on every
  site with that edit once they reconnect. This is deliberate: an entry that
  returns can be deleted again, while one that vanished would take with it a
  change someone has just made, perhaps a new password. To remove an entry
  everywhere for good, whatever happens elsewhere, purge it.
- Rows keep their origin stamps as they spread, so changes flow **transitively**:
  in a chain `A ↔ B ↔ C`, A's changes reach C through B without A and C ever
  talking. Any connected topology works; you don't need a full mesh.

To connect sites, give every site: a **unique** `Harpo__SiteId`, the **same**
`Harpo__MasterKey`, the **same** `Replication__Key`, and one or more peers:

```yaml
Harpo__SiteId: "london"
Harpo__MasterKey: "…same everywhere…"
Replication__Key: "…same everywhere…"
Replication__Peers__0__Name: "sydney"
Replication__Peers__0__Url: "https://harpo.sydney.example.com"
Replication__Peers__1__Name: "newyork"
Replication__Peers__1__Url: "https://harpo.newyork.example.com"
```

Peer URLs point at the same web app; peers authenticate to each other with the
shared `Replication__Key` header, so site-to-site traffic must run over HTTPS
(or a private tunnel/VPN). A brand-new empty site pointed at a peer performs a
full initial sync automatically.

Operational notes:

- Keep site clocks NTP-synced — last-writer-wins uses timestamps (AD has the
  same requirement). As a backstop, a pull response containing any row dated
  more than `Replication__MaxFutureSkewSeconds` (default 1 hour) ahead of this
  site's clock is rejected wholesale and retried next cycle: a far-future
  timestamp would otherwise win last-writer-wins over every honest edit until
  the clock caught up. A correctly-synced cluster never approaches this.
- **After [restoring a backup](docs/backups.md#with-several-sites)** of a site there is nothing to do. It gets back what the
  other sites know of its changes since the backup, and what people do there before it has
  reached them isn't lost either. Only changes no other site had received yet are gone.
  The log then says that this site numbers its changes under a new name, such as
  `london~20261224061500`, which appears in the replication data only.
  The same goes for a site that lost its database and starts empty with its old id.
  This relies on the site's clock: if it is behind after the restore, or was ahead
  before it, let the site sync with its peers before anyone uses it.
  In 0.10.1 and earlier, let a restored site sync with **all** its peers before anyone uses it: what is
  written earlier may never reach them, and the site may miss some of its own changes.
- Site ids are forever: never give two running sites the same one.
- Adding a site later: start it empty with a new id and a peer — done. If it is
  started with the *wrong* `Harpo__MasterKey`, the first sync whose password
  data it cannot decrypt halts replication with a clear error on the
  **Administration** page (shown as that peer's last error) rather than quietly
  filling up with unreadable data — fix the key and restart. Let a new site
  sync from a peer before creating passwords on it, so its key is proven against
  the cluster's data first.
- **Group admins across sites.** Within a site, a group can never lose its
  last admin. Two sites that are out of contact can, however, each demote or
  remove the *other's* admin; both changes were valid where they were made,
  and replication keeps both. Harpo does not promote anyone automatically —
  in a password manager that would be a privilege nobody granted. Instead the
  group keeps working for its members, shows a notice, and is listed under
  **Administration → Groups without an admin**, where a site administrator
  appoints one (which replicates like any other change).

## Encrypting the database file

Passwords, 2FA secrets and notes are always AES-256-GCM encrypted, but the rest
of the SQLite file (entry and group names, URLs, usernames, membership, the audit log) is plaintext by default —
protect it with disk encryption, or turn on **full-file
encryption** (in the SQLCipher 4 format):

```yaml
Harpo__DatabaseKey: "…per-site secret…"
```

- **Existing databases are migrated automatically**: on the next start Harpo
  detects a plaintext file and encrypts it in place (and cleans up the WAL
  sidecar files, which would otherwise still hold plaintext pages). This writes
  a second copy of the file first, so it needs at least the database's size free
  on the volume, and up to twice that if entries hold a lot of text. If there isn't
  enough, Harpo stops with an error, and your data stays as it was. With `restart: unless-stopped`
  it tries again on each restart until there is room. The file's folder must be
  mounted as a folder, because a file mounted on its own cannot be replaced.
- **Check that it worked** in the **This site** panel of the Administration page,
  which shows what Harpo read from the file when it started, or in the log, where
  Harpo says on every start whether the file is encrypted (at Information level,
  so not if you log warnings only). A key that arrives blank (for example
  `${HARPO_DATABASE_KEY}` with the variable unset) counts as no key: the file
  stays unencrypted and the log carries a warning.
- The key is **per-site** — unlike the master key it does not need to match
  other sites, and replication is completely unaffected.
- **Any text works as a key**, and the longer and more random, the better. Two forms
  are taken as the encryption key itself, not as a passphrase: `x'…'` around 64
  hexadecimal characters, as in SQLCipher, and the same characters after `raw:`. Don't
  start a passphrase with `raw:`. Harpo refuses it, and says what to do if a database
  already uses one, unless exactly 32 or 48 characters follow: those are taken as the
  encryption key too, as they always were.
- **Rotate keys** by setting `Harpo__PreviousDatabaseKey` to the old key next
  to the new `Harpo__DatabaseKey` for one start (the file is rekeyed in place;
  then remove the previous key from configuration). This needs free space too. Keep
  the old key until the log says rotation is complete, or that the previous key is
  no longer needed: if it could not finish, Harpo stops with an error and the old
  key still opens the file. Don't combine this with removing encryption: rotate first, then
  remove it on a later start.
- **Remove encryption** deliberately by adding
  `Harpo__RemoveDatabaseEncryption: "true"` alongside the current key for one
  start. A missing or wrong key never silently falls back — Harpo refuses to
  start with a clear error instead. A full or read-only volume is reported as
  that, not as a wrong key.
- **Only one Harpo may use a database file**, including during an upgrade, so stop the
  old container before starting a new one on the same volume. A running Harpo holds a
  lock on an empty `harpo.db.lock` beside the database. A second one waits up to 30
  seconds for it, then stops with a message saying why, without touching the file. So
  a rolling update that starts the new container before stopping the old one won't
  come up. The lock file stays there and is safe to leave; the lock goes when Harpo
  stops, however it stops. Don't delete it while Harpo runs: a script of yours
  that removes `harpo.db*` should stop Harpo first, or a second one could start beside
  it. Older versions don't take this lock, and some filesystems ignore it, such as a
  Docker Desktop bind mount or some network shares. Harpo logs a warning when it can
  tell, but it can't when a network share keeps locks to one host (NFS mounted with
  `nolock` or `local_lock`, or SMB with `nobrl`), so never run two Harpos on one
  database from different hosts, for example as two Kubernetes pods. In those cases a
  key change still stops if a running Harpo has the file open, but not if one starts
  just as the change begins, or during it: that one would write to a file that is no
  longer there and lose it all.

Be clear about what this buys: it protects *copied files* — stolen volumes,
disk images, copies of the database made by other tools. Harpo's own
[backups](#backups) are always encrypted, with a key worked out from the master key: they
don't need this key, and whoever has the master key can read names, usernames and the audit
log in them. An attacker on the live host can read the key
from the container environment, exactly like the master key. It covers the
database file only, not the cookie keys in `/data/keys` next to it (those are
encrypted under the master key). It is defence in
depth, not a new trust boundary. It also only covers the file from now on:
turning it on later does not reach older backups or disk snapshots, or the blocks
of the old plaintext file left on the disk, so replace or destroy those if they
matter.

Implementation: since 0.8.0 the bundled SQLite is
[SQLite3 Multiple Ciphers](https://utelle.github.io/SQLite3MultipleCiphers/),
which replaced the SQLCipher community build when Harpo moved to .NET 11. Harpo
uses it in the SQLCipher 4 format, so the file format has not changed: files
written by 0.7 open as they are, 0.7 opens files written by 0.8 (going back is
a matter of changing the image tag), and the `sqlcipher` command-line tool
reads backups with `PRAGMA key` as before. With SQLite3 Multiple Ciphers' own
tools, select the format before the key (`PRAGMA cipher = 'sqlcipher';
PRAGMA legacy = 4;`), or they use their default cipher and report the file as
not a database. Without a key it behaves like stock SQLite. Encrypting and
decrypting still make a second copy, now with SQLite's `VACUUM INTO`, and swap
it in once it has been checked; rotating a key rekeys the file in place.

## Rotating the master key

If the master key is ever suspected compromised (or policy demands periodic
rotation), Harpo re-encrypts every stored secret under a new key without
downtime. The mechanism: `Harpo__MasterKey` is always the **active** key — all
encryption and fingerprints use it — while `Harpo__PreviousMasterKeys__0..N`
holds old keys that are still accepted for **decryption only**. Whenever
previous keys are configured, each site re-encrypts its local data under the
active key at startup, and rows arriving from not-yet-rotated peers are
re-encrypted as they arrive.

Single site:

1. Set `Harpo__MasterKey` to the new key, put the old key in
   `Harpo__PreviousMasterKeys__0`, restart. The log reports how many values
   were re-encrypted, and the admin page shows a rotation banner.
2. Remove `Harpo__PreviousMasterKeys__0`, restart. Done.

Replicated sites — same idea, staged so reveals never fail anywhere:

1. **Stage:** on every site, add the *new* key to `Harpo__PreviousMasterKeys`
   (keeping the old `Harpo__MasterKey`) and restart. Every site can now read
   both generations.
2. **Flip:** site by site, swap — new key becomes `Harpo__MasterKey`, old key
   moves to `Harpo__PreviousMasterKeys__0` — and restart. Each flipped site
   re-encrypts its local copy; mixed old/new sites keep working together.
3. **Finish:** once all sites are flipped and replication has caught up
   (admin page → peers all green), remove `Harpo__PreviousMasterKeys`
   everywhere and restart. The admin banner disappears.

Details worth knowing:

- **Wrong keys fail loudly.** Each site keeps an encrypted canary value and
  validates the configured key against stored data at startup; a key that
  matches nothing refuses to start rather than serve an unreadable vault.
- Password history is append-only and never replicates updates, so each site
  re-encrypts **its own copy** — ciphertext bytes differ per site after
  rotation (GCM nonces are random), but plaintexts and fingerprints are
  identical everywhere. Reuse-detection fingerprints are recomputed under the
  new key during the sweep. 2FA secrets and notes are re-encrypted the same way.
- The sweep never touches replication stamps: rotation generates **zero
  replication traffic** (just one `key.rotate` audit event per site).
- **Backups made before the change still need the old key.** Keep it for as long as you
  keep them, but not in the configuration. To restore one, set it as a previous key again.
- Offline devices are unaffected — snapshots are protected by each user's
  offline passphrase, not the master key, and refresh on their normal schedule.
- The rotation is audited (`key.rotate`, with counts — never key material).
- This rotates the **master key** (what encrypts passwords). The database
  *file* key has its own, separate rotation — see `Harpo__PreviousDatabaseKey`
  above.

## Audit log

![Administration page with audit log](docs/screenshot-admin.png)

Harpo records the events that matter for a password manager — the ones no other
record captures:

| Action | Recorded when |
| --- | --- |
| `password.reveal` / `password.copy` | someone views or copies a current password. Filling one in with the browser extension is a copy as well; the detail says so, and at which website (never for a personal vault) |
| `totp.reveal` | someone gets the one-time code of an entry, on Harpo's pages or with the browser extension |
| `extension.connect` / `extension.disconnect` | someone connects the browser extension, or disconnects it (not recorded when it ends together with the session) |
| `revision.reveal` / `revision.copy` | someone views or copies a historical password value |
| `offline.sync` | a device downloads an offline snapshot (a bulk decrypt) |
| `vault.export` | someone downloads a vault as a CSV or JSON file (a bulk decrypt; counted under *Reveals*) |
| `site.export` | a site admin downloads every shared group as one archive (target *all groups*, with the format and the group and entry counts, never a name; counted under *Reveals*) |
| `vault.import` | entries are created in a vault from an imported file (with created/skipped/failed counts) |
| `entry.delete` / `group.delete` | something is deleted |
| `entry.purge` | a deleted entry is purged (erased for good, on every site) |
| `bin.empty` | every deleted entry of a vault is purged at once (target the vault, detail the count) |
| `group.purge` | a deleted group is purged, with every entry in it (detail the count) |
| `member.add` / `member.remove` / `member.role` | group access changes |
| `personal.takeover` | a site admin converts someone's personal vault into a group |
| `icon.add` / `icon.delete` | the custom icon catalogue changes |
| `backup.make` | a site admin makes a backup with the button (the nightly ones are only in the container log) |
| `backup.failure` | a backup fails (only the first time, until one has worked again), or there is none from before an upgrade; with the reason |
| `backup.restore` | the site starts for the first time after a backup was restored |
| `account.codes` | someone's one-time codes for signing in are set up, moved to another app, turned off or removed, or get new recovery codes; or a wrong code or password is given to do that |
| `login.success` / `logout` | someone signs in or out (the detail says if a one-time or recovery code was used) |
| `login.failure` | a name and password are refused: wrong, or right but the account is outside `SearchBase` (the name is stored only if it is an account Harpo knows — see below); or the password is right and the one-time code wrong |
| `login.blocked` | an account or a client address reaches its limit of failed sign-ins, or someone's one-time codes that of wrong ones; once per block, not per refused attempt |
| `sso.link` | someone gets a username through single sign-on: at their first sign-in, by proving it with their old password, or because a site admin says so (the detail says which, and what went with the name) |
| `sso.keep` / `sso.unlink` | a site admin says whose a username is, or takes it away from someone who uses single sign-on |
| `sso.refuse` | someone the provider let through gets no username, with the reason |
| `session.ended` | Harpo ends someone's sessions by itself: the account was disabled in the directory, its site-admin role changed, the single sign-on settings changed, or it could not be re-checked before the grace period ran out — `directory unreachable`, or `not re-checked in time` if the directory was not seen to fail, as after Harpo itself was stopped (ordinary expiry is not recorded) |

Each event stores who, when, what (denormalized names, so the trail outlives
renames, deletions and purges — the audit trail itself is never purged), the
site it happened on, and a best-effort client address. Events are **append-only and replicate between sites** like password
revisions, so every site's admins see the whole organisation's trail on the
**Administration** page, newest first and 50 events a page. A search over the person,
action, target, detail and address runs across the whole trail, not just the page shown. It can be narrowed to a category —
*Reveals*, *Changes*, *Deletions*, *Sign-ins*, or *Background* (routine events such as
offline syncs and report views) — and a run of the same person doing
the same thing to the same object from the same address is folded into one row with a count, so
routine activity doesn't bury the events you are looking for.

Controls:

```yaml
Harpo__Audit__Enabled: "false"     # stop recording on this site
Harpo__Audit__RetentionDays: "90"  # hard-delete older events (default 365; 0 = keep forever)
Harpo__Audit__SignIns: "false"     # record no sign-in events: none of the login.*, logout and session.ended rows above
```

**Sign-ins are personal data.** With the default settings the log shows site
admins when each person signed in and out and from which address, for a year.
Tell people, and shorten the retention or turn sign-ins off if that is more than
you need. Two limits apply to the attempts that fail, because anyone who can
reach the sign-in page can cause them:

- **What was typed is stored only if Harpo knows that account** (it has opened
  Harpo, or has been added to a group). Anything else is recorded as
  `(unknown account)`: people type their password into the username box, and
  audit events are copied to every site and cannot be edited. The name is the one
  typed, so it is a lead and not proof: someone who signs in with a UPN whose
  prefix is not their account name shows as unknown when they mistype their
  password. So does a name given with a domain other than `Auth__Ldap__UpnSuffix`
  (or, as `DOMAIN\name`, its first label), since it may be someone else, but the
  detail then says which account the name matches.
- **Only so many failures and blocks are recorded per site.**
  - In an hour: 10 failures and 10 blocks for each account Harpo knows, 200 of each
    for attempts that match no account, and 200 blocks of addresses.
  - In a day: 2,000 for all known accounts together, after which only the first
    against each account is recorded, and 1,000 for everything else.

  One more event says when a limit was reached, and the container log still has the
  rest, with account and address. Attempts with made-up names therefore cannot hide
  those that give a real account's name, and an attack that never stops adds at most
  about 3,000 events a day (roughly 300 MB a year), plus one for each account.
  Successful sign-ins are never left out.

The toggle governs *recording on that site*; events already recorded (or
replicated from other sites) remain visible. Retention purges run daily per
site. Recording is fail-open by design: an audit-write failure is logged loudly
but never blocks the user's operation. Password *changes* aren't audit events —
they're already permanently attributed in each entry's revision history.

## Personal vaults

A team password manager still ends up holding passwords that belong to one
person — the account only they use, the recovery codes for their own 2FA. So
everyone gets a **personal vault**: created the first time they open the vault
page, shown above their groups, and otherwise an ordinary place to keep
entries (history, 2FA codes, trash, the offline copy all work).

What makes it personal:

- **Only its owner can open it.** It has exactly one member and no settings:
  nothing to rename, nobody to add, nothing to delete. Site admins, who see
  every group, cannot see inside a personal vault, and the admin pages that
  list groups by state leave personal vaults out.
- **The audit log keeps the names to the owner.** Reveals, copies, deletions
  and 2FA events in a personal vault are recorded like any other — who, what
  kind of action, when, from where — but the entry is described only as *an
  entry in a personal vault*.
- **The health report counts, but does not name.** A personal password that
  matches one in a shared group shows up to the shared group's admins as
  "+1 outside your groups", never as an entry.
- **Replication treats it like any group**, so a user has the same vault on
  every site; two sites that first see the same person while out of contact
  create the same vault, not two.

**When someone leaves.** Company accounts kept in a personal vault must not
leave with their owner, so a site admin can **take the vault over** from the
Administration page: it becomes an ordinary group with the admin as an admin
of it. An administrator cannot take over their own personal vault — that would
only show its passwords to every other site admin — so their own row is marked
*you* instead. This is deliberately not quiet — it is one-way, recorded in the audit
log as `personal.takeover`, and the former owner keeps their membership, so if
they are still around they see exactly what happened. Their next visit gives
them a fresh, empty personal vault.

**Read this honestly.** "Only its owner" is enforced by Harpo's access checks,
the same way group membership is. Whoever holds the master key and the
database — the people who run the server — could read a personal vault the
way they could read any group; Harpo is a trusted-server design (see
"Security model"), and a personal vault is private from colleagues and
administrators, not from the operator.

## Purging

Deleting is the everyday, undoable operation: a deleted entry sits in its
vault's **Recently deleted** list, history and all, until someone restores it.
Nothing is purged automatically. **Purge** is the one way to remove something
for good — for a secret pasted into the wrong vault, or test data that must
not linger — without resetting the site.

**What it erases.** Purging a deleted entry deletes every revision of its
password (the whole history: ciphertext, reuse fingerprint, strength score)
and blanks the entry's encrypted notes and 2FA secret and its name, URL,
username and icon. **Empty recycle bin** does that to every deleted entry of
a vault in one operation (thousands at once are fine; the page shows a
spinner). Purging a **deleted group**, from the Administration page, purges
every entry in it — deleted or not, since they would come back with the
group — and blanks the group's name and description; it is no longer listed
and can no longer be restored. Only what is already deleted can be purged.

**Who may.** In a shared group, its admins and the site administrators; in a
personal vault, its owner and nobody else (site administrators included, as
everywhere). Members and viewers can delete and restore, but not purge.
Deleted groups are purged by site administrators, who alone see them. Every
purge also requires a live session, like every other action.

**Final, and replicated.** The entry (or group) row stays behind as an empty
tombstone with fresh replication stamps, so every site learns of the purge,
and the tombstone wins over every version of that row that is not purged,
whatever its timestamp: a site that had not heard of the purge yet cannot
bring the entry back — a restore or an edit made there concurrently loses,
everywhere. A site that receives a purge erases its own copy and deletes its
own revisions of the entry, and never stores a revision of a purged entry
that arrives later (from a site that has not heard yet), in whatever order
rows arrive. When a purge beats a version that is *newer* than it, the
purging site re-issues its tombstone with a newer stamp, so that sites that
only know last-writer-wins (older versions, below) take it too.

**Bytes, not just rows.** Deleting or blanking a row does not remove its
bytes: SQLite leaves them in the pages it freed and in its write-ahead log.
After a purge commits, the site rewrites its database file (`VACUUM`) and
empties the log, as it does after encrypting notes; a site that received a
purge by replication does the same a few seconds later (once, however many
batches the purge arrived in). Other writes on the site wait while the file
is rewritten, which takes time in proportion to the size of the database, not
of the purge: emptying a 5,000-entry recycle bin took about a second, rewrite
included, in the test suite. If the rewrite cannot run (a full disk, a reader
holding the log), it is retried every few minutes and at the next start.

**Audit.** `entry.purge` for each entry purged on its own (named as deletions
are: "an entry in a personal vault" in a personal vault), one `bin.empty` for
emptying a recycle bin (target the vault, detail the count), and
`group.purge` for a group (detail the count). The audit log itself is never
purged, so an earlier event that named the entry — its deletion, in a shared
group — still names it.

**What a purge cannot reach.** Backups made before it still contain what was purged,
until Harpo deletes them: with the default settings after about four weeks. The dialog
names the date for this site; other sites have backups of their own. Harpo doesn't delete them
early, or one purge by an intruder could destroy every way back. Some files it never deletes, such as
the database set aside by a restore: the [backup guide](docs/backups.md#what-to-know-about-safety)
lists them. A purge doesn't reach copies that left Harpo
either: exported files, backups that you or a tool have taken elsewhere, volume snapshots, and
the offline copy on a device that has not refreshed since the entry was deleted (offline
copies hold only live entries, so the next refresh drops it).

**Mixed versions (upgrading from 0.6.0 or earlier).** A site still on an older
version keeps replicating: it ignores the purge flag it does not know, and
takes the blank tombstone by last-writer-wins, so its copy of the entry's
name, URL, username, notes and 2FA secret is blanked too. **But it cannot
erase its own copy of the password history until it is upgraded**, and its
users could still restore the blank entry there and see that history. Rows
from such a site never undo a purge on an upgraded site (they carry no flag,
and a row without the flag never replaces a tombstone), and a tombstone that
passes through it, which loses the flag on the way, is still recognised on the
other side (a deleted entry or group with no name is only ever a purge: Harpo
has always required names). The first start after upgrading finishes the
purges the site received while older and rewrites its file. Upgrade every
site before relying on purge.

## Import and export

Moving to Harpo, or keeping a copy elsewhere, means files. Both directions
work on the vault that is open on the vault page.

**Import.** *Import…* in the vault's toolbar, for anyone who may add
passwords there (members and admins of a group, a personal vault's owner).
It takes a CSV file (`.csv` or `.txt`, comma- or semicolon-separated, up to
5 MB, 5,000 rows and 200 columns) or a JSON file exported from Harpo. The file is read in
memory on the server and never written to disk. Harpo recognises the column
names that Bitwarden, 1Password, KeePass/KeePassXC, LastPass and Chrome/Edge
write, so their exports need no clicks; the dialog shows the first rows
(passwords and 2FA secrets masked) with a drop-down per column to change the
mapping before anything is created. Folder or group columns are shown but not
used: everything goes into the open vault. Each row is checked like the
entry editor checks a new entry — a name and a password are required, a 2FA
secret must be a valid base32 seed or `otpauth://` link — and a row that
fails is listed with its line number and the reason while the rest are
created. By default a row whose name and username (ignoring case) already
exist in the vault is skipped. Imported entries are ordinary entries: a first
revision by the importer, replicated, in the health report and the offline
copy. Each import is audited once as `vault.import` with the counts.

An imported entry's id comes from the vault, its name and username (ignoring
case and surrounding spaces), and its first revision's id from the keyed
fingerprint of the password, rather than at random. So importing the same file
on two sites that can't reach each other makes the same entries on both, and
they merge into one set when the sites reconnect. If the two files disagree on
a password, the entry keeps both in its history and the later import's is
current, as with any two changes made apart. Ids already used in the vault,
by live, deleted or purged entries, are passed over, so importing again after
a delete makes a new entry and leaves the deleted one in the bin. Older
versions of Harpo make random ids, so the merge needs the importing sites to
be on a version that does this.

**Export.** *Export…* in the same toolbar downloads the vault as a file:

- **CSV** with Bitwarden's column names (`name,login_uri,login_username,login_password,notes,login_totp`),
  which most password managers — and Harpo — import. UTF-8 with a byte order
  mark so Excel reads it correctly. Any cell starting with `=`, `+`, `-`,
  `@`, a tab or a carriage return is prefixed with an apostrophe so a
  spreadsheet does not run it as a formula (a value that already begins with
  an apostrophe gets a second one, so the two cases stay distinct). Harpo's
  import recognises its own export by the header and takes that apostrophe
  off again, so a round trip is exact; a file from any other manager is
  imported exactly as written. Other managers may keep the apostrophe (a
  password beginning with `-`, for example, would then need fixing by hand
  there).
- **JSON**, Harpo's own format: every field including the icon, plus the
  vault's name and where and when it was exported. For moving entries
  between Harpo vaults or sites.

Only current values are exported — passwords, 2FA secrets and notes; no
history. A value this site cannot decrypt is left empty, a line at the start of
that entry's notes says which, and the audit log and the server's log count
them; an offline copy does the same. Who may export: a personal vault's owner (and nobody else — a site
admin's rights stop there, as everywhere), a group's admins, and site
admins. Members and viewers reveal passwords one at a time, each audited; a
bulk copy is a group admin's decision.

**Read this before allowing it.** An export is a file of every password in
the vault, in plain text, that leaves Harpo's control the moment it is
downloaded. Harpo treats it like the offline snapshot, its only other bulk
decrypt: the download (`GET /api/vault/{id}/export?format=csv|json`) needs a
live session, checks the rights again, allows one export per user every 10
seconds, is sent with `Cache-Control: no-store`, and is refused when the
request comes from another site's page (so a link elsewhere cannot drop a
file into someone's downloads). Every export is audited as `vault.export`
with the format and the entry count, in the *Reveals* category. The dialog
tells the user the file is unencrypted and should be deleted after use. In a
personal vault both events describe the target only as *a personal vault*.
To remove the feature, set:

```yaml
Harpo__Export__Enabled: "false"   # no Export button; the endpoint answers 404
```

Import is not affected by the switch.

**Export all groups (site administrators, off by default).** For a
migration or an offline backup of the shared passwords, a site admin can
download every shared group at once from the *Export* section of the
Administration page. It is the riskiest thing Harpo can do — every shared
password on the site, in plain text, in one file — so it is opt-in:

```yaml
Harpo__Export__AllGroupsEnabled: "true"   # needs Harpo__Export__Enabled as well (the default)
```

While either switch is off the Administration page says how to enable it and
the endpoint answers 404. When on, *Export all groups…* shows how many groups
and passwords the archive will hold (counted without decrypting anything),
the same plain-text warning as a vault export, and a CSV or JSON choice. The
download (`GET /api/admin/export?format=csv|json`) is a zip with one file per
live group — exactly the file that group's own export gives, so each imports
back into a Harpo vault unchanged — and a `README.txt` saying what the
archive is, when, by whom, from which site, that it is unencrypted, and which
group went into which file. Groups with no passwords are there as empty
files; deleted groups and deleted entries are not. **Personal vaults are
never included, counted or named** — the exporting admin's own included
(they export it from their vault); a vault a site admin has taken over is an
ordinary group by then, and is. File names inside the zip are made from the
group names with path separators, `..`, control and reserved characters
removed, cut to 100 bytes, and numbered when two collide (`Ops.csv`,
`Ops (2).csv`), so the archive extracts safely anywhere.

The endpoint makes the same checks as a vault export, in the same order —
both switches (404), a request from another site's page (403), the format
(400), a live session (401), the site admin role as the session holds it
(403; a group admin is not enough) — then allows one archive per user a
minute (429 with `Retry-After`), builds it in memory (never on disk), records
exactly **one** `site.export` event (target *all groups*, detail such as
`CSV, 12 groups, 340 entries`) and sends it with `Cache-Control: no-store`.

## 2FA codes (TOTP)

Shared accounts often have 2FA, and then the *second factor* becomes the thing
the team can't share cleanly. Harpo entries can store the authenticator secret
— paste either the bare base32 seed or the full `otpauth://` URI from the
provider's "can't scan?" link into the entry editor. Entries with 2FA show a 🕐
chip in the vault; clicking it reveals the current code with a countdown,
refreshing at each rollover and hiding itself after two minutes.

- Codes are RFC 6238 (SHA-1/256/512, 6–8 digits, custom periods all honoured)
  and generated **server-side** — the seed never reaches the browser online.
  The implementation is dependency-free and pinned by the RFC's official test
  vectors.
- Seeds are AES-256-GCM encrypted like passwords, replicate with the entry,
  and are included in the encrypted **offline vault** snapshot, where codes are
  generated locally via WebCrypto — an outage is exactly when you need
  break-glass access *including* the second factor.
- Viewers can see codes (read access); setting or removing a seed needs write
  rights and lands in the audit trail (`totp.change`). Showing codes is audited
  as `totp.reveal`, deduplicated to one event per viewing rather than one per
  30-second tick.

Be clear-eyed about the trade-off: storing the password *and* its second factor
together collapses that account's 2FA to one factor for anyone who compromises
the group. For shared accounts the realistic alternative is seeds in
spreadsheets and screenshots — unencrypted, unaudited, unmanaged — so Harpo is
the better home for them. Keep personal high-value 2FA on a separate device.

## Server-level icon catalogue

Beyond in-app uploads, admins can manage the catalogue from the deployment
itself: mount a folder of images at the path in `Harpo__Icons__ImportPath`
(the container defaults to `/data/icons`) and Harpo imports them at startup —
or on demand via the **Import now** button on the Administration page:

```yaml
    volumes:
      - ./icons:/data/icons:ro
```

- A filename that looks like a hostname (`gitlab.com.png`) both names the icon
  and **attributes it to that host**, so URL matching works out of the box.
- Icon identity derives from the file's content hash, which makes the import
  fully idempotent: restarts add nothing, the same folder mounted on several
  sites **merges into one icon** under replication instead of duplicating, and
  an icon an admin deleted in the UI **stays deleted** across restarts (the
  tombstone carries the same identity).
- Imported icons show `server` as their uploader, are audited like any other
  catalogue change, and replicate org-wide — so in practice one site carries
  the folder and every site gets the catalogue.
- Non-image files are ignored; invalid or oversized images are skipped with a
  logged warning, never a failed startup.

## Vault health report

![Vault health report](docs/screenshot-health.png)

The **Vault health** page (sidebar) grades password hygiene:

- **Weak** — a dependency-free heuristic scores every password 0–4 at write
  time (length/variety entropy, penalties for common passwords, repeats, and
  sequences); scores of 0–1 are flagged.
- **Reused** — entries sharing a password are clustered by comparing **keyed
  fingerprints**: an HMAC of the plaintext under a subkey derived from the
  master key, stored next to the ciphertext. Equal passwords → equal
  fingerprints, on every site (the derivation is deterministic), so reuse is
  detected **without decrypting anything** — including reuse across sites.
- **Stale** — passwords unchanged for more than `StalePasswordDays`
  (default 365).

Scope follows responsibility: site admins see the whole vault; group admins
see the groups they administer; nobody sees anyone else's personal vault.
Reuse that crosses out of the caller's scope is shown only as "+N outside your
groups" — names never leak. Report views are
audit events. Rows written before this feature (or replicated from a site
without it) are analyzed lazily the first time a report needs them, without
touching their replication stamps.

### Passwords to rotate

When someone leaves a group, they may still know its passwords. The same page
answers which ones are **still in use**: pick a person (former members included),
or follow the link shown after removing a member. Rotating a password takes it
off the list.

It is worked out on each visit from the password history and the audit log:
passwords the person set, revealed, copied or exported, or that were in a group
they belonged to when they synced an offline copy. Matching uses the
fingerprints above, so it also finds a password that was changed back, and the
same password on an entry they never opened. A **2FA too** mark means they hold
the entry's 2FA secret as well.

When in doubt an entry is listed, and it never calls a password safe: entries
the person could have opened, with no record that they did, are listed
separately. Know its limits:

- It sees no further back than the audit log. Events that expired, or happened
  while recording was off, are missing.
- Sites' clocks can differ a little, so a password someone saw on one site less
  than 5 minutes before it was changed on another stays listed. Changing it once
  more clears it.
- Opening notes is not audited, so recovery codes kept in notes are not tracked.
- Site administrators can open every group without being a member. What they
  opened is listed; what they *could have* opened is every shared password.

Scope is the same as for the rest of the page, so a group admin sees who opened
what in their own groups. Personal vaults are never listed or used for matching.
Opening the report is an audit event (`exposure.report`).

Honesty note on fingerprints: to someone holding the master key they reveal
password *equality* (and enable offline guessing) — but a master-key holder
can decrypt outright anyway, so they add no new exposure. Disable computation
per site with `Harpo__Health__Enabled: "false"` (already-stored analysis
remains until passwords change).

## Configuration reference

All settings can be given as environment variables (`Section__Key` form).

| Setting | Default | Meaning |
| --- | --- | --- |
| `ConnectionStrings__Harpo` | `Data Source=harpo.db` (image: `/data/harpo.db`) | SQLite database location |
| `Harpo__SiteId` | `default` | Unique, stable id of this site |
| `Harpo__MasterKey` | *(required)* | Base64 32-byte key or passphrase; encrypts passwords at rest; identical on all sites |
| `Harpo__PreviousMasterKeys__N` | — | Old master keys still accepted for decryption during a rotation — see "Rotating the master key" |
| `<AnyKey>__File` | — | Read the value of `<AnyKey>` from this file (Docker/K8s secrets) |
| `Harpo__DatabaseKey` | *(empty = off)* | Optional key encrypting the whole database file (SQLCipher 4 format); per-site |
| `Harpo__PreviousDatabaseKey` | — | Set for one start (with a new `DatabaseKey`) to rotate the file key |
| `Harpo__RemoveDatabaseEncryption` | `false` | Set `true` for one start (with the current key) to decrypt the file |
| `Harpo__DataProtectionKeysPath` | *(image: `/data/keys`)* | Where cookie/antiforgery keys persist; the ring is encrypted at rest with `Harpo__MasterKey` |
| `Harpo__Audit__Enabled` | `true` | Record audit events (reveals, copies, deletions, membership changes, sign-ins) on this site |
| `Harpo__Audit__SignIns` | `true` | Also record sign-ins, sign-outs, refused or blocked attempts and sessions Harpo ended on this site (needs `Harpo__Audit__Enabled`) |
| `Harpo__Health__Enabled` | `true` | Compute password fingerprints/strength and offer the vault health report |
| `Harpo__Health__StalePasswordDays` | `365` | Age at which an unchanged password counts as stale |
| `Harpo__Icons__ImportPath` | *(image: `/data/icons`)* | Folder of images imported into the icon catalogue at startup |
| `Harpo__Audit__RetentionDays` | `365` | Hard-delete audit events older than this (0 = keep forever) |
| `Harpo__Backup__Enabled` | `true` | Make backups — see "Backups". `false` leaves those that are there, and Harpo no longer deletes them |
| `Harpo__Backup__Path` | *(empty: `backups` beside the database, in the image `/data/backups`)* | The folder for backups. One that you name has to exist, and user `1654` has to be able to write there |
| `Harpo__Backup__At` | `02:00` | Time of day for backups, in the container's time zone (UTC unless `TZ` is set) |
| `Harpo__Backup__EveryHours` | `24` | Hours between backups, counted from `At`: 1, 2, 3, 4, 6, 8, 12 or 24 |
| `Harpo__Backup__KeepDays` / `KeepWeeks` | `7` / `4` | For how many days one a day is kept, and for how many weeks one a week and those from before an upgrade |
| `Harpo__Offline__Enabled` | `true` | Allow devices to keep an encrypted offline copy of their user's passwords |
| `Harpo__Offline__SnapshotMaxAgeDays` | `7` | Max age of an offline copy before it must refresh from the server |
| `Harpo__Extension__Enabled` | `true` | Allow people to connect the browser extension. `false` also ends the connections there are — see "Browser extension" |
| `Harpo__Extension__AllowedIds` | *(empty)* | Ids of extensions that you have built yourself, separated by commas — see the [guide](docs/browser-extension.md#getting-it) |
| `Harpo__Export__Enabled` | `true` | Allow group admins (and personal-vault owners) to export a vault as a plain-text file — see "Import and export" |
| `Harpo__Export__MinSecondsBetweenExports` | `10` | Per-user cooldown between exports |
| `Harpo__Export__AllGroupsEnabled` | `false` | Allow site admins to download every shared group as one plain-text zip archive (never personal vaults); also needs `Harpo__Export__Enabled` — see "Import and export" |
| `Harpo__Export__MinSecondsBetweenAllGroupsExports` | `60` | Per-user cooldown between all-groups archives |
| `Harpo__Connections__MaxPerUser` | `20` | Interactive connections (roughly: open Harpo tabs) one account may hold at once; `0` = no limit |
| `Auth__Mode` | *(empty)* | `Local` (accounts kept in Harpo), `Ldap`, `Oidc` or `Development`. Empty means `Ldap` if `Auth__Ldap__Server` is set, `Oidc` if only `Auth__Oidc__*` is, otherwise `Local` |
| `Auth__LocalAccounts` | `false` | With `Ldap` or `Oidc`: also allow accounts kept in Harpo, for example an emergency one for when the directory is down |
| `Auth__MinPasswordLength` | `15` | Shortest password accepted for accounts kept in Harpo; not below `8` |
| `Auth__SecondFactor` | `Optional` | One-time codes when signing in: `Off`, `Optional` or `Required`. See "One-time codes" |
| `Auth__RecoverAdmin` | *(empty)* | Username of a Harpo account to let back in: at the next start the log has a code for `/recover`, which sets a new password and makes it an enabled site admin. Remove it afterwards |
| `Auth__DevUsers__N__*` | — | Dev-mode users (`Username`, `Password`, `DisplayName`, `IsSiteAdmin`, `Disabled`) |
| `Auth__SessionHours` | `8` | How long a sign-in lasts: idle time when sliding, total time otherwise. Also the cookie's lifetime |
| `Auth__SlidingExpiration` | `true` | Activity extends the session; `false` ends it `SessionHours` after sign-in however busy |
| `Auth__RevalidateMinutes` | `15` | How often each signed-in account is re-checked against the directory (disabled? admin role changed?); `0` = never |
| `Auth__RevalidateGraceMinutes` | `240` | While the directory cannot be reached, how long past a missed re-check a session survives before it ends |
| `Auth__Ldap__ServiceUser` / `ServicePassword` | *(empty)* | Optional read-only account that makes LDAP re-checks and verified member selection possible — see "Active Directory settings". Required together with single sign-on |
| `Auth__Ldap__PasswordSignIn` | `true` | `false`: with single sign-on, Active Directory passwords only prove who somebody is, once |
| `Auth__Oidc__Authority` | *(empty)* | The provider's address, the part before `/.well-known/openid-configuration`. This and the four after it are required for `Oidc` — see "Single sign-on (OpenID Connect)" |
| `Auth__Oidc__ClientId` / `ClientSecret` | *(empty)* | What the provider gave Harpo. The secret is sent as `client_secret_post` |
| `Auth__Oidc__PublicUrl` | *(empty)* | Where people open Harpo, `https` and without a path. The address to register is this plus `/signin-oidc` |
| `Auth__Oidc__UsernameClaim` | *(empty)* | The claim that names a new person, such as `preferred_username` or `email` |
| `Auth__Oidc__SubjectClaim` | `sub`, or `oid` for Entra ID | The claim with the permanent id, which the provider must never change or give to anybody else: whoever has it is that person, with their passwords. Harpo refuses an email address or a username. Changing the setting makes everybody a new person |
| `Auth__Oidc__AdminClaim` / `AdminValue` | *(empty)* | Whoever has this value in this claim is a site admin |
| `Auth__Oidc__AdminUsers` | *(empty)* | Site admins by username, separated by commas |
| `Auth__Oidc__RequiredClaim` / `RequiredValue` | *(empty)* | Only those with this value in this claim may sign in |
| `Auth__Oidc__Scopes` | `openid profile email` | What Harpo asks for, separated by spaces. Left empty, it adds `offline_access` where a refresh token has to be asked for |
| `Auth__Oidc__Name` | `single sign-on` | What the sign-in page calls the provider |
| `Auth__Lockout__Enabled` | `true` | Brute-force lockout on the sign-in form. One-time codes have a limit of their own that stays on |
| `Auth__Lockout__MaxFailuresPerAccount` | `5` | Failures against one account before it is blocked |
| `Auth__Lockout__MaxFailuresPerIp` | `20` | Failures from one address (any accounts) before it is blocked |
| `Auth__Lockout__WindowMinutes` | `15` | How long failures keep counting |
| `Auth__Lockout__LockoutMinutes` | `5` | How long a block lasts |
| `Replication__Key` | *(empty = replication off)* | Shared secret between sites |
| `Replication__IntervalSeconds` | `15` | How often to pull from peers |
| `Replication__BatchSize` | `2000` | Max rows per origin per pull |
| `Replication__MaxFutureSkewSeconds` | `3600` | Reject a peer's response if any row is dated more than this far in the future (clock-skew/tamper guard; floored at 60) |
| `Replication__Peers__N__Name/Url` | — | Peer sites to pull from |

## Security model (read this)

Found a way around any of this? Please [report it privately](SECURITY.md), not as an issue.

- Passwords, 2FA secrets and entry notes are encrypted with AES-256-GCM before
  hitting the database; the master key comes from configuration/environment
  only. Anyone with both the
  database *and* the key can read secrets — protect the key like a domain admin
  password (Docker secrets, a vault, or locked-down env files). Optionally the
  whole database file can be SQLCipher-encrypted too (`Harpo__DatabaseKey`) so
  copied files expose no metadata either — see "Encrypting the
  database file". Backups that Harpo makes are encrypted as a whole in any case, and the
  master key alone opens them. Both keys can be rotated — see "Rotating the master key".
- Notes are for the things people really keep there — recovery codes, security
  answers — so they get the same treatment as passwords at rest and between
  sites. Unlike a password they are part of what a member sees when opening a
  group, so they are decrypted with the list rather than on a reveal click.
  Every member, Viewers included, reads them in the entry's details view.
  Entry names, URLs and usernames stay plain text in the database (they are
  searched and matched on, across every vault you can see and never another
  user's personal vault; notes and passwords are not searched); turn on file
  encryption if those matter too.
- Password decryption happens **server-side, on explicit reveal/copy actions
  only** — plus deliberate, audited bulk decrypts: the offline snapshot, a
  vault export (see "Import and export", which can be switched off) and, only
  where `Harpo__Export__AllGroupsEnabled` turns it on, a site admin's archive
  of every shared group (never a personal vault) —
  and every reveal is authorization-checked against group membership. This is a
  *trusted-server* design, matching its role as an internal team tool — it is
  not a zero-knowledge/client-side-crypto product.
- **The browser extension gets less than a session.** Its token is kept in the browser's memory and in Harpo
  only as a hash. It opens four requests and nothing else, for what the person can see as a member. A cookie
  opens nothing there, so no website can ask in somebody's name. The token ends with the session, and after 7
  days at most. The extension has no permission for Harpo's address in the browser, so it can't use the
  session's cookie either, unless somebody clicks its icon on one of Harpo's own pages. Harpo checks itself that
  the entry was saved for the website where it is to be filled in. What the extension can't prevent is in its
  [guide](docs/browser-extension.md#what-it-doesnt-protect-against).
- All access control is enforced in the service layer, not the UI.
- **Deleting is not erasing; purging is.** A deleted entry keeps its history
  and can be restored. A purge erases it on every site and rewrites each
  site's database file so the bytes are gone too — but it cannot reach
  exports or a site still on an older version, and backups made before it keep what was
  purged, usually for up to four weeks (see "Purging").
- **Personal vaults are private from colleagues and site admins, not from the
  operator.** The owner-only rule is an access check like group membership;
  the entries are encrypted under the same master key as everything else.
  A site admin can convert one into a group, which is one-way, audited, and
  visible to the owner. With accounts kept in Harpo they can also make a link
  that resets someone's password, and could use it to sign in as them: making
  and using it are audited, and the owner is told. (Whoever can reset AD
  passwords can do the same on an AD site.)
- The AD bind sends the user's password to the DC — use LDAPS (`UseSsl=true`).
  Failed logins are logged; invalid and unreachable-DC cases are distinguished.
- **Who signed in is decided by the directory, not by what was typed.** After
  the bind, Harpo asks the DC which account it authenticated and takes the
  identity and site-admin rights from that account's entry; if that cannot be
  resolved to exactly one entry, the sign-in is refused (see "Active Directory
  settings").
- **Brute-force lockout** is on by default: 5 failures against an account (or 20
  from one address across any accounts) within 15 minutes blocks further
  attempts for 5 minutes — tune via `Auth__Lockout__*`. Only *failures* count;
  an unreachable DC does not. Guesses sent all at once are held to the same
  limits: no more are checked together than there are failures left, and the
  rest wait their turn. While blocked, attempts never reach the
  authenticator, so a password spray also stops generating LDAP binds against
  your domain controllers (and stops feeding AD's own account-lockout counter).
  Inherent trade-off of any lockout: someone who knows a username can
  nuisance-block that account's Harpo sign-in for the lockout period. Behind a
  reverse proxy, set `ASPNETCORE_FORWARDEDHEADERS_ENABLED=true` so the
  per-address limit sees real client IPs rather than the proxy's.
- `Auth__Mode=Development` is for demos and local hacking only. The app logs a
  loud warning at startup while it's active.
- Run the web UI behind HTTPS. The clipboard API also requires a secure context,
  so copy buttons work best over HTTPS (a legacy fallback covers plain HTTP).
- **Every page is sent with a strict Content-Security-Policy**: scripts, styles,
  images and connections from Harpo's own origin only; nothing inline, no
  `eval`, forms post only to Harpo, and no other site may frame it. Blazor
  already encodes everything it renders, so this is the second line — a page
  showing revealed passwords could not run foreign script or send data
  elsewhere even if a way to inject markup were found. A proxy in front of
  Harpo that injects its own scripts or styles (banners, analytics) will be
  blocked by it; that is the policy working.
- **Only signed-in users can open the live connection** an interactive page
  keeps to the server, and one account can hold at most 20 at a time
  (`Harpo__Connections__MaxPerUser`). Each open page costs the server memory
  for as long as it stays open; without a session there is nothing to open,
  and one account — or one runaway browser — cannot exhaust it. A tab over the
  limit loads but does not respond until another is closed.
- **Signing out ends the session on the server, not just in one tab.** Each
  sign-in is recorded server-side and the cookie names that record; every
  request, every reveal, copy or change made from an open page, and the
  offline snapshot API check it is still there. Sign out in one tab and the
  others can no longer reveal anything — an attempt says the session has
  ended — and within 30 seconds they move to the sign-in page, clearing
  whatever was on screen. Sessions end after `Auth__SessionHours` (8) of
  inactivity, or that long after sign-in with `Auth__SlidingExpiration=false`.
  An account **disabled in the directory**, or whose **site-admin membership
  changed**, loses its sessions within `Auth__RevalidateMinutes` (15) plus
  30 seconds — in LDAP mode only when a read-only `Auth__Ldap__ServiceUser` is
  configured, because Harpo binds as the user and keeps no password to ask
  with later. Without one, a disabled account keeps the session it already has
  until it expires or signs out (new sign-ins are refused at once); shorten
  `Auth__SessionHours` if that is too long. If the directory **cannot be
  reached**, sessions carry on and the check is retried every 30 seconds for
  up to `Auth__RevalidateGraceMinutes` (240) past the missed check; after that
  they end, as sign-ins already fail while the directory is down. Sessions are
  per site and survive a restart. What none of this can do is reach an
  offline copy already on a device — see "Offline access".
- **The cookie/antiforgery key ring is encrypted at rest** with the master key
  (it lives in `Harpo__DataProtectionKeysPath`, i.e. `/data/keys`, which
  SQLCipher does *not* cover). So a stolen volume or backup cannot be used to
  forge a session cookie without the master key. Keys written by an older Harpo
  (before this) stay readable and are replaced by encrypted ones as the ring
  rolls; to protect the current key immediately, delete the keys directory once
  (everyone signs in again) and restart.

### Trust between replicating sites

Replication is a **mutual-trust** relationship, by design: every site shares the
same `Harpo__MasterKey` and `Replication__Key`, and merges peers' rows into its
own store. Running a site means trusting the other sites, and the chain is only
as strong as its least-trusted site. Specifically:

- **The replication key is as sensitive as the master key.** A peer presents
  only `Replication__Key` to pull, and a pull returns everything needed to
  replicate: all group/entry names, URLs, usernames, membership, the
  password-reuse fingerprints, and the **full audit log**. Passwords, 2FA
  secrets and notes stay encrypted (the master key is still required to read
  them), but the audit
  log — which is site-admin-only in the UI — is readable by any holder of the
  replication key. Keep it in a secret store, never in a public place, and run
  site-to-site traffic over HTTPS or a private tunnel.
- **The audit log is not tamper-evident across a compromised site.** Events
  replicate like any other row, carrying the origin site, user and time they
  claim. An honest site displays them faithfully; a *compromised* site can write
  events attributed to another site or user, and a site admin with config access
  can set `Harpo__Audit__Enabled=false` to stop recording locally without peers
  being able to tell. Treat the audit log as an operational record among trusted
  sites, not as evidence against one of them.
- **A membership change and a removal can race across a partition.** Access
  control is per-row last-writer-wins. If one site *removes* a member while
  another, out of contact, *edits that same member's role*, the later-timestamped
  edit wins when they reconnect — so a removal can be undone by a concurrent
  benign edit. Re-removing the member replicates normally. (This is the same
  family as the cross-site admin collision noted under "Cross-site replication".)

## Two-site replication demo

Two sites on one computer, to see replication at work. **For trying out only**: the
users are made up, and their passwords and the keys are in the compose file.

```bash
git clone https://github.com/ryanjkendrick/Harpo.git
cd Harpo
docker compose -f docker-compose.multisite.yml up -d --build
```

- Site **alpha**: <http://localhost:8081>
- Site **beta**: <http://localhost:8082>
- Sign in as `alice` / `alice` (site admin) or `bob` / `bob`.

Create a group and a password on alpha, then open beta — within a few seconds the
same data is there. The **Administration** page on each site shows peer health and
the replication high-watermark vector.

## Testing real AD logins — the Samba AD lab

To exercise the genuine LDAP code path (bind, "Who am I?", `sAMAccountName`
lookup, `memberOf` → site-admin mapping) without touching a real domain controller, the repo ships a
lab compose file with a **Samba Active Directory DC**:

```bash
docker compose -f docker-compose.adtest.yml up -d --build
```

The first start provisions a throwaway `HARPO.LAB` domain (takes a minute; the
Harpo container waits for the DC's healthcheck). Then open <http://localhost:8083>
and sign in with a *directory* account:

| Account | Password | Directory state | Result in Harpo |
| --- | --- | --- | --- |
| `ada` | `Passw0rd!` | member of the **Harpo Admins** AD group | site admin |
| `grace` | `Passw0rd!` | regular user | normal user |

Harpo here runs in real `Ldap` mode — the only lab-ism is
`SkipCertificateValidation` for the DC's self-signed certificate. On Linux that
switch works by setting `LDAPTLS_REQCERT=never` (libldap handles TLS and ignores
the .NET certificate callback); with a real DC, leave it off and trust the DC's
certificate properly. The domain data persists in the `samba-data`/`samba-etc`
volumes; `docker compose -f docker-compose.adtest.yml down -v` resets the lab.
Manage lab users with the usual tooling, e.g.:

```bash
docker exec harpo-samba-ad samba-tool user create casey 'Passw0rd!' --given-name=Casey
```

## Development

[CONTRIBUTING.md](CONTRIBUTING.md) says how to send a change.

Needs the .NET 11 SDK (`global.json` asks for 11.0.100 or a later 11.0
feature band).

```bash
dotnet run --project src/Harpo    # dev profile: dev users alice/alice, bob/bob
dotnet test                       # unit suite: crypto, authz, replication, TOTP, …
```

The dev profile (`appsettings.Development.json`) uses a local SQLite file, dev
auth, and a throwaway master key.

### Branching (Gitflow)

`main` holds released code only — every commit on it corresponds to a
published version. Day-to-day work happens on `develop`; features branch off
it as `feature/<name>` and merge back with `--no-ff`. A release is `develop`
merged into `main` and tagged (which publishes the image — see below); an
urgent fix branches from `main` as `hotfix/<name>` and merges into both.

### Continuous integration

Every pull request into `develop` or `main`, and every push to `develop`, runs
`.github/workflows/ci.yml`: the unit suite in Release, a check that the EF
model has no changes missing a migration, and the browser end-to-end suites
(offline vault, interactive UI, sessions, accounts, single sign-on) against sites built
from that commit on the runner. The browser extension's suites run in Chrome and in Firefox, and the
extension is attached to the run as a zip file. It also follows the quick start above with the
shipped `docker-compose.yml`. It needs no secrets, so pull requests from
forks run it too. The multi-architecture image is built only when releasing.

Every Monday `.github/workflows/weekly-check.yml` looks for known vulnerabilities in the
published image and in the packages of the released code, and for a newer .NET than the
image has. A failed run usually means that it is time for a patch release: building the image
again brings the newest .NET and Ubuntu's security updates.

### Releasing

Pushing a version tag publishes the image — the `Release` workflow runs the
test suite, then builds linux/amd64 + linux/arm64 and pushes semver tags plus
`latest` to Docker Hub:

```bash
git tag v0.1.0 && git push origin v0.1.0
```

The workflow needs two repository secrets: `DOCKERHUB_USERNAME` and
`DOCKERHUB_TOKEN` (a Docker Hub access token with Read & Write scope). It can
also be dispatched manually from the Actions tab, which publishes a `main` tag
for testing. Forks: change the `IMAGE` name in
`.github/workflows/release.yml` and in `docker-compose.yml`.

Two things are pinned on purpose and move only by hand. `docker-compose.yml`
names a release line (`:0.12`) rather than `latest`, so a new minor version
means updating that tag as part of the release. And the workflow's actions are
pinned to commit SHAs rather than tags — the file's header says how to update
one.

## Design notes & limitations

- **SQLite, one writer** — each site's container owns its database file; scale-out
  within a site (multiple replicas of one site) is not supported. Multiple
  *sites* are the scaling model.
- **Upgrading from 0.12 to 0.13: people may connect the browser extension.** Nothing has to be set, and
  nothing happens until somebody installs it and connects it. If you don't want that, set
  `Harpo__Extension__Enabled` to `false` before the upgrade.
  - The database gets a table for the connections. Harpo makes a backup before that, unless
    you have switched backups off. Look at the log: if the backup fails, Harpo says so and starts
    anyway. Going back to 0.12 by changing the tag works, too: it leaves the table as it is.
  - Sites on 0.12 and 0.13 replicate with each other in both directions while you upgrade them.
  - Signing in now ends the session that the same browser had before. Another tab that is still open on the older one
    goes to the sign-in page and comes straight back.
- **Upgrading from 0.11 to 0.12: Harpo starts making backups**, the first within a minute of the
  start. Nothing has to be set, and nothing else changes. Four things to know:
  - They take disk space on the volume with the database: about 12 times its size.
  - Purged passwords stay in them for up to four weeks.
  - The master key alone opens them, also at a site that encrypts its database with a key of its own.
  - If you don't want them, set `Harpo__Backup__Enabled` to `false` before the upgrade.

  The database doesn't change, so you can go back to 0.11 by changing the tag. That version leaves
  `/data/backups` as it is, and doesn't delete old backups.
- **Upgrading from 0.10 to 0.11:** nothing changes unless you turn single sign-on on.
  Upgrade every site first: until then nobody new can sign in through the provider. Accounts
  kept in Harpo and people from Active Directory can be carried over. A
  site on `Oidc` cannot go back to 0.10, unless it also has accounts kept in Harpo. One on `Ldap`
  can, once the `Auth__Oidc__*` settings are out: the Active Directory passwords work again there. (On 0.11
  itself they do not while people are linked: see "Together with Active Directory".) Accounts in Active Directory whose end date
  has passed now lose their sessions like disabled ones, with or without single sign-on.
- **Upgrading from 0.9 to 0.10: keep your own compose file** and change only the image
  tag in it. The `docker-compose.yml` here now sets up accounts kept in Harpo, with
  Active Directory as a block to uncomment. If it replaces the file of a site on
  Active Directory, that site stops asking the directory, signs everybody out and shows the setup
  page. Nothing is lost: do not go through the setup, put your settings back and
  restart. With your own file nothing changes for a site on Active Directory, except
  that people may now set up one-time codes (`Auth__SecondFactor=Off` prevents it).
  Upgrade every site before adding accounts or requiring codes, since 0.9 knows
  neither. A misspelt `Auth__Mode` now stops Harpo at the start. A site on Active
  Directory can go back to 0.9, one with only its own accounts cannot.
- **Upgrading from 0.8 to 0.9: set `Auth__Ldap__AdminGroup` if you never did.**
  Up to 0.8 a site that left it out treated any AD group named `Harpo Admins` as
  its site admins; from 0.9 it has none, and says so in the log at every start.
  The shipped `docker-compose.yml` always set it. Check yours before
  upgrading, on every site, since each has its own settings. Nothing is lost if
  you miss it: groups and their admins stay as they are, and site admins are back
  after setting it, restarting and signing in again. Nothing else needs doing:
  there is no schema change, 0.8 and 0.9 sites replicate with each other in both
  directions, and changing the tag back to 0.8 works too. A 0.8 site lists the new
  sign-in events under "Changes".
- **Upgrading from 0.7 to 0.8 (.NET 11)** needs nothing beyond the new tag,
  and the x64 CPU floor above. There is no schema change and the database
  file keeps its format, encrypted or not, so changing the tag back to 0.7
  works too. Sessions survive the upgrade. In a replicated deployment 0.7 and
  0.8 sites replicate with each other in both directions while you upgrade
  them one at a time.
- **Schema** is managed with EF Core migrations, applied automatically at
  startup. Databases created by older Harpo versions (pre-migrations) are
  baselined automatically on first start. When upgrading a replicated
  deployment, upgrade sites one at a time; the replication protocol tolerates
  peers that don't yet know about newer tables.
- **Upgrading from 0.3.1 or earlier: notes become encrypted.** Earlier versions
  stored notes as plain text. The first start on a newer version encrypts them
  in place and rewrites the database file once, so the old text is not left
  behind in the file's free space (the log says how many entries were
  converted; allow for the file being copied once). Nothing replicates because
  of it. In a replicated deployment, upgrade every site: a site still on the
  older version keeps working, but shows notes written by upgraded sites as
  `enc:v1:…` text — leave those alone there, since editing that text destroys
  the note — and its own notes travel in plain text until it is upgraded.
  Going back to an older version after upgrading has the same effect.
- **Upgrading from 0.4.0 or earlier with replication: upgrade every site before
  anyone relies on personal vaults.** A site still on the older version does
  not know what a personal vault is: it treats one as an ordinary group, so its
  site admins can open it there, and if someone edits it there (renames it,
  adds a member) the edit replicates back without the owner mark and the vault
  becomes an ordinary group everywhere. Nothing is lost, but it is no longer
  personal. Once such a site is upgraded it fetches every row from its peers
  once more (the log says so), which restores the mark on vaults it received
  while it was behind; allow for one pass over the peers' data. Upgraded sites
  exchanging rows with each other are unaffected.
- **Upgrading from 0.5.0 or earlier: everyone signs in again once.** Cookies
  issued before server-side sessions existed name no session, so they are
  refused (and cleared) on the first request after the upgrade.
- **Upgrading from 0.6.0 or earlier with replication: upgrade every site
  before relying on purge.** A site still on the older version blanks a
  purged entry's fields but keeps its password history until it is upgraded
  (see "Purging"); the first start after the upgrade finishes the job.
- **LWW granularity** is per row (per entry metadata / per membership); password
  values themselves never conflict because revisions are append-only.
- **Replication consistency.** Each pull response is built inside one read
  transaction, so it is a single snapshot of the database: a peer can never
  receive a later change while missing an earlier one from the same site
  (its watermark would otherwise skip the missing row for good). Merging a
  response and local edits are serialized, so a later local edit is never
  overwritten by an older replicated row.
- **Deleting a group** tombstones the group; its entries stop being visible
  everywhere but their ciphertext and history remain in the database until
  the group is purged (see "Purging").
- Blazor interactive server rendering keeps secrets and crypto on the server;
  revealed passwords transit the SignalR websocket (over your HTTPS).

## License

[MIT](LICENSE) — © 2026 Ryan Kendrick. UI chrome icons are a vendored subset
of [Lucide](https://lucide.dev) (ISC license), inlined as SVG.
