# Plan: more ways to sign in than Active Directory

Status: agreed plan, written 2026-12-22 against 0.8.0. Steps 1 and 2 are in 0.10.0. Step 3
has a design of its own, [oidc-design.md](oidc-design.md), which goes where the two differ.

## Who this is for

Harpo is open source, and today it can only be used properly by people who run Active
Directory. Without it the only option is Development mode, which is for demos. That
shuts out most people who might try it:

| Who | What they have | What they need |
| --- | --- | --- |
| Small teams, clubs, charities, home labs | No directory at all | **Local accounts** |
| Self-hosters with single sign-on | Authentik, Authelia, Keycloak | **OpenID Connect** |
| Cloud-first companies | Entra ID, Google Workspace, Okta | **OpenID Connect** |
| Linux-based organisations | FreeIPA, OpenLDAP, LLDAP | OpenID Connect, or **general LDAP** |
| Companies with AD | AD, sometimes Entra ID as well | What exists now, plus **a second factor** |

This is reasoning, not evidence: nobody has asked for any of it yet. Similar tools
point the same way, though. Vaultwarden supports OpenID Connect, TeamPass lists LDAP and
single sign-on as included, and Passbolt is reported to keep both for its paid
editions. Harpo offering them to everyone would be a real reason to choose it.

## Recommendation

1. **Local accounts with one-time codes, first.** This is the only step that lets
   someone with nothing else try Harpo and keep using it.
2. **OpenID Connect second.** One integration covers all the providers above and brings
   their multi-factor sign-in and passkeys.
3. **General LDAP and security keys later**, when people ask.

Methods can be combined. Existing AD installs keep working with no changes.

## What the code assumes today

- **One class does three jobs.** `LdapAuthenticator` checks the password, re-checks
  signed-in people every 15 minutes, and looks up people being added to groups.
  `Program.cs` picks one class for all three. OIDC can only do the first by itself.
- **The username is the identity.** Memberships, personal vaults, history and audit
  events all store it, and sites match people by it. Whoever arrives as `alice` gets
  Alice's passwords.
- **Sessions are ready.** Cookies, sign-out, expiry and the ended-session checks work
  from a server-side session, however the person signed in.

- **Names are cut at the `@`** when failed sign-ins are counted. That is harmless with
  one AD domain, but with email-style names `sam@a.example` could lock out
  `sam@b.example`. Step 1 fixes this.

So the hard part is not the protocol. It is making sure that a second way in can
never turn one person into another.

## The rule that keeps people apart

A username belongs to one sign-in method. If `alice` is an AD account, nobody can create
a local `alice`, and the reverse.

Identity providers warn against trusting names and email addresses, because they can
change or be reused. They give each person a permanent id instead. Harpo will use both:

- **First sign-in:** Harpo reads the username from a configured claim and stores a
  link: *provider + permanent id → Harpo username*.
- **Every later sign-in:** only the permanent id counts. A renamed person keeps their
  vaults. Someone else who arrives with the same name is refused, and that is audited.
- **A name that already exists in Harpo** is not linked automatically, because that
  would hand over its passwords. `LinkExistingAccounts=true` allows it while moving
  from another method, and should be switched off afterwards. (Changed in the design: people
  prove their old account with its password instead, or a site admin links them.)

The links replicate, so that a name claimed at one site cannot be claimed by someone
else at another. Until replication catches up, two sites could link the same name to
different people. The conflict must block both links until an admin picks one, not let
the latest win.

The full claim value is the username, never just the part before `@`, or
`sam@a.example` and `sam@b.example` would be the same person.

## Step 1: separate the jobs (small, no visible change)

Split sign-in, re-checking and people lookup into separate interfaces, let several
sign-in methods run side by side, and compare whole usernames everywhere.
`login.success` events gain the method used.

It also makes combinations possible, such as signing in through Entra ID with
multi-factor while AD still looks up members and decides who is a site admin.

## Step 2: local accounts and one-time codes (large)

### Accounts

- **First start.** A new install has no accounts. Harpo prints a one-time setup code in
  the container log, and the setup page needs it to create the first site admin.
  Without the code, whoever reached a new server first would own it.
- **Adding people.** Harpo sends no email, so a site admin creates the account and gets
  a one-time link to pass on. It expires, and the person sets their own password.
- **Forgotten passwords** work the same way. If the only admin is locked out, a setting
  used for one start prints a new setup code.
- **Passwords** are hashed with ASP.NET Core's own hasher, with a higher work factor
  than its default of 100,000 rounds. The rule is a minimum length, not required
  symbols. The existing limits on failed sign-ins apply.
- **Accounts replicate**, so one account works at every site. Disabling one ends its
  sessions on that site at once, and on others when the change arrives.
- **Members** are picked from the account list, so nobody is "unverified".

**Personal vaults need care here.** Harpo promises that site admins cannot open
them. An admin who can issue a reset link could use it to sign in as that person. So a
reset is audited, the person is told at their next sign-in, and it does not remove their
second factor; removing that is a separate audited action. An admin willing to do both
still gets in, and the README must say so. The same is true today of whoever can reset
AD passwords.

### One-time codes

These work for local and AD accounts. Off, optional or required for everyone.

- After the password, Harpo asks for a six-digit code. Until it is right there is no
  session, only a short-lived pending sign-in.
- Wrong codes count towards the sign-in limits, and a code works once.
- The secret is encrypted with the master key, replicates, and is included in key
  rotation. Recovery codes are stored as hashes.
- The setup page advises against keeping Harpo's own code in Harpo.

They belong in the same release: some of these installs will be reachable from the
internet, where a password alone is too little for a password manager.

## Step 3: OpenID Connect (large)

A "Sign in with …" button on the sign-in page, using ASP.NET Core's own OIDC handler
(authorization code flow with PKCE). It is a new Microsoft package and no third-party
code. Any provider that supports OIDC discovery should work: Entra ID, Google
Workspace, Okta, Keycloak, Authentik, Authelia, AD FS.

```yaml
Auth__Oidc__Authority: "https://login.microsoftonline.com/<tenant-id>/v2.0"
Auth__Oidc__ClientId: "..."
Auth__Oidc__ClientSecret__File: "/run/secrets/harpo_oidc"
Auth__Oidc__UsernameClaim: "preferred_username"  # no default: must be chosen
Auth__Oidc__SubjectClaim: "oid"               # default "sub"
Auth__Oidc__AdminClaim: "roles"
Auth__Oidc__AdminValue: "Harpo.Admin"
Auth__Oidc__ButtonText: "Sign in with Contoso"
Auth__PasswordSignIn: "false"                 # hide and refuse the password form
```

Details that need care:

- **The password form can bypass multi-factor.** With both ways in enabled, a
  password alone still works. Startup should warn about it, and the server must refuse
  the form, not just hide it.
- **Start sign-in from a link, not a form.** The page's security policy only allows
  forms to post to Harpo itself, and browsers can apply that to the redirect as well.
  A link avoids loosening the policy.
- **Return by query, not by form post.** ASP.NET Core defaults to a form post, which
  needs cross-site cookies. Those fail if the proxy does not tell Harpo it is on HTTPS.
- **HTTPS and the proxy header become mandatory**, or the return address is wrong.
  Check this at startup and say so plainly.
- **Decide who may sign in at all.** With a public provider such as Google, anyone with
  an account there could otherwise get in and create groups. `Auth__Oidc__RequiredClaim`
  and `RequiredValue` limit it to one organisation (Google's `hd` claim). Harpo refuses
  to start with a known public or multi-tenant address and no such limit.
- **Site admin comes from one claim value.** Google sends no roles, so a short list of
  admin usernames in the settings must work too. With Entra ID, prefer an app role: group
  lists are dropped from the token above 200 groups.
- **Matching AD usernames from Entra ID** needs the on-premises account name added
  through a claims policy. Microsoft documents it with restrictions, so test it on a
  real tenant before promising it.
- **Signing out** ends the Harpo session but not the provider's, so one click signs
  you back in. Offer an option to sign out of both.
- **Offline copies** use their own passphrase and are not affected.

### People who leave

OIDC sign-in alone cannot tell Harpo that someone was disabled, so their session would
last until it expires (8 idle hours by default). Harpo should keep the provider's
refresh token, encrypted, and use it for the 15-minute check; if the provider refuses
it, the sessions end. With an AD service account, today's check still works instead.
This ships with OIDC, not after it.

### Adding members

Without a directory to ask, names that have already signed in are suggested and count
as verified. Others can still be typed and are marked "unverified", as today.

## Later, if people ask

| Method | Notes |
| --- | --- |
| Other LDAP servers | The lookup uses AD-only features. Needs configurable attribute names and testing on each server |
| Security keys and passkeys | Better than codes, because they resist phishing. .NET's built-in support is tied to ASP.NET Core Identity and treats a passkey as the first factor, so Harpo would need a third-party library. OIDC users get them from their provider |
| SAML | Most providers that offer it also offer OIDC, and it needs a third-party library |
| Kerberos (automatic Windows sign-in) | Needs keytabs and browser policy. AD FS or Entra ID gives the same result through OIDC |

## If the provider is down

With only OIDC or AD, nobody can sign in, though offline copies can still be read. From
step 2 an operator can keep one local admin account for this. It is a way around the
provider's multi-factor, so it is their choice, it should have a one-time code, and
Harpo does not create one by itself.

## What a public project needs besides code

- **A quick start that is safe to keep.** Today's uses Development mode with
  `admin` / `admin`. It should create a real local account instead.
- **A short guide per provider** for Entra ID, Google Workspace, Keycloak and Authentik,
  with the exact claims to choose. Say which are tested by the project and which come
  from users.
- **Clear errors at startup** for the usual mistakes (HTTPS, return address, missing
  claim), since the person reading them will not know the code.
- **A README that does not lead with Active Directory** once it is one option of several.

## Upgrades and mixed versions

- Existing settings keep their meaning, and AD stays on where it is configured.
- Accounts, links and second factors are new replicated tables. An older site ignores
  rows it does not know but still counts them as received, so upgrading needs a one-time
  re-sync, as personal vaults did. (Built differently for accounts: their tables keep
  their own record of what has been received. See
  [local-accounts-design.md](local-accounts-design.md).)
- Older sites do not enforce new rules. **Upgrade every site before requiring codes or
  turning on a new method**, or the oldest site is the weakest way in.

## Testing

- **Unit:** the identity rules, including the same name from two methods, a second
  person with the same name, a rename, a conflict between two sites, and names that
  differ only by domain. Setup, invitation and reset links: single use and expiry.
- **End to end in CI:** local accounts from an empty install, one-time codes, and
  Keycloak in a throwaway stack, including behind a proxy.
- **By hand before release:** a real Entra ID tenant and a Google Workspace one.

## Suggested releases

| Release | Contents |
| --- | --- |
| 0.9.0 | As planned: sign-in auditing, passwords to rotate, admin group default removed |
| 0.10.0 | Steps 1 and 2: local accounts and one-time codes |
| 0.11.0 | Step 3: OpenID Connect |

## Decided (2026-12-22)

1. **Local accounts come before OpenID Connect.** OIDC serves people who already run a
   provider; local accounts serve everyone else.
2. **New installs use local accounts by default**, in the sample compose file and quick
   start. Installs with AD settings are unaffected.

## Sources

- [OpenID Connect in ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/security/authentication/configure-oidc-web-authentication)
  and the [handler's defaults](https://github.com/dotnet/aspnetcore/blob/main/src/Security/Authentication/OpenIdConnect/src/OpenIdConnectOptions.cs)
- [Cookies refused when HTTPS is not seen behind a proxy](https://github.com/dotnet/aspnetcore/issues/44853)
- [Entra ID: which claims identify a person](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference)
  and [which not to use](https://learn.microsoft.com/en-us/entra/identity-platform/claims-validation)
- [Entra ID: group limit in tokens](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims)
- [Entra ID: customising claims](https://learn.microsoft.com/en-us/entra/identity-platform/reference-claims-customization)
- [Passkeys in ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/security/authentication/passkeys/)
- [TeamPass comparison](https://teampass.net/compare.html) (their own page) and
  [Passbolt review](https://cybernews.com/password-managers/passbolt-review-currentyear-the-open-source-team-password-manager-built-for-control/)
- [Vaultwarden: OpenID Connect](https://github.com/dani-garcia/vaultwarden/wiki/Enabling-SSO-support-using-OpenId-Connect)
- [ASP.NET Core password hasher](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.identity.passwordhasheroptions)
