# Setting up single sign-on

How to connect Harpo to Microsoft Entra ID, Google Workspace, Keycloak, authentik or
Authelia, step by step. What single sign-on does in Harpo, and what happens to people who
used it before, is in the [README](../README.md#single-sign-on-openid-connect); how it looks to
the people who sign in is in the [user manual](user-manual.md#signing-in-and-out).

| Provider | Tested by this project? | Username from | Site admins from | When someone leaves |
| --- | --- | --- | --- | --- |
| [Entra ID](#microsoft-entra-id) | **No**, written from Microsoft's documentation | `preferred_username` | an app role | Session ends within minutes |
| [Google Workspace](#google-workspace) | **No**, written from Google's documentation | `email` | a list of usernames | Session ends up to 8 hours after signing in |
| [Keycloak](#keycloak) | **Yes**, version 26.8, with every change to Harpo | `preferred_username` | a realm role | Session ends within minutes |
| [authentik](#authentik) | **Yes**, version 2026.11, once in December 2026 | `preferred_username` | a group | Session ends within minutes |
| [Authelia](#authelia) | **Yes**, version 4.39, once in December 2026 | `preferred_username` | a group | Session ends within minutes |
| [Another one](#another-provider) | No | depends | depends | depends |

"Not tested" means just that: nobody here has signed in to Harpo with it yet, and the last column says
what should happen according to the documentation. Go through
[Check it before you rely on it](#check-it-before-you-rely-on-it), and please
[open an issue](https://github.com/ryanjkendrick/Harpo/issues) if something is not as it says
here. The providers' pages were read in December 2026, and menus move.

## The same for all of them

1. **Harpo needs an `https://` address** that people open it at, such as
   `https://harpo.example.com`. Only `localhost` can do without.
2. **Register this address at the provider**, exactly so, for each of your sites:

   ```
   https://harpo.example.com/signin-oidc
   ```

3. **Give Harpo the client secret as a file**, not in the compose file itself:

   ```yaml
   services:
     harpo:
       environment:
         Auth__Oidc__ClientSecret__File: "/run/secrets/harpo_oidc"
         # and the settings from the sections below
       secrets:
         - harpo_oidc
   secrets:
     harpo_oidc:
       file: ./secrets/harpo_oidc.txt
   ```

4. **Restart Harpo and read its log.** It says which address to register, who may sign in and
   who is a site admin, and complains about anything that is missing. If it cannot reach the
   provider, it says that too.
5. **Keep a way in for when the provider is down**: set `Auth__LocalAccounts=true`, add an account
   kept in Harpo under *Administration → Accounts*, make it a site admin and give it one-time
   codes. Never use it to answer "Have you used Harpo before?", because that removes it.

Do not add anybody to groups in Harpo by a name they do not have yet, unless nobody else can
get that name at the provider: the first to arrive with it gets it.

**Beside Active Directory** (`Auth__Mode=Ldap`), leave out `Auth__Oidc__UsernameClaim`, `AdminClaim`,
`AdminValue` and `AdminUsers`, and the steps below that are about them. Active Directory decides
those things, and is also what you disable people in. Harpo then does not need `offline_access`
either. See "Together with Active Directory" in the README.

## Microsoft Entra ID

*Not tested by this project.* All of it is in the [Entra admin center](https://entra.microsoft.com).

1. **Register Harpo.** *Entra ID → App registrations → New registration*. Give it a name, choose
   *Single tenant only* and select *Register*. The *Overview* page shows the *Application (client)
   ID*. The *Tenant ID* is under *Entra ID → Overview → Properties*.
2. **The address.** In the app registration, *Authentication → Add Redirect URI → Web*, and enter
   `https://harpo.example.com/signin-oidc`. Upper and lower case count.
3. **The secret.** *Certificates & secrets → Client secrets → New client secret*. Copy the *Value*
   at once, as it is not shown again; the *Secret ID* beside it is not it. It lasts two years at most.
   **Put the day it expires in your calendar**: after it nobody can sign in, and those who
   are signed in are out some four hours later (`Auth__RevalidateGraceMinutes`).
4. **Permissions.** *API permissions → Add a permission → Microsoft Graph → Delegated permissions*:
   tick `openid`, `profile`, `email` and `offline_access`, then *Add permissions* and *Grant admin
   consent*. Once only assigned people may sign in (step 6), they cannot consent for themselves.
5. **Site admins.** *App roles → Create app role*: any display name, *Users/Groups* as the allowed member
   types, `Harpo.Admin` as the value. Entra puts it into the claim `roles`. If you want to
   assign everybody else a role as well, make a second one, such as `Harpo.User`.
6. **Who may sign in.** Go to *Entra ID → Enterprise apps*, select Harpo, and under *Properties* set
   *Assignment required?* to *Yes*. Then add people under *Users and groups*, with the role for the site
   admins. Assigning groups takes Entra ID P1 or P2, and groups inside a group do not count.
   Without this step everybody in your tenant can sign in, guests included.

```yaml
Auth__Mode: "Oidc"
Auth__Oidc__Authority: "https://login.microsoftonline.com/<tenant-id>/v2.0"
Auth__Oidc__ClientId: "<application (client) id>"
Auth__Oidc__ClientSecret__File: "/run/secrets/harpo_oidc"
Auth__Oidc__PublicUrl: "https://harpo.example.com"
Auth__Oidc__UsernameClaim: "preferred_username"
Auth__Oidc__AdminClaim: "roles"
Auth__Oidc__AdminValue: "Harpo.Admin"
Auth__Oidc__Name: "Microsoft"
```

- **Usernames** are usually whole addresses, such as `ben@contoso.com`. Microsoft warns that
  `preferred_username` can change and must not decide what somebody may do. Harpo reads it at the first
  sign-in only; after that it goes by `oid`, which never changes and is never given to anybody else.
- **When someone leaves**, clear *Account enabled* on their user page **and** choose *Revoke
  sessions*. Resetting their password is not enough: Microsoft lets an application such as Harpo
  carry on after that. Taking away their assignment may not end a session that is open either; if
  you need that, disable them, or remove them in Harpo too (*Administration → Single sign-on → Remove…*).
- **One-time codes**: ask for multi-factor sign-in with a Conditional Access policy or security defaults.
- **Errors on Microsoft's own page**: `AADSTS50011` the address in step 2 is not exactly the same;
  `AADSTS50105` the person is not assigned (step 6); `AADSTS65001` or `AADSTS90094` consent is
  missing (step 4). In Harpo's log, `AADSTS7000215` means a wrong secret and `AADSTS7000222` one
  that has expired.

## Google Workspace

*Not tested by this project.* It is for a Workspace or Cloud Identity organisation. Anybody can have
a Google account, so Harpo does not start without `RequiredClaim`.

1. **A project.** Open the [Google Auth Platform](https://console.developers.google.com/auth/clients), signed in with
   an account of your organisation, and select or make a project that belongs to the organisation. Google asks for a few
   details about the application first.
2. **Audience.** Choose *Internal*: only members of your organisation can then sign in.
3. **The client.** *Clients → Create client → Web application*, and under *Authorized redirect URIs* enter
   `https://harpo.example.com/signin-oidc`. Copy the client ID and the secret: Google shows the
   secret only this once. A change to the address can take from minutes to hours to count.

```yaml
Auth__Mode: "Oidc"
Auth__Oidc__Authority: "https://accounts.google.com"
Auth__Oidc__ClientId: "<...>.apps.googleusercontent.com"
Auth__Oidc__ClientSecret__File: "/run/secrets/harpo_oidc"
Auth__Oidc__PublicUrl: "https://harpo.example.com"
Auth__Oidc__UsernameClaim: "email"
Auth__Oidc__RequiredClaim: "hd"
Auth__Oidc__RequiredValue: "contoso.com"
Auth__Oidc__AdminUsers: "ada@contoso.com"
Auth__Oidc__Name: "Google"
```

- **`hd`** is the domain of the person's organisation, and is missing for private accounts. Harpo
  compares it with one value. If you have several domains, Google's documentation does not say which
  one it holds for whom, so try it with somebody from each. If the log says `hd is not contoso.com`
  for people who should get in, single sign-on with Google does not work for them yet.
- **Usernames** are whole addresses. Harpo goes by Google's permanent id after the first sign-in, so
  somebody whose address changes keeps their vault, under the old address. Whoever is given an
  address that somebody used in Harpo before is refused until a site admin decides.
- **Site admins** have to be named, by username in Harpo, because Google sends neither groups nor
  roles. A change of the list signs everybody out once.
- **When someone leaves**, Harpo does not hear of it: Google gives it nothing to ask with
  (no refresh token). They cannot sign in again, but an open session lasts until `Auth__SessionHours` (8)
  after signing in, however busy it is. To end it at once, choose *Remove…* beside them under *Administration →
  Single sign-on*. A smaller `Auth__SessionHours` makes everybody sign in more often.
- **One-time codes**: enforce 2-Step Verification in the Google Admin console.

## Keycloak

*Tested* with Keycloak 26.8, including people who are renamed, disabled or lose a role.

1. **The client.** In your realm, *Clients → Create client*. *Client type* is *OpenID Connect* and the
   *Client ID* `harpo`. On the next page switch *Client authentication* on, and leave only *Standard flow*
   ticked. *Require PKCE* may be on: Harpo always uses it. On the last page, enter
   `https://harpo.example.com/signin-oidc` under *Valid redirect URIs*, without a `*`, and save.
2. **The secret** is on the client's *Credentials* tab.
3. **Site admins.** *Realm roles → Create role*, named `harpo-admin`. Assign it to people under *Users →*
   the person *→ Role mapping → Assign role*, or to a group in the same way.
4. **Send the roles to Harpo.** Keycloak leaves them out of what Harpo reads unless told otherwise. On the
   client's *Client scopes* tab open `harpo-dedicated`, choose *Configure a new mapper* (or *Add mapper →
   By configuration*), then *User Realm Role*. Name it `roles`, enter `roles` as the *Token Claim Name*,
   and see that *Multivalued* and *Add to ID token* are on.
5. **Usernames.** Under *Realm settings → Login*, leave *Edit username* off, as it is in a new realm. Otherwise
   people choose what they are called in Harpo.
6. **Who may sign in** is everybody in the realm. To narrow it down, make a second role, such as
   `harpo-user`, and add the two `Required` settings below. Site admins need that role as well.

```yaml
Auth__Mode: "Oidc"
Auth__Oidc__Authority: "https://keycloak.example.com/realms/<realm>"
Auth__Oidc__ClientId: "harpo"
Auth__Oidc__ClientSecret__File: "/run/secrets/harpo_oidc"
Auth__Oidc__PublicUrl: "https://harpo.example.com"
Auth__Oidc__UsernameClaim: "preferred_username"
Auth__Oidc__AdminClaim: "roles"
Auth__Oidc__AdminValue: "harpo-admin"
Auth__Oidc__Name: "Contoso"
# Auth__Oidc__RequiredClaim: "roles"
# Auth__Oidc__RequiredValue: "harpo-user"
```

- **When someone leaves**, switch their user off. Harpo asks every 15 minutes (`Auth__RevalidateMinutes`), and
  the session ends then. The same goes for *Sign out* in Keycloak and for a role taken away.
- **How long sessions last.** A session in Harpo cannot outlast the one at Keycloak: *SSO Session Max*
  under *Realm settings → Sessions*, ten hours in a new realm. Keep *SSO Session Idle* (30 minutes) longer than
  `Auth__RevalidateMinutes`, or people are signed out in between.
- **`offline_access`** is not needed, and Harpo does not ask Keycloak for it.

## authentik

*Tested* with authentik 2026.11.1, with these settings.

1. **Application and provider.** *Applications → Applications → New Application*. Take `harpo` as the slug: it is
   part of the address below. Choose *OAuth2/OpenID Provider* as the provider type, and then:
   - *Authorization Flow*: `default-provider-authorization-implicit-consent` signs people in without another
     question. The one with `explicit-consent` asks them whether Harpo may know who they are.
   - *Client Type*: *Confidential*, as it is already. Copy the client ID and the secret.
   - *Redirect URIs*: `https://harpo.example.com/signin-oidc`, matched strictly. If you leave it
     empty, authentik takes the first address that comes along.
   - *Signing Key*: keep the one that is chosen, or take another, but **do not leave it empty.** Without one
     authentik signs with the client secret, which Harpo does not accept.
   - *Scopes*, under *Advanced protocol settings*: move the one for `offline_access` over to the selected ones. **It is
     not among them by default**, and without it Harpo cannot ask whether somebody may stay.
   - *Subject Mode*: leave *Based on the User's hashed ID*. **Do not choose the username, the email or the
     UPN**, because whoever is given one of those next would open the first person's vault.
2. **Site admins.** Make a group, such as `Harpo admins`. The scope `profile` sends the names of
   everybody's groups in the claim `groups`.
3. **Who may sign in.** Without bindings, everybody. Bind a group on the application's *Policy / Group /
   User Bindings* tab, such as `Harpo users`, and name it in the two `Required` settings as well:
   authentik looks at bindings when somebody signs in, but not when Harpo asks later whether they may
   stay. Without those settings, somebody who is taken out of the group keeps the session they have. Site
   admins have to be in this group too.

```yaml
Auth__Mode: "Oidc"
Auth__Oidc__Authority: "https://auth.example.com/application/o/harpo/"
Auth__Oidc__ClientId: "<client id>"
Auth__Oidc__ClientSecret__File: "/run/secrets/harpo_oidc"
Auth__Oidc__PublicUrl: "https://harpo.example.com"
Auth__Oidc__UsernameClaim: "preferred_username"
Auth__Oidc__AdminClaim: "groups"
Auth__Oidc__AdminValue: "Harpo admins"
Auth__Oidc__RequiredClaim: "groups"
Auth__Oidc__RequiredValue: "Harpo users"
Auth__Oidc__Name: "Contoso"
```

- **Usernames.** Leave *Allow users to change username* off in the system settings, as it is by default.
  `email` does not work as the username: authentik says of every address that it is not verified, and
  Harpo refuses those.
- **When someone leaves**, deactivate their user: authentik then refuses when Harpo asks, and the
  session ends within 15 minutes (`Auth__RevalidateMinutes`).

## Authelia

*Tested* with Authelia 4.39.28 and users from a file, with these settings. It assumes that Authelia's OpenID Connect provider is
[set up](https://www.authelia.com/configuration/identity-providers/openid-connect/provider/) already, with an
`hmac_secret` and an RSA key under `jwks`.

1. **The secret.** This prints one and its hash:

   ```bash
   docker run --rm authelia/authelia:latest authelia crypto hash generate pbkdf2 --variant sha512 --random --random.length 72 --random.charset rfc3986
   ```

   The hash goes into Authelia's configuration, the secret itself to Harpo.
2. **The client**, in Authelia's `configuration.yml`. Here only the group `harpo-users` gets in, with a second factor:

   ```yaml
   identity_providers:
     oidc:
       authorization_policies:
         harpo:
           default_policy: 'deny'
           rules:
             - policy: 'two_factor'
               subject: 'group:harpo-users'
       clients:
         - client_id: 'harpo'
           client_name: 'Harpo'
           client_secret: '$pbkdf2-sha512$...'
           authorization_policy: 'harpo'
           redirect_uris:
             - 'https://harpo.example.com/signin-oidc'
           scopes: ['openid', 'profile', 'email', 'groups', 'offline_access']
           grant_types: ['authorization_code', 'refresh_token']
           response_types: ['code']
           require_pkce: true
           pkce_challenge_method: 'S256'
           token_endpoint_auth_method: 'client_secret_post'
           revocation_endpoint_auth_method: 'client_secret_post'
   ```

   The two lines with `client_secret_post` have to be there: Authelia expects `client_secret_basic` otherwise,
   and Harpo sends the secret the other way. Without the second, sign-ins that have ended in Harpo stay
   valid at Authelia until they run out. Site admins need to be in `harpo-users` as well.

```yaml
Auth__Mode: "Oidc"
Auth__Oidc__Authority: "https://auth.example.com"
Auth__Oidc__ClientId: "harpo"
Auth__Oidc__ClientSecret__File: "/run/secrets/harpo_oidc"
Auth__Oidc__PublicUrl: "https://harpo.example.com"
Auth__Oidc__UsernameClaim: "preferred_username"
Auth__Oidc__AdminClaim: "groups"
Auth__Oidc__AdminValue: "harpo-admins"
Auth__Oidc__RequiredClaim: "groups"
Auth__Oidc__RequiredValue: "harpo-users"
Auth__Oidc__Scopes: "openid profile email groups offline_access"
Auth__Oidc__Name: "Contoso"
```

- **`Auth__Oidc__Scopes`** is needed because Harpo does not ask for `groups` by itself. Once it is set, Harpo
  asks for exactly what it says, so `offline_access` has to be in it.
- **Do not leave out `RequiredClaim` and `RequiredValue`.** Authelia applies the policy above when somebody signs
  in, but not when Harpo asks later whether they may stay. It says yes even for somebody who is disabled, and
  only leaves out their groups. These two settings are what ends the session then.
- **When someone leaves**, disable them, or take them out of `harpo-users`. The session ends within 15 minutes
  (`Auth__RevalidateMinutes`).
- **Consent.** People have to choose *Accept* each time they sign in to Harpo, because it stays connected
  (`offline_access`). Authelia offers no way to remember the answer then, whatever the `consent_mode`. If you take `offline_access`
  out of `Auth__Oidc__Scopes` and set `consent_mode: 'pre-configured'`, they can have it remembered. But then
  Harpo cannot ask about them any more, and sessions end like [Google's](#google-workspace).
- **How long sessions last.** According to its documentation, Authelia's refresh tokens last 90 minutes unless
  you change `lifespans.refresh_token`. Harpo renews them every `Auth__RevalidateMinutes` (15), so keep that well below.

## Another provider

Any OpenID Connect provider should do if it:

- has a document at `<address>/.well-known/openid-configuration`; the part before that is `Auth__Oidc__Authority`,
- offers the authorization code flow to clients with a secret, and accepts it as `client_secret_post`,
- signs its tokens with a key pair (such as RS256), not with the client secret,
- sends a permanent id that it never gives to anybody else, usually `sub`. If that is another
  claim, name it in `Auth__Oidc__SubjectClaim` **before** the first person signs in, as changing it makes
  everybody a new person,
- sends a username that people cannot change themselves,
- gives a refresh token, for `offline_access` or without being asked. Otherwise sessions end like
  [Google's](#google-workspace),
- refuses to renew it for somebody who has been disabled. Not all do: [Authelia](#authelia) only leaves out their
  groups. If yours is like that, `Auth__Oidc__RequiredClaim` and `Auth__Oidc__RequiredValue` have to ask for one.

One where anybody can have an account needs `Auth__Oidc__RequiredClaim` and `Auth__Oidc__RequiredValue`. Harpo
insists on them for those it knows, but does not know them all.

## Check it before you rely on it

With one ordinary person, one site admin and one who should not get in:

1. The ordinary person signs in, has the username you expect, and has no *Administration* page.
2. The site admin has one, and sees both under *Administration → Single sign-on*.
3. The third is turned away, by the provider or by Harpo.
4. While both are signed in, take the role or group from the site admin and disable the ordinary
   person at the provider. Both sessions end within 15 minutes (`Auth__RevalidateMinutes`) or a
   little more. With Google they do not: see there.
5. Your emergency account gets in with its password and a one-time code.

## If it does not work

Harpo's log says more than the page does (`docker compose logs harpo`).

| What people see | Usual reason |
| --- | --- |
| An error on the provider's own page, about the address or "redirect URI" | The registered address is not exactly `Auth__Oidc__PublicUrl` plus `/signin-oidc` |
| "… did not sign you in." | The provider refused, or they turned back there. Check who is assigned to Harpo |
| "Your account is not one of those that may use Harpo." | They do not have `Auth__Oidc__RequiredValue` in `Auth__Oidc__RequiredClaim` |
| "… did not send what Harpo needs to sign you in." | The claim for the username or the permanent id is missing. The log names it; check the scopes |
| "Your e-mail address is not verified yet." | `UsernameClaim` is `email` and the provider says that the address is not verified |
| "… somebody in Harpo already has your username." | A site admin decides whose it is: *Administration → Single sign-on → Refused* |
| "Signing in did not work." | Often a wrong or expired client secret, or a scope the provider does not allow. If the log mentions `offline_access`, allow it at the provider, or set `Auth__Oidc__Scopes` to `openid profile email` and accept that sessions end after `Auth__SessionHours` |
| "… cannot be reached at the moment." | Harpo's server, not only the browser, has to reach the provider. For a certificate of your own authority set `SSL_CERT_FILE` |
| Somebody is not a site admin though they should be | The log at the start says who is. Check that the claim is sent, and that the value is spelt the same, upper and lower case included |
| Everybody is signed out about four hours after something changed | The client secret expired, or the provider stopped answering |
