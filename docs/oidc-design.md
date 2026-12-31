# Design: signing in with OpenID Connect (0.11.0)

Status: agreed 2026-12-24, written against 0.10.1. Built in the order below, for 0.11.0.
The wider plan is in [auth-methods-plan.md](auth-methods-plan.md).

**Goal:** a team that already has Entra ID, Google Workspace, Okta, Keycloak, Authentik or
Authelia signs in to Harpo with it. Sites that don't turn it on see no change.

## In short

- The sign-in page gets a button, **Sign in with Contoso**.
- Harpo remembers people by the **permanent id** their provider gives them. Their name only
  counts the first time.
- Someone who used Harpo before **proves it once with their old password**, and keeps
  their vaults, even if the provider calls them something else.
- Someone disabled at the provider loses their Harpo sessions within about 15 minutes, where
  the provider allows such a check.
- The three choices behind it are under **Decisions**, at the end.

"The provider" below means whichever of these a site uses.

## Turning it on

| `Auth__Mode` | Who can sign in |
| --- | --- |
| `Oidc` (new) | People from the provider, plus local accounts if `Auth__LocalAccounts` is `true` |
| `Ldap` with a provider set | People from Active Directory (AD), through the provider or with their AD password |
| not set | As today, but `Oidc` if only a provider is set |

`Local` or `Development` with a provider set stops Harpo at startup with an explanation, so
that nobody believes single sign-on is in force when it isn't.

```yaml
Auth__Mode: "Oidc"
Auth__Oidc__Authority: "https://login.microsoftonline.com/<tenant-id>/v2.0"
Auth__Oidc__ClientId: "..."
Auth__Oidc__ClientSecret__File: "/run/secrets/harpo_oidc"
Auth__Oidc__PublicUrl: "https://harpo.example.com"
Auth__Oidc__UsernameClaim: "preferred_username"
Auth__Oidc__AdminClaim: "roles"
Auth__Oidc__AdminValue: "Harpo.Admin"
Auth__Oidc__Name: "Contoso"
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `PublicUrl` | none, required | Where people open Harpo. The address to register with the provider is this plus `/signin-oidc` |
| `UsernameClaim` | none, required | What a new person is called in Harpo |
| `SubjectClaim` | `sub`, or `oid` for Entra ID | The permanent id |
| `AdminClaim`, `AdminValue` | none | Who is a site admin |
| `AdminUsers` | none | Site admins by username, for providers that send no roles, such as Google |
| `RequiredClaim`, `RequiredValue` | none | Who may sign in at all |
| `Scopes` | `openid profile email`, and `offline_access` if the provider lists it and isn't Keycloak | What Harpo asks for |
| `Name` | `single sign-on` | What the button calls the provider |

`PublicUrl` is asked for because the usual way, working it out from the request, breaks when a
proxy doesn't say it is on HTTPS, which is the most common mistake with OpenID Connect. The
button always leads to this address, because the browser has to come back to the one it left.

**Harpo stops at startup**, saying what to fix, if a required setting is missing, if
`PublicUrl` isn't HTTPS (except on `localhost`), or if the provider is one that anybody can
have an account with (Google) and there is no `RequiredClaim`. Entra ID's `common`,
`organizations` and `consumers` addresses are refused outright: each of their tokens names a
tenant of its own as the issuer, so they need checks that a team's own tenant doesn't. The same
goes for a `SubjectClaim` that isn't permanent, such as an email address: the next person to get
it would become the first. And a setting under `Auth__Oidc` that Harpo doesn't know stops it too,
because a misspelt `RequiredClaim` would let everybody in. It only warns if the provider can't be
reached just then, or if nobody can be a site admin.

## Who is who

This is the part that must not go wrong: a second way in must never turn one person into another.

**A link** joins *provider + permanent id* to a Harpo username. It is made at the first
sign-in. After that only the permanent id counts, so somebody renamed at the provider keeps
their vaults, and somebody else who gets their old name or address doesn't.

At a first sign-in, the name comes from `UsernameClaim`, in full and in lower case.
`sam@a.example` and `sam@b.example` stay two people.

| The name | What happens |
| --- | --- |
| Nobody in Harpo has it | The link is made, and the person is in |
| It was only typed in when adding a member ("unverified") | Same. That is how a group admin adds someone in advance |
| It belongs to someone: a personal vault, one-time codes, a checked membership, a local account (even a removed one), or another link (even a removed one) | Refused, audited, and listed for the site admins |
| It has unusual characters | Refused. Letters, digits and `. - _ @ +` are allowed, so that no name can be made to look like another |
| It comes from `email`, and the provider says the address isn't verified | Refused |

### People who used Harpo before

The plan had a setting that would link everybody whose name matched. This design drops it, for
two reasons. While it is on, whoever arrives with a name gets that person's passwords. And
often the names don't match: `jsmith` in AD arrives from Entra ID as `jane.smith@contoso.com`.

Instead there are two ways:

1. **The person proves it.** Where the old way of signing in still works, a first sign-in
   asks **Have you used Harpo before?** They give their old username and password, and a
   one-time code if they have one. The link then goes to the old username, whatever the
   provider calls them. The usual limits on wrong passwords apply. It is asked even if the name
   from the provider is free, or somebody whose name changed would start again with an empty
   vault. The page says who they are at the provider, so that nobody links their name to
   somebody else's sign-in left open in the browser. The last local site admin can't do this
   if the provider doesn't make them one. Nor can a site admin by `AdminUsers`, which goes by the
   name in Harpo, if the old name isn't in it and the new one could be theirs.
2. **A site admin links them**, from the list of people who were refused, or of those who said
   they were new. The page shows
   all that would happen: what goes with the name, which local account is removed, who loses which
   name, whether the name makes them a site admin, and whether it was taken away from them before. The admin's yes is to exactly that, down to the accounts
   and passwords behind the numbers: if anything else would happen by then, they are asked again. Nobody can give away the
   name they are signed in with. An admin could give somebody's vault to themselves this way, just
   as with a reset link, so it is audited and that person is told in the same way. If the name went
   to somebody else, its owner can't sign in, and sees the notice once they have the name back:
   it stays on the account page. A name that
   is another person's link has to be taken away from them first, also to give it back to
   somebody it was removed from.

Either way the old password stops working for that name: one name, one way in. A local
account is removed as part of it, with its one-time codes. Both ways go through the same steps,
in one transaction, which also remove any other name the person had.

**Removing a link** gives the name to nobody. What belonged to that person may still be here,
so the next one with the same name is refused, and so is that person, until a site admin says
whose it is (with AD, the AD account they had is enough, see there). That is a decision of its own (*keep*), and audited. It lists the other people with
the name whose removal it settles. If one turns up who isn't on the list, because the admin's
site hadn't heard of them or because they were removed later, the question is open again. No
clocks are compared for this.

### Two sites

Links replicate, so a name taken at one site is taken at all of them. But a site may not have
heard yet that a name belongs to somebody. So the question is asked at every sign-in, not only
at the first: a link that somebody made by signing in is good only while nothing points to
another person. Otherwise they are blocked until a site admin settles it.

| Before the sites synced | After it |
| --- | --- |
| The same person signed in at both, with the same name | One link, nothing to settle |
| Two people were linked to one name | Both are blocked |
| One person was linked to two names, having been renamed in between | They are blocked, and so is anybody else with one of the names |
| Somebody was linked to a name that has a vault (even one a site admin has taken over or purged), one-time codes, a checked membership or an account (even a removed one) at the other site | They are blocked. The account or the AD user keeps what is theirs, but a local account that still exists is blocked too |

Whoever is signed in at that moment is signed out as soon as the site has taken in what shows it,
not only at their next sign-in. Whatever a sync brings but entries, revisions, icons and audit
events leads to that check.

For this to stay visible, the username is part of what identifies a link, and the personal
vault of somebody from the provider is identified by their link. So the vaults of two people
with one name stay two vaults, where those of two local accounts would become one.

What a site admin decides about a link is a row of its own. Somebody signing in at a site that
hasn't heard of a removal can't undo it.

All sites have to use the same provider, and all of them before anybody who used Harpo before moves: the
old password stops working everywhere, so at a site without the provider that person can't sign in, and it
may lose its only site admin. A site doesn't know how the others sign people in, so it can't stop this. Entra ID gives each registered application a
different `sub` for the same person, which is why Harpo uses `oid` there.

## With Active Directory

For a company that has AD and wants its provider's multi-factor sign-in. AD goes on deciding
who exists, who is disabled, who is a site admin and who can be added to groups. The provider
is only another way in.

- Everybody proves their AD name once, as above, or is linked by a site admin, who is shown who has the
  name in AD. After that their AD password no longer opens Harpo by itself.
- Nobody gets a name from the provider here, so `UsernameClaim` and the admin settings aren't used. Harpo
  warns at startup if they are set.
- **A link made at a site without AD isn't enough.** There the provider may give somebody the name of an AD
  site admin. So a link records which account in AD is the person's, and a site with AD asks those of whom that
  isn't known. If they are someone else in AD, a site admin has to settle it.
- **The link is to the account, not its name.** It keeps AD's `objectGUID`, which stays when somebody is renamed.
  If the account that has the name now is another one, the person is asked again, and doesn't get its rights: `jsmith` may have
  gone to a new colleague. Who had the name before keeps it in Harpo until a site admin links them to their new one.
  A link can have several accounts: sites with different directories each ask, and an account that was deleted and
  made again is confirmed with its password. Each time is a row of its own (`LinkedAccounts`), so nothing another site does before it has heard
  of it can undo it.
- **What is under a name stays with the account that had it**, also after the link is moved or removed, if AD was asked who the person is before that. The rows stay, but
  only those from after the last removal count for signing in. Another account gets the name, by password or through the provider, only
  once a site admin links it, and is shown whose the name was and what comes with it, or frees the name (*Free the username…*). The second is for
  sites without a provider, where nobody can be linked. It is for everybody who had the name, and removes its one-time codes, which are on the phone of
  one of them. Both are audited. A session remembers the account it was opened as, so one opened with a password before the site heard of
  this ends within half a minute after it does, without asking AD. If AD says that another account has the name now, sessions of the earlier one end, too.
- **AD is asked at every sign-in** through the provider whether the account is there, enabled and not past its end date,
  whether it is the same one, and whether it is a site admin, and every 15 minutes after that. If it can't be asked, nobody gets in.
- **Adding to a group** goes by AD too: a name that AD doesn't know, or that is another account there than the linked one, is refused,
  and so is somebody who hasn't confirmed who they are. If AD can't be asked, the membership is marked "unverified", as without a provider.
- Local accounts at such a site aren't linked. They go on with their own password.
- One-time codes that somebody from AD set up in Harpo are asked for once more, with the password, and kept:
  if the link is ever removed, the password needs them again.
- After a link is removed, at whichever site, the person can prove their name again at a site with AD, with the account they had, which gives it back to them at all sites.
  If somebody else had the name before them, as another account, only a site admin can: Harpo doesn't choose between the two.
  To keep somebody out, disable them in AD.
- It needs the AD service account (`Auth__Ldap__ServiceUser`), because without a password
  Harpo can't ask AD anything otherwise.
- `Auth__Ldap__PasswordSignIn=false` refuses AD passwords on the sign-in form, also for
  people who aren't linked yet, and doesn't send them to AD at all. They still work for proving a name, after the provider has let
  the person in. Harpo warns at startup while they work on the form, because a password alone still opens the
  vaults of everybody not linked yet.

This avoids what the plan was worried about: getting AD names out of Entra ID, which takes a
special setup there.

## Signing in

1. The button is a link to Harpo's own address, which sends the browser to the provider. A
   form would be stopped by Harpo's page security policy.
2. The provider sends the browser back with a code. Harpo exchanges it, using its secret,
   and checks the signature, who issued it, who it is for and when.
3. `RequiredClaim` is checked, then the link, then whether they are a site admin.
4. The session is the same as for everybody else.

ASP.NET Core's own handler does the protocol. It is one more Microsoft package in the image,
which brings in Microsoft's token library. Some of its defaults have to be changed: the
authorization code flow, an answer in the address and not as a posted form (which needs
cookies that browsers restrict), and claim names left as they were sent. Claims missing from the
token are fetched from the provider, since Authelia puts almost none in it.

**One-time codes** in Harpo are for passwords. After signing in through the provider none is
asked for, because the provider does that. `Auth__SecondFactor=Required` therefore doesn't
cover these people, and Harpo says so at startup.

**Signing out** ends the Harpo session only. The page that follows offers a link to sign out
of the provider as well, to the address its description gives (`end_session_endpoint`), if any.

**If something goes wrong** the person sees what to do next, not a protocol error. The log has
the details, never a token or secret.

## People who leave

Harpo re-checks everybody who is signed in every 15 minutes (`Auth__RevalidateMinutes`).

| What there is to ask with | What happens |
| --- | --- |
| AD, with its service account | As today. The provider isn't asked, and Harpo keeps no refresh token |
| A refresh token from the provider | Harpo uses it. If the provider refuses it, the session ends. New claims are looked at again, so someone who lost the admin role is signed out |
| Neither | Nobody can be asked. The session ends `Auth__SessionHours` (8) after signing in, busy or not |

- The refresh token is kept with the session, encrypted with the master key. It never leaves
  the site, and is deleted and, where possible, revoked when the session ends.
- **Only a clear refusal counts.** If the provider can't be reached, the 4 hours of grace
  apply as with AD. The same goes for a client secret that has expired, which happens with
  Entra ID: Harpo logs it as an error instead of signing everybody out at once.
- **One person the provider doesn't answer for** doesn't hold up the others. Harpo takes the
  provider to be down only after three in a row, and starts the next round with the others.
- A session belongs to the settings that say who may enter and who is a site admin. If those
  change, it ends at the restart, as not everybody can be asked about.
- A few providers send no new token about the person when Harpo asks. If what they do send
  doesn't have the claims Harpo goes by, the last row applies.
- A refresh token is not revoked while the person has another session at the site. Keycloak
  would end that one, too, if it is in the same browser. Sites don't know of each other's sessions:
  signing out at one can end the one at another site in the same browser, at its next check.
- Nor is one revoked while anybody is just signing in, for up to five minutes. If it were the same
  person, Keycloak would end the new sign-in half-way, and they would have to try again.
- **Google** sends a refresh token only the first time somebody agrees to it, so its
  users mostly get the last row. A shorter `Auth__SessionHours` helps.

Offline copies on a device keep working until they expire, as today.

## Administration

- **People from single sign-on:** username, name, when linked and how, last sign-in. Remove a
  link. Paged and searchable like the other lists.
- **Refused:** who tried, why, and *Link to…*. Kept for 14 days, at most 100, on this site only,
  and not shown once they have a name, wherever they got it.
  Not those who may not sign in at all, whom a link wouldn't help and of whom there can be many.
- **Name clashes** are in the first list, before everybody else, and settled there.
- **Adding group members** suggests the people who have signed in before, who count as checked.
  Any other name can be typed and is marked "unverified", as today.

New audit events, under *Changes*: links made (by whom: the person, or an admin), removed,
usernames freed, and refused first sign-ins. A sign-in says that it came through the provider.

## What gets stored

| Table | Holds | Replicates |
| --- | --- | --- |
| `SignInLinks` | Provider, permanent id, username, when it was made. Never changes | Yes |
| `SignInLinkStates` | What a site admin decided about a link: whose name it is, or that it is removed, and when it last was | Yes |
| `LinkedAccounts` | Which account in AD was found to be the person's with a link, and when. One row each time; deleted when the name is freed | Yes |
| `SignInProfiles` | The display name from the provider, and the last sign-in to within a day | Yes |
| `LinkNotices` | One row for each time a site admin linked someone to an existing name | Yes |
| `RefusedSignIns` | For the list above | No |
| `GroupMembers` (existing) | New: which link a checked membership was meant for | Yes |
| `UserSessions` (existing) | New: the way in, the account in AD, and the encrypted refresh token | No |

The refresh token joins master key rotation.

## Older sites

- A 0.10 site would count rows it doesn't know as received, and never ask for them again. The
  account tables solved this with their own record of what has arrived. Links need the same,
  built so that later tables can share it.
- **No new links while a known peer is older than 0.11**, as with local accounts in 0.10. That
  site wouldn't know the name is taken. The sign-in page says so, and Administration names the peer.
- **Going back:** an AD site can return to 0.10, once the provider's settings are out. The AD passwords work again there. An `Oidc`
  site can't, unless it has local accounts.

## Known limits

- Whoever runs the provider can sign in as anybody, just like whoever runs AD.
- If people can change their own `UsernameClaim` at the provider, one of them can take a name
  that isn't in use yet, including one just added to a group or listed in `AdminUsers`. The
  guides say which claim to choose for each provider.
- Moving people before every site has the provider shuts them out of the others, see *Two sites*.
- A site doesn't know who is in the directory of another. If a name with something under it is linked, the
  page says that whoever uses it with a directory password no longer can, without knowing if there is such a person.
- With AD, somebody who is disabled only at the provider can stay signed in for as long as they are busy, as with AD today.
- With AD, only the disabled flag and the end date keep an account out that comes through the provider. A locked account, or one whose password has
  expired, gets in, as the provider has checked the person in its own way.
- Somebody has one username in Harpo. If theirs differs between the directories of two sites, they can use only one of the sites.
  With passwords alone they were two people to Harpo, and could use both.
- Harpo knows which account in AD somebody has only once a site with AD has confirmed it, or an admin has linked them there. If a username goes to somebody else before that, they get what is under it, as
  without a provider. The same goes for a name that was freed, until the next person is linked.
- If AD is rebuilt, every account has a new id. Whoever is linked confirms theirs once more. If the links had been removed by then, each name
  has to be freed, which takes a site admin who was never linked or has an account kept in Harpo.
- A site whose provider is taken out again refuses the passwords of linked people until their links are removed. It says so in the log.
- `AdminUsers` is a setting of each site. Giving somebody another username says what they lose by it
  at the site where that is done, not at others.
- Somebody who has another person's old password, and an account at the provider, can link
  that person's name to themselves. Until now the password alone was enough. It is audited, and
  the real owner notices at their next sign-in.
- A site that was on AD without a service account, and moves to `Oidc` without keeping AD,
  has members that were never checked. Whoever arrives with such a name gets the membership.
- A membership that was only typed in doesn't show who was meant. So if somebody was added to
  a group in advance at one site, and a different person with that name signs in first, at any
  site, that person gets the membership. That is the price of adding people in advance.
- Once a site admin has said whose a name is, only another link or a local account blocks it
  again. A vault or membership that arrives later from a site that was behind doesn't.
- Somebody who was removed can go on at a site that hasn't heard of it. What they store there
  under the name goes to the person it was given to.
- A checked membership says which link was meant, if there was one. If it says nothing, it counts
  as somebody else's if it is older than the link. If it was added
  after the link was made, by a site that hadn't heard of the link, or if the sites' clocks
  differ by more than the time in between, it goes to the person with the link. This needs
  somebody from the directory who was added to a group but has no vault, because they never
  opened Harpo. With clocks that differ, the person with the link can also be blocked by a
  membership of their own, until a site admin settles it.
- If the provider's address changes, all links stop matching. A setting to carry them over can
  follow if someone needs it.
- Someone disabled at Google may keep a session for up to `Auth__SessionHours`.
- Where a refresh token works only once, and the provider's answer with the next one is lost on
  the way, the session ends at the next check as if the provider had refused.
- If the provider is down, nobody new gets in. A local account for emergencies
  (`Auth__LocalAccounts=true`) is the way around it, with one-time codes switched on.

## Not in this release

Several providers at one site, sign-out started by the provider, groups from the provider as
Harpo groups, SAML, and going straight to the provider without showing Harpo's sign-in page.

## Order of work

Each is its own pull request into `develop`:

1. **Links and replication**, and the rules under *Who is who*. Nothing visible changes.
2. **Signing in**: the button, startup checks, site admins, and re-checking sessions. A session
   belongs to a link: it ends at every site when the link is removed or blocked, and that is
   checked again as the session opens. **A name with a link can't be used with a directory or
   local password at any site**, also where a site is still on AD while another already uses
   the provider, and sessions already open under it end. Otherwise two people would share the
   vault that belongs to the link.
3. **People who used Harpo before**, the Administration lists, and adding members. Settling a
   clash by removing the local account shows what goes with the name first. So does removing a
   link where the site also has another way in: whoever has that name in AD gets it. A checked membership
   records which link it was meant for.
4. **With Active Directory.**
5. **[Guides](single-sign-on.md)**, README and user manual: Entra ID, Google Workspace, Keycloak,
   Authentik and Authelia, each saying whether the project tested it or not.

## Testing

- **Unit:** every row of the tables above, above all a second person with the same name, a
  rename, a name reused for someone new, a clash between two sites, and names that differ
  only by domain.
- **End to end in CI:** Keycloak in a throwaway stack, behind a proxy with HTTPS: first
  sign-in, rename, disabled person, lost admin role, provider down, moving from a local account.
  A third site has a Samba AD beside it: proving a name, an admin by group, somebody disabled, and password sign-in off.
- **Two and three sites**, one of them on 0.10 and then upgraded.
- **Entra ID and Google** need a real tenant, which the project doesn't have. Without one, the
  guides will say "not tested by us".
- **authentik 2026.11 and Authelia 4.39** were tried once for step 5, with the settings in their guides. Neither
  looks again at who may use Harpo when a sign-in is renewed, and Authelia renews it even for somebody disabled,
  without their groups. So both guides set `RequiredClaim`.

Found out with Keycloak 26.8 in step 2, since the documentation didn't settle it:

| | Ordinary refresh token | With `offline_access` |
| --- | --- | --- |
| Somebody is disabled, or signed out by an admin | Refused at once | Refused at once |
| The person's session at Keycloak | Harpo's checks keep it open, up to its longest duration | Gone right after signing in, if Harpo was the first application |
| Signing in to the next application | Nothing is asked | The password is asked for again |
| Keycloak doesn't allow it for a person | Doesn't arise | They can't sign in at all |

So Harpo doesn't ask Keycloak for `offline_access`. The session that stays open there is in the
same browser as the Harpo session, and doesn't outlast it by more than Keycloak's own idle time.

## Decisions

Agreed on 2026-12-24:

1. **People who used Harpo before prove it once** with their old password, or a site admin
   links them. This replaces the plan's `LinkExistingAccounts`. The price is one extra step
   for each person, once.
2. **AD together with a provider is part of 0.11.0**, as step 4. These are the companies that
   already use Harpo's AD sign-in and want multi-factor. Leaving it for 0.12.0 would have made
   0.11.0 ready sooner.
3. **Harpo doesn't ask for its own one-time code after the provider has let someone in.** The
   provider is the better place for it, and two codes in a row annoy people. The price is that
   Harpo then relies on the provider being set up to ask.

## Sources

- [OpenID Connect in ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/security/authentication/configure-oidc-web-authentication)
  and the [handler's defaults](https://github.com/dotnet/aspnetcore/blob/main/src/Security/Authentication/OpenIdConnect/src/OpenIdConnectOptions.cs)
- Entra ID: [claims in the token](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference)
  (`sub` differs for each application, `oid` doesn't, names can change),
  [refresh tokens](https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens) and
  [ending someone's access](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access)
- Google: [OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect)
  (`hd`, `sub`, refresh tokens the first time only)
- [Authentik: OAuth2 provider](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/)
  (`offline_access` is needed for a refresh token)
- Authelia: [claims](https://www.authelia.com/integration/openid-connect/openid-connect-1.0-claims/) and
  [clients](https://www.authelia.com/configuration/identity-providers/openid-connect/clients/). Its
  clients have to be set to `client_secret_post`, the only way the handler sends the secret. A
  refresh token needs the `offline_access` scope, the `refresh_token` grant and the person's consent
