# Sign-in auditing and the "passwords to rotate" report

Status: design, written 2026-12-22 against 0.8.0, for 0.9.0 as two separate pull
requests; neither needs the other. Part A is built (what changed on the way is
under "As built"). Part B is not started.

## Part A: sign-ins in the audit log

Today a sign-in, a wrong password and a brute-force block reach only the
container log. The audit log should answer "who got in, from where, and who
tried".

### New events

| Action | Recorded when | Target · detail |
| --- | --- | --- |
| `login.success` | a session is created | `sign-in` |
| `login.failure` | the directory refuses the name and password | `sign-in` |
| `login.blocked` | an account or address **reaches** its limit (once per block, not per refused attempt) | `account` or `address` · for how long |
| `logout` | someone signs out | `sign-in` |
| `session.ended` | the sweep ends someone's sessions | `disabled in the directory`, `admin role changed`, `directory unreachable` or `not re-checked in time` · how many |

"Directory unreachable" at sign-in is not recorded: it says nothing about the
person, and it is already in the container log.

They get their own **Sign-ins** filter on the Administration page. Successes and
sign-outs are shown muted, like background events.

### Decisions

**A1. Never store an unknown username.** People type their password into the
username box, and audit rows replicate to every site and cannot be edited. So a
failure stores the name only if Harpo already knows it: it owns a personal vault
(everyone who has opened Harpo does) or has a membership row. Otherwise the event
says `(unknown account)`. The sign-in page shows the same message either way.

**A2. Cap what an attacker can write.** The throttle bounds one account or one
address, not many addresses at once, and it can be turned off. Each site records
at most 200 `login.failure` events an hour. The next one is replaced by a single
"more failures not recorded" event, and the rest go only to the container log.
Successes and blocks are never capped.

**A3. The sweep reports; its caller records.** `AuditService` depends on
`SessionService`, so the reverse would be a cycle. `RevalidateDueAsync` returns
what it ended and why, and `SessionMaintenanceService` writes the events.
Likewise `LoginThrottle.RecordFailure` returns any block it started, and the
sign-in page records it.

**A4. One switch.** `Harpo__Audit__SignIns` (default `true`), under the existing
`Harpo__Audit__Enabled`. Sign-in times are personal data, so the README should say
that they are recorded, how long they are kept, and how to turn them off.

### Compatibility

There is no schema change: these are ordinary `AuditEvent` rows. A 0.8 site
stores and shows them under "Changes". Behind a proxy the address is only right
with `ASPNETCORE_FORWARDEDHEADERS_ENABLED=true`, as for every other event.

### As built

- **The cap is per account (A2).** Each known account has its own 10 failures and
  10 blocks an hour; attempts that name no known account share 200 of each, and blocked addresses have
  200 of their own. With
  one shared cap, made-up names could have used it up and hidden the attempts
  against real accounts. Blocks are capped because random names tried five times
  each would otherwise write one block event for every five attempts.
- **A daily cap bounds a long attack (A2).** With hourly caps alone, an attack on 100
  known accounts could write some 67,000 events a day. Known accounts together get
  2,000 a day and everything else 1,000. Past that, the first event against each known
  account is still recorded, so using up the day cannot hide an account completely.
- **A name with another domain is not held against the account (A1).**
  `OTHER\bob` and `bob@elsewhere` are recorded as unknown, not as `bob`. The
  directory may accept them as bob, though, so the detail says the name matches bob
  and they count towards bob's allowance, not the shared one.
- **The address is part of the story.** Rows from different addresses are not
  folded together, and the search covers the address.
- **`SessionService` queues what it ended (A3)** instead of returning it, and the
  sweep hands the queue to the audit log. An open page can notice an expired
  grace period before the sweep does, and so can the purge when the directory is
  slow; those endings would have been missed. They say `directory unreachable`
  only if the directory was seen to fail, otherwise `not re-checked in time`.
- A blocked address names no account, because its failures can span many.
- Ordinary session expiry is not recorded.

## Part B: the "passwords to rotate" report

Pick a person; get the shared passwords they know that are **still in use**.
Rotating a password takes it off the list, so the list is also the to-do list.

### What counts as knowing a password

| Evidence | Covers | Shown as |
| --- | --- | --- |
| They set it (`PasswordRevision.CreatedBy`) | that password | **Set it** |
| `password.reveal`/`copy`, `revision.reveal`/`copy` | the entry's current password at that moment | **Saw it** |
| `vault.export` | every entry in that vault at that moment | **Exported it** |
| `site.export` | every entry in every shared group at that moment | **Exported it** |
| `offline.sync` | every entry in the groups they belonged to | **Offline copy** |
| Membership only, none of the above | every entry in the group | **Could have seen it** (separate, collapsed list) |

The last row matters because the audit log can have gaps: recording can be off,
old events expire, and a failed audit write never blocks a reveal. So the page
never says a password is safe, only that there is no record of it being seen.
Above the list it shows how far back the events go, and warns if recording is off
on this site.

### How "still in use" is decided

1. For each piece of evidence, find the revision that was current at that time.
   That gives the set of passwords the person knows.
2. List every live entry whose current password is in that set, matching on the
   stored **fingerprint**, and on the revision id where there is no fingerprint.

Matching on fingerprints decrypts nothing, and it catches two cases that a date
comparison would miss: a password "rotated" back to an old value, and the same
password reused on an entry the person never opened.

### Decisions

**B1. If in doubt, list it.**
- `offline.sync` doesn't record which groups it covered, and re-adding a member
  overwrites the original join date. So a sync counts for every group the person
  has a membership row in, unless they were removed before it.
- `revision.reveal` names the old password by when it was set and by whom, so it
  counts as seeing that one. If no revision matches, it counts as the password
  that was current then.
- When an event and a revision come from different sites, allow 5 minutes for
  clock differences. So a password seen on one site just before it was changed on
  another stays listed until it is changed again.

**B2. Same scope as Vault health.** Site admins see all shared groups; group
admins see only the groups they administer. Personal vaults never appear, and
their passwords are not used for matching. This does show group admins some
activity that only site admins can see today, limited to their own groups.

**B3. Two views.** *Lost access* (default) lists only groups the person is not
in now; if that is empty, the page opens on *Everything* so that it doesn't look
like an all-clear. *Everything* is for someone leaving the company, whose memberships
may still be there.

**B4. 2FA is flagged, not tracked.** Exports and offline copies contain the 2FA
secret itself. Those entries get a "2FA too" mark until a later `totp.change`.
Seeing a 6-digit code doesn't count.

**B5. Store nothing new.** The report is worked out on each visit, so it works on
existing history from day one and needs no migration. Opening it records
`exposure.report` (Background) with the person's name.

### Where it lives

A **Passwords to rotate** section on the Vault health page, with a person picker
that includes former members. After removing a member, the group page links
straight to it for that person and group. Each row links to the entry.

### Known limits

- Opening notes isn't audited, so recovery codes kept in notes can't be traced.
- A former owner's reveals in a personal vault that was taken over do count, once
  it is an ordinary group.
- Site admins can open every group, so a departing site admin could have seen
  every shared password. Harpo doesn't store who is or was one, so the page says
  this instead of listing them all.

## Testing

- **A, unit:** each event; unknown names never stored, including a password typed
  as the username; the hourly cap; one event per block; `session.ended` for each
  reason; both switches.
- **B, unit:** each kind of evidence; rotated, rotated back, reused elsewhere, no
  fingerprint; removed before and after a sync; group-admin scope; personal vaults
  left out; expired events; clock margin.
- **End to end:** sign in, fail, get blocked, and see all three in the log. Reveal
  as bob, remove bob, see the entry listed, rotate it, see it go.
- **Mixed versions:** a 0.8.0 and a new site replicating both ways.
- **Speed:** 5,000 entries and 250,000 audit events, with a target under 1 second.
  If it misses, add an index on audit username and time, which would be the only
  schema change. *(Measured 2026-12-22: about 0.4 seconds, so no index.)*

## Order of work

1. **Part A:** the smaller of the two, and it only starts collecting from the day
   it ships, so ship it first.
2. **Part B:** the query and its tests, then the page, then the link after
   removing a member.
3. README, user manual (with a new Vault health screenshot) and release notes.

## Decided (2026-12-22)

1. **Group admins see the report for their own groups (B2).** They are the ones
   removing people and rotating passwords.
2. **Successful sign-ins are recorded by default (A4).** About 100 people signing
   in twice a day adds some 50,000 rows a year.
