# Design: built-in backups (0.12.0)

Status: agreed 2026-12-26, written against 0.11.1. Built in the order below, for 0.12.0. How to use it is
in the [backup guide](backups.md).

**Goal:** every Harpo has a recent backup that is known to work, without anybody setting it up,
and a site administrator finds out when it doesn't.

Today the README asks people to copy the `/data` volume themselves. That is easily forgotten,
nothing says whether the copies work, and copying the database file while Harpo runs can give a
damaged one.

## In short

- Harpo makes a backup **every night, and before each upgrade** that changes the database. It is on
  by default.
- A backup is **one encrypted file** in a folder. The master key opens it, and nothing else does.
- Each one is **checked after it is made**: Harpo opens the file and decrypts every password in it.
- **Site admins are warned** when the last good backup is too old, and monitoring can ask as well.
- Restoring is **one command** on the server.
- The three choices behind it are under **Decisions**, at the end.

## What is in a backup

| In it | Not in it |
| --- | --- |
| Groups, passwords and their history, notes, personal vaults | The master key |
| Accounts, one-time codes, single sign-on links | Settings: the compose file and `.env` |
| The audit log, and icons | The cookie keys. Without them people sign in again, nothing more |

The database holds everything in the first column, so a backup is a copy of the database.
The guide will say clearly that **a backup is useless without the master key**, so the key
needs a safe place that isn't the server.

## Making one

1. SQLite writes a copy of the database into a temporary file on the data volume (`VACUUM INTO`).
   It shows one moment in time, and people carry on working meanwhile.
2. Harpo opens the copy and checks that the file is intact, and that the master key decrypts every
   password, note, one-time code secret and account in it. If a few can't be decrypted in the
   database either (they came from a site with another key), it says so and keeps the backup.
3. It moves the copy to the backup folder, reads it back to compare, and only then gives it its
   final name: `harpo-<site>-7f3a9c-20261230T020000Z.backup`.
4. Old backups are deleted, after the new one has passed. Only if there is no room for a new one do
   those past their time go first.

The six characters in the name belong to the database. Every new one gets its own and keeps it, also
after a restore. Two Harpos may well have the same site name, and this way they don't take each other's
backups for their own. **A copy of a whole site** has the same six characters, so a test site made
from a backup must not write to the same folder.

If a site is given another name, its earlier backups keep the old one. Harpo still lists them, and
deletes them once they are 28 days old.

The temporary file is there because SQLite can't be trusted to write directly to a network share.

I tried steps 1 and 2 with the encrypted format on a laptop, writing to the database all the time:

| Database | Making the copy | Checking the file | Longest wait for a write |
| --- | --- | --- | --- |
| 10 MB (about 5,000 passwords) | 0.1 s | 0.3 s | 1 ms |
| 205 MB | 1.9 s | 2.2 s | 1 ms |

Decrypting the passwords comes on top, and a small server is slower.

**When:** at 02:00 every day. If the server was off at that time, Harpo catches up soon after it
starts. A site admin can also make one with a button.

**Before an upgrade:** if a new version is about to change the database, Harpo copies it first,
while it still has the old format. That makes it possible to go back to the version before, which
an upgrade often rules out today. If the copy can't be made, Harpo says so in the log and on the
Administration page, and starts anyway: a full disk shouldn't lock a team out of its passwords.
For the same reason, a start waits a minute at most for a slow network share. The nightly backup
gives it as much time as it needs, as long as something is getting through.
If the master key is wrong, on the other hand, Harpo refuses to start before it changes anything.

**How many are kept:** everything from the last 24 hours, one for each of the last 7 days, one for
each of the last 4 weeks, and the newest from before each upgrade for 4 weeks. About 12 files, or around 100 MB with 5,000 passwords.
The newest three are never deleted, however old they are, so a clock that is wrong once can't cost
all of them. Backups made while the clock was ahead go once it has been right for four weeks.
Harpo only deletes its own database's files, so several sites can share a folder.

## Settings

Nothing has to be set.

| Setting | Default | Meaning |
| --- | --- | --- |
| `Harpo__Backup__Enabled` | `true` | Whether Harpo makes backups |
| `Harpo__Backup__Path` | `/data/backups` | The folder. One that you name has to exist, so that a share which isn't mounted is noticed |
| `Harpo__Backup__At` | `02:00` | When, in the container's time zone (UTC unless `TZ` is set) |
| `Harpo__Backup__EveryHours` | `24` | `6` means 02:00, 08:00, 14:00 and 20:00 |
| `Harpo__Backup__KeepDays`, `KeepWeeks` | `7`, `4` | How many are kept |

The default folder is on the same volume as the database. It helps against a damaged database, a
mistake or a bad upgrade, but **not when the disk or the server is lost**. So the Administration page
says so until the folder is on another file system, for example on a network share (two partitions
of one disk look like two disks to Harpo):

```yaml
    environment:
      Harpo__Backup__Path: "/backups"
    volumes:
      - harpo-data:/data
      - /mnt/nas/harpo:/backups      # must be writable for user 1654
```

Any other tool can also collect the files from the folder (restic, rclone, the server's own
backup). They are complete at any time and already encrypted.

## The key

The file has the format Harpo already uses for encrypted databases (SQLCipher 4). Its key is worked
out from the master key, so there is no new secret to look after. This applies whether or not the
site encrypts its own database.

- **After changing the master key,** older backups still need the old one. Keep it as long as you
  keep those backups. Restoring accepts it as `Harpo__PreviousMasterKeys__0`. A backup made during
  the change, such as the one before an upgrade, can need both keys. It says so inside, and Harpo
  says so in the log.
- **Losing `Harpo__DatabaseKey`** is no longer the end: a backup opens without it.
- **The other side of that:** today a site that sets a database key needs both keys to read names,
  usernames and the audit log from a stolen volume. From a backup, the master key is enough.
- The guide will explain how the key is worked out, so that a backup can be opened with the
  `sqlcipher` tool even without Harpo.

## Noticing when it doesn't work

- **Administration gets a Backups section:** the last good one, the next one, the list with sizes,
  the folder, and a **Back up now** button. It goes on if the page is closed.
- **A warning at the top of the Administration page** if the last try failed, or if Harpo has not got
  round to it for twice the interval, and a day at least. It says why: the disk is full or the folder can't be written to. It
  stays until a backup has worked again. A milder one shows if there is no backup from before the
  last upgrade, or if some passwords in the last backup can't be decrypted. Those can't be read in
  Harpo either, so the backup is as good as the database. Harpo remembers these warnings until it is
  restarted. The audit log keeps the failures. What is still wrong shows again with the next
  backup, except that there is none from before the upgrade: only the audit log keeps that. Harpo looks into the folder every hour, so
  a share that is gone is noticed during the day too, and files that somebody deleted are made up for.
- **`/healthz/backup`** answers 200 or 503, for monitoring such as Uptime Kuma, because Harpo sends
  no email. It gives no details, and never waits for the folder. 503 means that the last try failed,
  that Harpo has not got round to one, or that backups are turned off: whoever watches
  this address wants to hear of that. Just after a start it says 200 until the first try, within a
  minute or so. `/healthz` stays as it is, or Docker would call a working site unhealthy.
- **The audit log** records failures (the first, not each further try), backups made with the button,
  and restores. The nightly ones that work are not recorded. The command can't write to the audit
  log itself, because the backup may have an older format. It leaves a note in the restored
  database, and the next start records it.

## Restoring

```bash
docker compose stop harpo
docker compose run --rm harpo restore /data/backups/harpo-main-7f3a9c-20261230T020000Z.backup
docker compose up -d
```

The command:

1. refuses if a Harpo is still using the database;
2. checks the backup as above, and refuses if the master key is wrong, if it comes from a newer
   Harpo, or if it belongs to another site;
3. sets the current database aside as `harpo.db.before-restore-<time>`. It never deletes it;
4. puts the backup in its place, encrypted with the site's database key if there is one;
5. ends every session, because one that was ended since the backup would otherwise be open again;
6. says what it did: the date of the backup, the number of groups and passwords, and whether the
   database is encrypted now.

If anything fails, the current database stays where it was. If Harpo is killed in the middle, the next
start or restore puts the files back as they were. If the database was used in between, it goes over
nothing: it keeps both, and says where they are. Two more commands, `backups` and
`check <file>`, list the backups and check one without changing anything. For a backup in the backup
folder, its name is enough.

Settings can be given as arguments too, before or after the file, such as `--Harpo:DatabaseKey=…`. An
option that Harpo does not know is refused, not ignored.

The backup may be somewhere that Harpo can only read, and on another server than the one it was made
on. If only root can read it, the command can run as root (`docker compose run --rm -u 0 …`): the
restored database still belongs to the user that Harpo runs as. After a change of the master key it needs the previous one as well (see "The key").

**Going back to the version before an upgrade** takes the backup from before it: restore that with
the new version, which has the command, and then start the old one. It is still in the old format.

**Restoring isn't offered in the browser.** Someone who got hold of a site admin's session could use
it to undo a disabled account. It would also be out of reach when it is needed most, with a database
that won't open.

**What the guide has to warn about:** everything since the backup is undone, including changed
passwords, disabled accounts, removed members and used recovery codes. With a single site, somebody
has to go through those again.

### With several sites

- After a restore, the site gets back from the others what they know of the time since the backup.
  This has worked since 0.11.
- For the same reason, **a restore can't undo a mistake that has reached the other sites**: the newer
  deletion wins again. Deleted passwords come back from **Recently deleted** instead, and purged ones
  don't come back.
- To take all sites back in time, stop them all, restore one, and start the others empty.
- Replication doesn't replace a backup, since mistakes reach every site within seconds. Each site
  makes its own.

## Purging

A purge promises that a password is gone, but backups made earlier still contain it. With the
defaults that lasts up to four weeks. The purge dialog says so, with the date by which this site will
have deleted them. Other sites have backups of their own, which it mentions too. If backups have been
turned off, it says that older ones stay. Harpo doesn't
delete the backups, or one purge by an intruder could destroy every way back.

## Not in 0.12.0

- Sending backups to S3, SFTP or another service (see decision 2).
- Taking a single password out of a backup. The guide will show how to open one in a separate Harpo
  without a network connection.
- Seeing other sites' backups on the Administration page.
- Email. Harpo sends none so far.

## Order of work

Each step is a pull request of its own:

1. **Making backups:** copying, checking, keeping, the settings, and the copy before an upgrade.
2. **The commands** `restore`, `check` and `backups`.
3. **The Administration page,** the warnings, `/healthz/backup`, the audit log, and the purge dialog.
4. **The guide,** README, compose file and user manual.

## Testing

- **Unit:** which backups are kept, across months and clock changes; what a wrong key, a damaged file
  and a newer version lead to; and that nothing is deleted before the new backup has passed.
- **End to end in CI:** make a backup while people are working, destroy the database, restore, and
  compare row by row. With and without a database key, and with a changed master key.
- **Things going wrong:** a full disk, a folder that can't be written to, and Harpo killed at every
  step of making and restoring.
- **Two sites,** one of them restored.
- **Upgrade** from 0.11.1 and back again, using the copy from before the upgrade.
- **A real network share** can only be tried if someone has one. Otherwise the guide will say "not
  tested by us".

## Decisions

Agreed on 2026-12-26:

1. **Backups are on by default.** People who never set up backups are the ones who need them. The
   price is about 100 MB of disk for a typical team, and that purged passwords stay in the backups
   for up to four weeks, also at sites that never asked for backups.
2. **They go to a folder only.** A network share or an existing backup tool takes them elsewhere
   from there. Uploading to S3 or SFTP would be more convenient for some, but Harpo would have to
   hold the password to that storage, and there would be more to maintain and to secure. It can be
   added later without changing anything else.
3. **The master key opens them.** It is needed anyway, because the passwords inside are encrypted
   with it. A key of its own would protect names and the audit log a little better if the master key
   leaked, but whoever loses either key would lose every backup.
