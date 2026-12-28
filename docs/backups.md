# Backups and restoring

For whoever runs the server. Harpo makes backups by itself, from version 0.12 on. This guide says
what you still have to do, and how to get everything back when you need it.

- [Do these three things](#do-these-three-things)
- [What Harpo does by itself](#what-harpo-does-by-itself)
- [Backups on another disk](#backups-on-another-disk)
- [Notice when they stop](#notice-when-they-stop)
- [Restoring](#restoring)
- [Going back to the version before an upgrade](#going-back-to-the-version-before-an-upgrade)
- [With several sites](#with-several-sites)
- [Try it before you need it, or take out one password](#try-it-before-you-need-it-or-take-out-one-password)
- [What to know about safety](#what-to-know-about-safety)
- [When something goes wrong](#when-something-goes-wrong)
- [Settings](#settings)
- [Opening a backup without Harpo](#opening-a-backup-without-harpo)

The commands are for the `docker-compose.yml` that comes with Harpo. Run them in its folder. If the
service in your file isn't called `harpo`, change that word.

## Do these three things

1. **Keep a copy of the master key somewhere else**, not on this server: for example on paper in a
   safe. It is `HARPO_MASTER_KEY` in `.env`. **A backup without the key is worthless**, and nobody
   can recover the key for you. Your compose file and the rest of `.env` belong there too, because a
   backup has no settings in it.
2. **Get the backups off this disk.** By default they are beside the database, so they are lost with
   it if the disk or the server is. See [Backups on another disk](#backups-on-another-disk).
3. **Restore one for practice**, on another computer if you can. It takes a few minutes, and it is
   the only way to be sure of the first two. See
   [Try it](#try-it-before-you-need-it-or-take-out-one-password).

## What Harpo does by itself

**It makes a backup every night at 02:00 UTC, and one before each upgrade that changes the
database.** People can carry on working. If the server was off at that time, Harpo makes the backup
soon after it starts. To have one now, choose **Back up now** under *Administration → Backups*.

**It checks each one.** Harpo opens the finished copy, decrypts every password in it and compares
what is in the folder with what it wrote. Only then does the file get its name:

```
harpo-main-7f3a9c-20261230T020000Z.backup
      │    │      └ when it was made, in UTC
      │    └ belongs to this database, also after a restore
      └ the site (Harpo__SiteId)
```

One from before an upgrade has `-before-upgrade-` and a number after the time.

| In a backup | Not in a backup |
| --- | --- |
| Groups, passwords with their history, notes, 2FA secrets, personal vaults | The master key |
| Accounts, one-time codes, single sign-on links | Settings: the compose file and `.env` |
| The audit log, and icons | The cookie keys. Without them people sign in again, nothing more |

**It deletes old ones.** Harpo keeps everything from the last 24 hours, one for each of the last 7
days, one for each of the last 4 weeks, and for 4 weeks the one from before each upgrade. That makes
about 12 files. With 5,000 passwords they take around 100 MB. The newest three stay however old they
are. Harpo never deletes anything else in the folder.

**It needs some room.** While Harpo makes a backup it needs up to twice the size of the database
free beside it, and 20 MB more. If there is less, it makes none and says so.

Do you copy the whole `/data` volume with a tool of your own? A copy of `harpo.db` taken while Harpo
runs can be damaged. The files in the backup folder are complete at any time, so let your tool take
those, or stop Harpo first.

## Backups on another disk

There are two ways. In both cases the files are encrypted already.

**A folder of your choice.** Harpo writes its backups straight there, for example to a network share
that is mounted on the server:

```yaml
services:
  harpo:
    environment:
      Harpo__Backup__Path: "/backups"
    volumes:
      - harpo-data:/data
      - /mnt/nas/harpo:/backups
```

- Harpo runs as user `1654`, which has to be able to write there. For a folder on a disk or an NFS
  share: `sudo chown 1654:1654 /mnt/nas/harpo`. An SMB share is mounted with the options
  `uid=1654,gid=1654`.
- **Make the folder on the share itself**, as with `harpo` above, and not on the server. If the
  share isn't mounted, Docker puts an empty folder there that belongs to root. Harpo still starts,
  but can't write to it, so it reports that the backup failed. If you had made one on the server
  that Harpo can write to, the backups would end up there, and nobody would notice.
- If the share is mounted after Harpo has started, run `docker compose restart harpo`. Until then
  Harpo may go on seeing the folder underneath.
- Backups made before stay in the old folder, and Harpo no longer looks after them. Move them over,
  or delete them when you no longer need them.
- **Run `docker compose up -d` after changing the compose file.** `docker compose restart` doesn't
  read it again, so the backups would stay where they were. Then look under *Administration →
  Backups*: the new folder has to be there.
- Under *Administration → Backups* the note about the same disk goes away, unless the folder is on
  the same file system as the database. Harpo can't see everything: two partitions of one disk look
  like two disks to it.

**A tool of your own.** Leave the folder where it is and let restic, rclone or the server's own
backup collect the files. If the tool can't reach into the Docker volume, put the folder beside your
compose file:

```bash
mkdir backups && sudo chown 1654:1654 backups
```

```yaml
    environment:
      Harpo__Backup__Path: "/backups"
    volumes:
      - harpo-data:/data
      - ./backups:/backups
```

Or fetch them now and then by hand:

```bash
docker compose cp harpo:/data/backups/. ./copies/
```

That is the default folder. If you have set `Harpo__Backup__Path`, take them from your own folder.

We have tested all this with folders on a server's own disks, **not with a real network share**. If
yours gives you trouble, please [open an issue](https://github.com/ryanjkendrick/Harpo/issues).

## Notice when they stop

- **The Administration page** has a warning at the top if the last backup failed, with the reason.
  It stays until one has worked again. The *Backups* section shows the last one, the next one and
  what is in the folder.
- **Your monitoring** can ask `https://harpo.example.com/healthz/backup`. It answers 200 if all is
  well, and 503 if the last backup failed, if Harpo hasn't got round to one, or if backups are
  turned off. Any tool that checks an address will do, such as Uptime Kuma. **Set this up**: Harpo
  sends no email, and nobody looks at the Administration page every day. The address says nothing
  else, so it needs no sign-in.
- **The audit log** has failures (`backup.failure`), backups made with the button (`backup.make`)
  and restores (`backup.restore`). Backups that Harpo made by itself are only in the container's
  log.

After a failure Harpo tries again after 15 minutes, and then less often, every 4 hours in the end.

## Restoring

**First, ask yourself whether you need to.** Somebody deleted a password or a group? It is under
*Recently deleted*, or *Administration → Deleted groups*. A restore puts the **whole site** back to
the time of the backup.

**Is Harpo still working?** Then choose **Back up now** first. If the restore turns out to be a
mistake, you can go back to that one.

**On the same server:**

```bash
docker compose run --rm harpo backups
```

This lists the backups, newest first. **The newest isn't always the right one.** Take one from
before the trouble started, and look at it first:

```bash
docker compose run --rm harpo check harpo-main-7f3a9c-20261230T020000Z.backup
```

It says how many groups and passwords are in it, and changes nothing. Harpo may keep running for
that. If the six characters in the names differ, the backups are of different databases. The newer
one may be of an empty site that was started after the old one was lost.

Then restore it:

```bash
docker compose stop harpo
```

```bash
docker compose run --rm harpo restore harpo-main-7f3a9c-20261230T020000Z.backup
```

```bash
docker compose up -d
```

Harpo checks the backup first and changes nothing if anything is wrong with it. It says what it
restored, and keeps the database from before as `harpo.db.before-restore-…` beside the new one.

**Was it the wrong backup?** Restore another one in the same way. To go back to the database from
before the restore, run this with the time that `restore` said:

```bash
docker compose stop harpo && docker compose run --rm --entrypoint sh harpo -c 'set -e; cd /data; exec 9>>harpo.db.lock; flock -n 9 || { echo "Harpo is still running. Stop it first."; exit 1; }; old=harpo.db.before-restore-20261230T091500Z; ls $old; now=harpo.db.before-restore-$(date -u +%Y%m%dT%H%M%SZ); for end in -wal -shm -journal ""; do [ ! -e harpo.db$end ] || mv harpo.db$end $now$end; done; for end in -wal -journal ""; do [ ! -e $old$end ] || mv $old$end harpo.db$end; done; echo "Done. The other database is now $now"'
```

```bash
docker compose up -d
```

It swaps the two databases and deletes nothing, so you can go back once more with the time that it
says. What was done since the restore is only in the other one. **If it doesn't say "Done", nothing
is finished**: read what it says before you start Harpo.

You have restored more than once, or no longer know the time? This lists the files. The time is when
each was set aside, so the database from before your first restore is the one with the earliest:

```bash
docker compose run --rm --entrypoint sh harpo -c 'ls -l /data'
```

**All is well?** Once you are sure that you don't need the database from before any more, delete it:

```bash
docker compose exec harpo sh -c 'rm /data/harpo.db.before-restore-20261230T091500Z*'
```

**On a new server**, or if the volume is gone:

1. Put your compose file and `.env` in a folder, with the **same master key** and the same
   `Harpo__SiteId` as before. Use the version of Harpo that made the backup, or a newer one.
2. Put the backup in a folder called `restore` beside them.
3. Run these two commands. **Don't start Harpo before the first one**, or it begins as an empty site
   and makes backups of that:

   ```bash
   docker compose run --rm -u 0 -v "$PWD/restore:/restore:ro" harpo restore /restore/harpo-main-7f3a9c-20261230T020000Z.backup
   ```

   ```bash
   docker compose up -d
   ```

`-u 0` lets the command read the file whoever it belongs to. The database gets the right owner all
the same. Lost the database key (`Harpo__DatabaseKey`)? You don't need it: set a new one, or none.

**Afterwards:**

- Everybody has to sign in again.
- **What was done since the backup is undone**, and somebody has to go through it again: accounts
  that were disabled, people who were removed from a group, passwords that were changed (the new one
  is in place at the other end, but Harpo has the old one), and recovery codes that were used. A
  site with others gets most of this back from them: see [With several sites](#with-several-sites).
- **Accounts kept in Harpo go back too.** People need the password they had then, and the one-time
  codes of the app or phone they used then. If a password was changed because somebody else knew it,
  the old one works again: change it at once. A site admin can help those who can't sign in. If no
  site admin can, see "Locked out" in the [README](../README.md#accounts-kept-in-harpo).
- Passwords purged since the backup are back, unless another site has purged them too.
- The audit log records the restore at the next start.

Restoring isn't possible in the browser, on purpose. Somebody with a stolen session could undo a
disabled account, and with a database that doesn't open there would be no page to do it on.

## Going back to the version before an upgrade

Often it is enough to change the image tag back. The release notes say when it isn't: once a new
version has changed the database, the old one may not be able to use it. For that there is the
backup from before the upgrade.

1. Restore it **with the new version**, because older ones may not know the command. If you have
   already changed the image tag back, put the new one in again for this step.
   `docker compose run --rm harpo backups` marks the right file with *(from before an upgrade)*:

   ```bash
   docker compose stop harpo
   ```

   ```bash
   docker compose run --rm harpo restore harpo-main-7f3a9c-20261230T091500Z-before-upgrade-20261223101500.backup
   ```

2. Change the image tag in your compose file back to the old version. **Don't start the new one in
   between**, or it changes the database again.
3. Run `docker compose up -d`.

What was done since the upgrade is undone, as with any other restore.

## With several sites

**Replication is no backup**: a mistake reaches every site within seconds. Each site makes its own
backups, and they can share a folder, because each only touches its own files.

- **One site is lost or damaged:** restore it, or start it empty. Either way it gets back from the
  others what they know, also what is newer than the backup. If the clock of the server was wrong
  before or is now, let the site catch up with the others before anybody uses it.
- **Somebody made a mistake that has reached the others:** restoring one site doesn't undo it,
  because the others send it again. Deleted passwords come back from *Recently deleted*. Purged ones
  don't come back.
- **All sites have to go back in time.** Everything since the backup is lost, at every site:
  1. Stop them all, with `docker compose stop harpo` at each.
  2. Restore one, and start it.
  3. Give each of the others an empty volume: in its compose file, change `harpo-data` to
     `harpo-data2` in both places, under the service and at the end. Then run
     `docker compose up -d`. It fetches everything from the first.

  Don't use `docker compose down -v` for this. It deletes the old volume, with the backups in it.
  When you no longer need an old volume, find its full name with `docker volume ls`, and delete it
  with `docker volume rm` and that name.
  Keep the old volumes until you are sure.

**Never let a copy of a site use the same backup folder.** It counts as the same database and would
delete the real site's backups as they get old. Turn backups off there, as in the next section.

## Try it before you need it, or take out one password

This starts a second Harpo with the contents of a backup. It has nothing to do with the real one, so
nothing can go wrong there. It also helps if you need a single old password without restoring the
whole site.

1. Make a folder called `harpo-practice` beside that of your real site, and put a backup in a folder
   called `restore` inside it. On the same server, this command fetches them all. Run it in the
   folder of your real site:

   ```bash
   docker compose cp harpo:/data/backups/. ../harpo-practice/restore/
   ```

   If you have set `Harpo__Backup__Path`, copy one from your own folder instead.

2. **Go to the new folder, and stay there for all that follows.** Save this as `docker-compose.yml`.
   Use the site ID and image tag of your real site. **Leave out everything about replication**, or
   this copy would exchange data with your other sites.

   ```yaml
   name: harpo-practice
   services:
     harpo:
       image: ryanjkendrick/harpo:0.12
       ports:
         - "127.0.0.1:8099:8080"             # this computer only
       environment:
         Harpo__SiteId: "main"
         Harpo__MasterKey: "${HARPO_MASTER_KEY:?}"
         Harpo__Backup__Enabled: "false"
         Auth__Mode: "Development"           # no directory and no codes: for a moment, on this computer
         Auth__SecondFactor: "Off"
         Auth__DevUsers__0__Username: "practice"
         Auth__DevUsers__0__Password: "practice"
         Auth__DevUsers__0__IsSiteAdmin: "true"
       volumes:
         - practice-data:/data
         - ./restore:/restore:ro
   volumes:
     practice-data:
   ```

3. Write the master key into a file called `.env` there: `HARPO_MASTER_KEY=…`. **Take it from the
   copy that you keep somewhere else**, not from the server. That is the part worth testing. Then
   run `chmod 600 .env`, so that only you can read it.
4. Restore, and start it:

   ```bash
   docker compose run --rm -u 0 harpo restore /restore/harpo-main-7f3a9c-20261230T020000Z.backup
   ```

   ```bash
   docker compose up -d
   ```

5. Open <http://localhost:8099> on the same computer, sign in as `practice` with the password
   `practice`, and look at a few passwords. You see all groups.
   - **Harpo on a server without a screen?** Run `ssh -L 8099:localhost:8099 your-server` on your
     own computer, and open the same address there. **Never take out `127.0.0.1`**: anybody who can
     reach the port could read every password.
   - **Your personal vault** isn't in the list, because you are signed in as somebody else. Go to
     *Administration → Personal vaults*, choose **Take over…** beside your name, and it opens as a
     group. The real one stays as it is.
6. Clean up. This deletes the copy, and nothing of the real site:

   ```bash
   docker compose -p harpo-practice down -v
   ```

   **Don't leave out `-p harpo-practice`.** In the folder of your real site, the command without it
   deletes the real database, and the backups beside it.

   Then delete the folder, because the master key and backups are in it.

## What to know about safety

- **Whoever has a backup and the master key can read everything in it**, personal vaults too. Keep
  the two apart.
- Without the key a backup says nothing but its name, which has the site ID and the time in it.
- **`Harpo__DatabaseKey` isn't needed to open a backup.** It protects names, usernames and the audit
  log in the database file. In a backup, the master key alone opens those as well.
- **After changing the master key**, older backups still need the old one, so keep it for as long as
  you keep those. To restore one, set the old key as `Harpo__PreviousMasterKeys__0`. A backup made
  during the change can need both keys. Harpo says so in its log and on the Administration page.
- **Purged passwords stay in the backups made before**, with the default settings for up to four
  weeks. The purge dialog names the date by which this site will have deleted them. **Harpo never
  deletes these, and purged passwords stay in them until you do:**
  - `harpo.db.before-restore-…`, the database from before a restore
  - backups in a folder that Harpo no longer uses
  - backups with other six characters in the name, from a database that this site had earlier, for
    example before it was started empty. The Administration page doesn't list them, but
    `docker compose run --rm harpo backups` does
  - copies that you or your tools have taken somewhere else, and old volumes
- If a secret must be gone at once, change it where it is used. That is safer than looking for every
  copy.

## When something goes wrong

Harpo gives its reasons on the Administration page and in the log (`docker compose logs harpo`).

| It says | What to do |
| --- | --- |
| The backup folder … does not exist, or Harpo may not look into it | Add the line under `volumes:` for the folder and run `docker compose up -d`, or let user `1654` read it |
| The backup could not be written to the folder … (Access … is denied) | The share isn't mounted, or was mounted after Harpo started: mount it, then run `docker compose restart harpo`. Otherwise user `1654` can't write there: see [Backups on another disk](#backups-on-another-disk) |
| There is not enough free disk space at … | Make room, or name a folder on another disk. The message says how much is needed |
| … is too slow or does not answer | The share hangs. At a start, Harpo waits a minute for it at most, and then starts without the backup from before the upgrade. Check the server of the share and the mount, then run `docker compose restart harpo` |
| There is no backup from before the last upgrade | Harpo started anyway, so that nobody is locked out. You may not be able to go back to the version before. The message has the reason |
| … passwords and other secrets in the last backup cannot be decrypted | They can't be read in Harpo either, for example because they come from a site with another master key. The backup is as good as the database |
| Harpo is still running on the database | `docker compose stop harpo`, then restore again |
| The master key does not open … | It isn't the key from the time of the backup. Set the older one as `Harpo__PreviousMasterKeys__0`. If the key is right, the file is damaged: take another one |
| The backup is of the site …, and this one is … | `Harpo__SiteId` has to be the one from the time of the backup |
| The backup comes from a newer version of Harpo | Use that version, or a later one, to restore it |

If restoring fails, the database from before stays in place. Should the server stop in the middle of
it, the next start of Harpo puts everything back as it was. **Can't get any further?** Keep the
backup, the key and any `harpo.db.before-restore-…` files, and
[open an issue](https://github.com/ryanjkendrick/Harpo/issues), without passwords, keys or the files
themselves.

## Settings

You don't have to set any of these.

| Setting | Default | Meaning |
| --- | --- | --- |
| `Harpo__Backup__Enabled` | `true` | `false`: Harpo makes no backups. Those that are there stay, and Harpo no longer deletes them |
| `Harpo__Backup__Path` | `/data/backups` | The folder. Harpo doesn't create one that you name |
| `Harpo__Backup__At` | `02:00` | The time of day. It is UTC unless you set `TZ`, such as `TZ: "Europe/London"` |
| `Harpo__Backup__EveryHours` | `24` | How far apart they are: 1, 2, 3, 4, 6, 8, 12 or 24. With `6`, they are made at 02:00, 08:00, 14:00 and 20:00 |
| `Harpo__Backup__KeepDays` | `7` | For how many days Harpo keeps one a day |
| `Harpo__Backup__KeepWeeks` | `4` | For how many weeks Harpo keeps one a week, and those from before an upgrade |

A value that makes no sense stops Harpo at the start, and the log says which one it is.

## Opening a backup without Harpo

You should never need this. It is here so that your passwords don't depend on this project.

A backup is an SQLite database in the format of **SQLCipher 4**, with its default settings. Its key
is worked out from the master key, in two steps:

1. **The master key as 32 bytes.** If `HARPO_MASTER_KEY` is Base64 for exactly 32 bytes, as with
   `openssl rand -base64 32`, it is those. Otherwise it is a passphrase, and they are PBKDF2 with
   HMAC-SHA256, the salt `Harpo.MasterKey.v1`, 210,000 rounds and 32 bytes of output.
2. **The key of the backup** is HMAC-SHA256 with those 32 bytes as the key, and the text
   `Harpo.Backup.v1`.

Give SQLCipher the result as a raw key, in hexadecimal: `PRAGMA key = "x'…64 characters…'";`

Then you can read names, usernames, groups and the audit log. Passwords, notes and 2FA secrets are
encrypted once more, with AES-256-GCM and the 32 bytes from step 1. They are stored as Base64, in
this order: a nonce of 12 bytes, a tag of 16 bytes, and the encrypted text. Notes have `enc:v1:` in
front. The current password of an entry is the newest row for it in `PasswordRevisions`.
