#!/usr/bin/env bash
# The commands backups, check and restore in the real image, as docs/backups-design.md says to use them:
# a database that is gone, one with a key of its own, a new master key, a backup Harpo may only
# read, and a restore killed at every moment. Whatever happens, the site starts with a whole database.
# Usage: restore.sh <image>. Needs Docker and the alpine image.
set -u
IMAGE=${1:?usage: restore.sh <image>}
RUN=harpo-restore-$$
AUTH=(-e Harpo__SiteId=main -e Auth__Mode=Development -e Auth__DevUsers__0__Username=alice -e Auth__DevUsers__0__Password=alice)
KEY=(-e Harpo__MasterKey=restore-test-key)
OUT=$(mktemp -d)
passed=0; failed=0
check() { # name, command...
  local name=$1; shift
  if "$@"; then echo "  ok   $name"; passed=$((passed + 1)); else echo "  FAIL $name"; failed=$((failed + 1)); fi
}
cleanup() {
  docker ps -aq --filter "name=^$RUN" | xargs -r docker rm -f >/dev/null 2>&1
  docker volume ls -q --filter "name=^$RUN" | xargs -r docker volume rm >/dev/null 2>&1
}
trap 'cleanup; rm -rf "$OUT"' EXIT

site() { # name, volume, extra docker arguments... : starts one and waits until it answers or has ended
  local name=$1 volume=$2; shift 2
  docker run -d --name "$RUN-$name" "${AUTH[@]}" -v "$RUN-$volume:/data" "$@" "$IMAGE" >/dev/null
  for _ in $(seq 1 120); do
    docker logs "$RUN-$name" 2>&1 | grep -q "Now listening" && return
    [ "$(docker inspect -f '{{.State.Status}}' "$RUN-$name")" = running ] || return; sleep 0.5
  done
}
backed_up() { for _ in $(seq 1 180); do docker logs "$RUN-$1" 2>&1 | grep -q "Made the backup" && return; sleep 0.5; done; return 1; }
command() { # what to call its output, volume, docker arguments... -- command...
  local name=$1 volume=$2; shift 2; local docker=()
  while [ "$1" != -- ]; do docker+=("$1"); shift; done; shift
  docker run --rm "${AUTH[@]}" -v "$RUN-$volume:/data" ${docker[@]+"${docker[@]}"} "$IMAGE" "$@" >"$OUT/$name" 2>&1
}
says() { grep -q "$2" "$OUT/$1"; }
in_volume() { docker run --rm -v "$RUN-$1:/data" alpine:3.25 sh -c "$2"; }
newest() { in_volume "$1" 'ls /data/backups | grep "\.backup$" | tail -1'; }
running() { [ "$(docker inspect -f '{{.State.Status}}' "$RUN-$1")" = running ] && docker logs "$RUN-$1" 2>&1 | grep -q "Now listening"; }
quiet() { ! docker logs "$RUN-$1" 2>&1 | grep -qi "fail:\|crit:\|unhandled"; }

# A site's database with a password in it, encrypted under restore-test-key as Harpo does, and what proves that key.
CANARY=0ue3BKgblKaJ1z48euUv7T4bczvpRPWqcKhVyaQNCuyiql+VuoBhhVIq9wU8ZBmPnHLBfhZ5
SECRET=OXBSyIALosK82es26tmgAqv/44lkhHAYBW8yjiAPywBnDQ==
seeded() { # name, more SQL
  docker volume create "$RUN-$1" >/dev/null
  site "$1-first" "$1" "${KEY[@]}" -e Harpo__Backup__Enabled=false; docker stop -t 10 "$RUN-$1-first" >/dev/null
  docker run -d --name "$RUN-$1-hold" -v "$RUN-$1:/data" alpine:3.25 sh -c 'apk add --no-cache sqlite >/dev/null && touch /tmp/ready; sleep 3600' >/dev/null
  for _ in $(seq 1 60); do docker exec "$RUN-$1-hold" test -e /tmp/ready 2>/dev/null && break; sleep 1; done
  docker exec -i "$RUN-$1-hold" sqlite3 -bail /data/harpo.db >/dev/null <<SQL
INSERT INTO SiteSettings (Id, Value) VALUES ('master-key-canary', '$CANARY');
INSERT INTO Groups (Id, Name, Description, CreatedBy, CreatedAtUtc, OriginSiteId, OriginSeq, UpdatedAtUtc, IsDeleted)
  VALUES ('11111111-1111-1111-1111-111111111111', 'Network', '', 'alice', '2026-01-01', 'main', 1, '2026-01-01', 0);
INSERT INTO PasswordEntries (Id, GroupId, Name, Icon, Url, Username, Notes, CreatedBy, CreatedAtUtc, UpdatedBy, OriginSiteId, OriginSeq, UpdatedAtUtc, IsDeleted)
  VALUES ('22222222-2222-2222-2222-222222222222', '11111111-1111-1111-1111-111111111111', 'router', '', '', '', '', 'alice', '2026-01-01', 'alice', 'main', 2, '2026-01-01', 0);
INSERT INTO PasswordRevisions (Id, EntryId, EncryptedPassword, CreatedBy, CreatedAtUtc, OriginSiteId, OriginSeq, UpdatedAtUtc, IsDeleted)
  VALUES ('33333333-3333-3333-3333-333333333333', '22222222-2222-2222-2222-222222222222', '$SECRET', 'alice', '2026-01-01', 'main', 3, '2026-01-01', 0);
$2
PRAGMA wal_checkpoint(TRUNCATE);
SQL
  docker exec "$RUN-$1-hold" chown -R 1654:1654 /data
}

# Three sites, each with a backup made half a minute after the start.
plain() {
  seeded plain ""
  site plain plain "${KEY[@]}"; backed_up plain
  command list plain "${KEY[@]}" -- backups
  docker exec "$RUN-plain" dotnet Harpo.dll check "$(newest plain)" >"$OUT/check-running" 2>&1; echo $? >"$OUT/check-running.code"
  command running plain "${KEY[@]}" -- restore "$(newest plain)"; echo $? >"$OUT/running.code"
  docker stop -t 10 "$RUN-plain" >/dev/null
  command typo plain "${KEY[@]}" -- resotre x; echo $? >"$OUT/typo.code"
  command wrongkey plain -e Harpo__MasterKey=another -- restore "$(newest plain)"; echo $? >"$OUT/wrongkey.code"
  command othersite plain "${KEY[@]}" -e Harpo__SiteId=paris -- check "$(newest plain)"; echo $? >"$OUT/othersite.code"
  in_volume plain 'rm /data/harpo.db*'
  command gone plain "${KEY[@]}" -- restore "/data/backups/$(newest plain)"; echo $? >"$OUT/gone.code"
  docker exec "$RUN-plain-hold" sqlite3 /data/harpo.db "SELECT EncryptedPassword FROM PasswordRevisions" >"$OUT/password"
  docker exec "$RUN-plain-hold" chown -R 1654:1654 /data
  site plain-again plain "${KEY[@]}"
}
keyed() {
  seeded keyed ""; docker volume create "$RUN-copy" >/dev/null
  site keyed keyed "${KEY[@]}" -e Harpo__DatabaseKey=first; backed_up keyed; docker stop -t 10 "$RUN-keyed" >/dev/null
  # The backup alone, on another server, where it may only be read, with new keys.
  docker run --rm -v "$RUN-keyed:/from:ro" -v "$RUN-copy:/to" alpine:3.25 sh -c 'cp /from/backups/*.backup /to/a.backup; chmod 444 /to/a.backup'
  docker volume create "$RUN-new" >/dev/null
  NEW=(-e Harpo__MasterKey=changed-since -e Harpo__PreviousMasterKeys__0=restore-test-key -e Harpo__DatabaseKey=second)
  # The database key comes after the file this time, where .NET would take it for the value of a setting called "copy/a.backup".
  command moved new "${NEW[@]:0:4}" -v "$RUN-copy:/copy:ro" -- restore /copy/a.backup --Harpo:DatabaseKey=second; echo $? >"$OUT/moved.code"
  site new new "${NEW[@]}"
  # As root, because only root can read the backup, in place of a database, on an empty volume, and in place
  # of a database that root has copied there.
  docker run --rm -v "$RUN-copy:/copy" alpine:3.25 sh -c 'cp /copy/a.backup /copy/root.backup; chmod 400 /copy/root.backup'
  docker volume create "$RUN-empty" >/dev/null; docker volume create "$RUN-copied" >/dev/null; docker stop -t 10 "$RUN-new" >/dev/null
  for v in new empty copied; do
    [ $v = copied ] && docker run --rm -v "$RUN-new:/from:ro" -v "$RUN-copied:/data" alpine:3.25 sh -c 'cp /from/harpo.db /data/; chown 0:0 /data/harpo.db; chmod 600 /data/harpo.db; chown 1654:1654 /data'
    command "root-$v" "$v" -u 0 "${NEW[@]}" -v "$RUN-copy:/copy:ro" -- restore /copy/root.backup; echo $? >"$OUT/root-$v.code"
    docker run --rm -v "$RUN-$v:/data" alpine:3.25 sh -c 'stat -c "%u %n" /data/harpo.db* | grep -v before-restore' >"$OUT/root-$v.files"
    site "root-$v" "$v" "${NEW[@]}"
  done
}
# A big one, whose restore is killed over and over, a little later each time after it began to write.
killed() {
  seeded big "CREATE TABLE Marker (x); WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 25000) INSERT INTO Marker SELECT randomblob(2000) FROM n;"
  site big big "${KEY[@]}"; backed_up big; docker stop -t 10 "$RUN-big" >/dev/null
  local backup; backup=$(newest big)
  : >"$OUT/killed"; echo 0 >"$OUT/killed.bad"
  for wait in "recrypt-tmp 0" "recrypt-tmp 0.2" "recrypt-tmp 0.4" "recrypt-tmp 0.6" "recrypt-tmp 0.9" "recrypt-tmp 1.2" "before-restore* 0"; do
    local name="$RUN-kill-$RANDOM$RANDOM"
    docker exec "$RUN-big-hold" sh -c 'rm -f /data/harpo.db.before-restore*'
    docker run -d --name "$name" "${AUTH[@]}" "${KEY[@]}" -v "$RUN-big:/data" "$IMAGE" restore "$backup" >/dev/null
    docker exec "$RUN-big-hold" timeout 60 sh -c "until ls /data/harpo.db.${wait% *} >/dev/null 2>&1; do sleep 0.01; done; sleep ${wait#* }"
    docker kill "$name" >/dev/null 2>&1
    { echo "$wait: $(docker inspect -f '{{.State.ExitCode}}' "$name")"; docker exec "$RUN-big-hold" ls /data; } >>"$OUT/killed"
    # The usual name always has a whole database.
    [ "$(docker exec "$RUN-big-hold" sqlite3 /data/harpo.db "PRAGMA integrity_check; SELECT count(*) FROM Marker" | tr '\n' ' ')" = "ok 25000 " ] || echo 1 >"$OUT/killed.bad"
    docker exec "$RUN-big-hold" chown -R 1654:1654 /data
  done
  command after-kills big "${KEY[@]}" -- restore "$backup"; echo $? >"$OUT/after-kills.code"
  site big-after big "${KEY[@]}" -e Harpo__Backup__Enabled=false
  docker exec "$RUN-big-hold" ls /data >"$OUT/big-files"
}
plain & keyed & killed & wait
code() { [ "$(cat "$OUT/$1.code")" = "$2" ]; }

echo "While Harpo runs"
check "backups lists them" says list "harpo-main-.*\.backup"
check "check works" code check-running 0
check "check says what is in it" says check-running "Backup of the site 'main' from .* UTC, with 1 group and 1 password"
check "restore refuses" code running 1
check "restore says why" says running "still running"

echo "Mistakes"
check "an unknown command does not start a site" code typo 2
check "the wrong master key is refused" code wrongkey 1
check "the wrong master key: says so" says wrongkey "master key does not open"
check "another site's backup is refused" code othersite 1

echo "The database is gone"
check "restore works" code gone 0
check "the password is back" grep -qxF "$SECRET" "$OUT/password"
check "the site starts" running plain-again
check "without errors" quiet plain-again
check "and does not take it for a new one" bash -c '! docker logs "$1" 2>&1 | grep -qi "baselined\|Applying migration"' _ "$RUN-plain-again"
docker stop -t 10 "$RUN-plain-again" >/dev/null
docker exec "$RUN-plain-hold" sqlite3 /data/harpo.db "SELECT Username, Action, Target FROM AuditEvents WHERE Action = 'backup.restore'" >"$OUT/audit"
check "and its audit log has the restore, once" [ "$(cat "$OUT/audit")" = "server|backup.restore|$(newest plain)" ]

echo "Another server, with a new master key and database key"
check "restore works from where it may only read" code moved 0
check "it says to keep the previous key for now" says moved "previous master key"
check "it says that there was no database" says moved "There was no database at"
check "the site starts" grep -q "Now listening" <(docker logs "$RUN-new" 2>&1)
check "it encrypts with a database key given after the file" says moved "The file is encrypted"
check "with its new database key" bash -c 'docker logs "$1" 2>&1 | grep -q "database file is encrypted"' _ "$RUN-new"
check "with everything under the new master key" bash -c 'docker logs "$1" 2>&1 | grep -q "re-encrypted 1 password"' _ "$RUN-new"
check "without errors" quiet new

echo "As root"
for v in new empty copied; do
  check "restore works ($v volume)" code "root-$v" 0
  check "nothing is left that Harpo may not write ($v volume)" bash -c '! grep "harpo.db" "$1" | grep -v "\.lock$" | grep -qv "^1654 "' _ "$OUT/root-$v.files"
  check "the site starts ($v volume)" running "root-$v"
  check "without errors ($v volume)" quiet "root-$v"
done

echo "Killed while restoring"
check "there was a whole database every time" [ "$(cat "$OUT/killed.bad")" = 0 ]
check "some were in the middle" grep -qx "harpo.db.recrypt-tmp" "$OUT/killed"
check "it works in the end" code after-kills 0
check "the site starts" running big-after
check "nothing half done is left" bash -c '! grep -q "recrypt-tmp" "$1"' _ "$OUT/big-files"
check "nor the note about it" bash -c '! grep -q "restoring" "$1"' _ "$OUT/big-files"
check "the database from before is kept" grep -q "before-restore" "$OUT/big-files"

[ "$failed" = 0 ] || tail -n +1 "$OUT"/*
echo "$passed passed, $failed failed"
[ "$failed" = 0 ]
