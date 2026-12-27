#!/usr/bin/env bash
# Backups by the real image, where the unit tests cannot go: a share that is not there, a
# folder Harpo may not write to, a full disk, and a Harpo killed in the middle of one. No
# failure may stop the site or leave a file that looks like a backup.
# Usage: backups.sh <image>. Needs Docker and the alpine image.
set -u
IMAGE=${1:?usage: backups.sh <image>}
RUN=harpo-backups-$$
ENVS=(-e Harpo__SiteId=main -e Harpo__MasterKey=backup-test-master-key -e Auth__Mode=Development
  -e Auth__DevUsers__0__Username=alice -e Auth__DevUsers__0__Password=alice -e Auth__DevUsers__0__IsSiteAdmin=true)
UID_GID=1654
DONE='Made the backup\|The backup failed'
NOTES=$(mktemp -d)
passed=0; failed=0
check() { # name, command...
  local name=$1; shift
  if "$@"; then echo "  ok   $name"; passed=$((passed + 1)); else echo "  FAIL $name"; failed=$((failed + 1)); fi
}
cleanup() {
  docker ps -aq --filter "name=^$RUN" | xargs -r docker rm -f >/dev/null 2>&1
  docker volume ls -q --filter "name=^$RUN" | xargs -r docker volume rm >/dev/null 2>&1
}
trap 'cleanup; rm -rf "$NOTES"' EXIT

site() { # name, extra docker arguments...
  local name=$1; shift
  docker run -d --name "$RUN-$name" "${ENVS[@]}" "$@" "$IMAGE" >/dev/null
}
logs() { docker logs "$RUN-$1" 2>&1; }
says() { logs "$1" | grep -q "$2"; }
silent() { ! logs "$1" | grep -q "$2"; }
answer() { docker exec "$RUN-$1" bash -c 'exec 3<>/dev/tcp/127.0.0.1/8080 && printf "GET $1 HTTP/1.0\r\n\r\n" >&3 && cat <&3' _ "$2"; }
healthy() { answer "$1" /healthz | grep -q "200 OK"; }
monitored() { answer "$1" /healthz/backup | grep -q "^HTTP/1.1 $2 "; }
wait_for() { # name, text: a backup comes half a minute after the start
  for _ in $(seq 1 180); do says "$1" "$2" && return; [ "$(docker inspect -f '{{.State.Status}}' "$RUN-$1")" = running ] || return; sleep 0.5; done
}
files() { docker exec "$RUN-$1" sh -c "ls $2" 2>/dev/null; }
count() { files "$1" "$2" | grep -c 'harpo-main-[0-9a-f]\{6\}-[0-9]\{8\}T[0-9]\{6\}Z\.backup$'; }
has() { [ "$(count "$1" "$2")" = "$3" ]; }
no_leftovers() { ! files "$1" /data | grep -q backup-tmp && ! files "$1" "$2" | grep -q '\.part$'; }
sealed() { ! docker exec "$RUN-$1" sh -c "cat $2/*.backup" | grep -aq 'SQLite format\|CREATE TABLE'; }

# Prepares a site with a big database on a volume, held by a container with sqlite in it.
big() { # name, arguments for its volume...
  local v=$RUN-$1; docker volume create "${@:2}" "$v" >/dev/null
  site "$1-first" -e Harpo__Backup__Enabled=false -v "$v:/data"
  wait_for "$1-first" "Now listening"
  docker stop -t 10 "$RUN-$1-first" >/dev/null
  docker run -d --name "$RUN-$1-hold" -v "$v:/data" alpine:3.22 sh -c 'apk add --no-cache sqlite >/dev/null && touch /tmp/ready; sleep 3600' >/dev/null
  for _ in $(seq 1 60); do docker exec "$RUN-$1-hold" test -e /tmp/ready 2>/dev/null && break; sleep 1; done
  docker exec -i "$RUN-$1-hold" sqlite3 /data/harpo.db >/dev/null <<SQL
CREATE TABLE Marker (x);
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < $ROWS) INSERT INTO Marker SELECT randomblob(2000) FROM n;
PRAGMA wal_checkpoint(TRUNCATE);
SQL
  docker exec "$RUN-$1-hold" chown -R $UID_GID /data
}
# Kills a site as soon as a file shows how far its backup is, notes what is there, and starts it again.
killed() { # name, the file
  local v=$RUN-$1
  ROWS=75000 big "$1" # 150 MB, so that a backup takes a few seconds
  site "$1" -v "$v:/data"
  docker exec "$RUN-$1-hold" timeout 90 sh -c "until ls $2 >/dev/null 2>&1; do sleep 0.02; done"
  docker kill "$RUN-$1" >/dev/null
  docker exec "$RUN-$1-hold" sh -c "ls /data /data/backups" > "$NOTES/$1"
  site "$1-after" -v "$v:/data"
  wait_for "$1-after" "$DONE"
}

# Fills a volume to the last byte while the database is being copied.
filled() {
  ROWS=30000 big filling --driver local --opt type=tmpfs --opt device=tmpfs --opt "o=size=250m,uid=$UID_GID,gid=$UID_GID"
  site filling -v "$RUN-filling:/data"
  docker exec "$RUN-filling-hold" timeout 90 sh -c 'until ls /data/harpo.db.backup-tmp >/dev/null 2>&1; do sleep 0.02; done; dd if=/dev/zero of=/data/fill bs=1M 2>/dev/null'
  wait_for filling "$DONE"
}

# Everything at once, as each site spends most of the time waiting for its first backup.
docker volume create "$RUN-share" >/dev/null
docker run --rm -v "$RUN-share:/share" alpine:3.22 sh -c "mkdir /share/ours /share/closed; chown $UID_GID /share/ours; chmod 755 /share/closed; echo x > /share/ours/harpo-main-0000-20250101T000000Z.backup.part; chown $UID_GID /share/ours/*"
docker volume create --driver local --opt type=tmpfs --opt device=tmpfs --opt "o=size=16m,uid=$UID_GID,gid=$UID_GID" "$RUN-small" >/dev/null
killed copying /data/harpo.db.backup-tmp & COPYING=$!
killed moving '/data/backups/*.part' & MOVING=$!
filled & FILLING=$!
site default
site key -e Harpo__DatabaseKey=backup-test-database-key
site share -e Harpo__Backup__Path=/share/ours -v "$RUN-share:/share"
site missing -e Harpo__Backup__Path=/backups
site closed -e Harpo__Backup__Path=/share/closed -v "$RUN-share:/share"
site full -v "$RUN-small:/data"
site off -e Harpo__Backup__Enabled=false
site typo -e Harpo__Backup__At=2am
for s in default key share missing closed full; do wait_for "$s" "$DONE"; done

echo "Without any settings"
check "a backup is made soon after the start" has default /data/backups 1
check "nothing half done is left" no_leftovers default /data/backups
check "the file gives nothing away" sealed default /data/backups
check "monitoring hears that it works" monitored default 200
check "a site with a database key has one too" has key /data/backups 1

echo "In a folder that was named"
check "the backup is there" has share /share/ours 1
check "and not in the default folder" [ "$(count share /data/backups)" = 0 ]
check "what another Harpo is writing there is left alone" bash -c 'grep -q "harpo-main-0000-2025" <<<"$1"' _ "$(files share /share/ours)"

echo "When it cannot work"
check "a missing folder: says so" says missing "check that the share is mounted"
check "a missing folder: Harpo still works" healthy missing
check "a missing folder: monitoring hears of it" monitored missing 503
check "a missing folder: and of nothing else" bash -c '[ "$(tail -1 <<<"$1")" = "{\"status\":\"failing\"}" ]' _ "$(answer missing /healthz/backup)"
check "a closed folder: says so" says closed "could not be written to the folder '/share/closed'"
check "a closed folder: Harpo still works" healthy closed
check "a closed folder: nothing half done is left" no_leftovers closed /share/closed
check "a full disk: says so" says full "not enough free disk space at '/data'"
check "a full disk: Harpo still works" healthy full
check "a full disk: monitoring hears of it" monitored full 503
check "a full disk: nothing half done is left" no_leftovers full /data/backups
wait "$FILLING"
check "a disk that fills up meanwhile: it did" [ "$(docker exec "$RUN-filling-hold" df -k /data | tail -1 | awk '{print $4}')" -lt 71680 ]
check "a disk that fills up meanwhile: says so" says filling "not enough free disk space\|No space left"
check "a disk that fills up meanwhile: Harpo still works" healthy filling
check "a disk that fills up meanwhile: nothing half done is left" no_leftovers filling /data/backups
check "a disk that fills up meanwhile: nothing looks like a backup" has filling /data/backups 0
check "each is tried again" says missing "Trying again in 15 minutes"

echo "Settings"
check "turned off: says so" says off "makes no backups"
check "turned off: makes none" [ "$(count off /data/backups)" = 0 ]
check "turned off: monitoring hears of it" monitored off 503
check "a time that is none: does not start" [ "$(docker inspect -f '{{.State.Status}}' "$RUN-typo")" = exited ]
check "a time that is none: says which setting" says typo "Harpo:Backup:At is '2am'"

echo "Killed while making a backup"
wait "$COPYING" "$MOVING"
check "while copying: it was in the middle" grep -q "backup-tmp" "$NOTES/copying"
check "while copying: nothing looks like a backup" bash -c '! grep -q "\.backup$" "$1"' _ "$NOTES/copying"
check "while writing to the folder: it was in the middle" grep -q "\.part$" "$NOTES/moving"
check "while writing to the folder: nothing looks like a backup" bash -c '! grep -q "\.backup$" "$1"' _ "$NOTES/moving"
for s in copying moving; do
  check "while $s: the next start makes one" has "$s-after" /data/backups 1
  check "while $s: and removes what was left" no_leftovers "$s-after" /data/backups
done

echo "$passed passed, $failed failed"
[ "$failed" = 0 ]
