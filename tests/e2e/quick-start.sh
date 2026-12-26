#!/usr/bin/env bash
# The README's quick start, followed with the docker-compose.yml people download: the
# master key, the setup code, the first account. Then its commented blocks, uncommented.
# Only the image differs, so this tells whether the file and the instructions still fit
# the code before a release does.
# Usage: quick-start.sh <image>. Needs Docker and curl, port 8080, and no container
# named "harpo": the file uses both, so do not run this where Harpo is installed.
set -u
IMAGE=${1:?usage: quick-start.sh <image>}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
URL=http://localhost:8080
if [ -n "$(docker ps -aq --filter 'name=^harpo$')" ]; then
  echo "There is a container named harpo here already. Leaving it alone." >&2
  exit 1
fi
export COMPOSE_PROJECT_NAME=harpo-quick-start-$$
DIR=$(mktemp -d)
cd "$DIR" || exit 1
passed=0; failed=0
check() { # name, command...
  local name=$1; shift
  if "$@"; then echo "  ok   $name"; passed=$((passed + 1)); else echo "  FAIL $name"; failed=$((failed + 1)); fi
}
cleanup() {
  [ "$failed" -eq 0 ] || docker compose logs harpo 2>&1 | tail -40
  docker compose down -v -t 1 >/dev/null 2>&1
  cd / && rm -rf "$DIR"
}
trap cleanup EXIT
up() { # starts it and waits for its first page
  docker compose up -d 2>&1 | grep -iE 'error|denied'
  for _ in $(seq 1 60); do curl -sf -o /dev/null "$URL/healthz" && return; sleep 1; done
  echo "  Harpo did not come up"; return 1
}
at() { curl -s -L -b jar -c jar -o "${2:-page}" -w '%{url_effective}' "$URL$1"; }
holds() { grep -q "$1" "${2:-page}"; }

cp "$ROOT/docker-compose.yml" .
printf 'services:\n  harpo:\n    image: %s\n' "$IMAGE" > docker-compose.override.yml

# The command as the README has it, so that a slip there shows here.
KEY_COMMAND=$(grep -m1 'openssl rand -base64 32)" > .env' "$ROOT/README.md" | sed 's/^ *//')
check "the README has a command for the master key" test -n "$KEY_COMMAND"
check "without a key it does not start, and says why" sh -c 'docker compose config 2>&1 | grep -q "Set HARPO_MASTER_KEY"'
eval "$KEY_COMMAND"
cp .env first.env
eval "$KEY_COMMAND"
check "the command makes a key of 32 bytes" sh -c 'test "$(cut -d= -f2- .env | openssl base64 -d | wc -c)" -eq 32'
check "and leaves one that is there alone" cmp -s .env first.env

check "Harpo starts" up
check "reachable from this computer only" sh -c 'docker compose port harpo 8080 | grep -q "^127\.0\.0\.1:8080$"'
CODE=$(for _ in $(seq 1 20); do
  docker compose logs --no-log-prefix harpo | grep -oE '([2-9A-Z]{5}-){3}[2-9A-Z]{5}' | tail -1 | grep . && break; sleep 1; done)
check "the log has a setup code" test -n "$CODE"
check "every page leads to the setup" test "$(at /)" = "$URL/setup"
TOKEN=$(grep -oE 'name="__RequestVerificationToken" value="[^"]+"' page | head -1 | sed 's/.*value="//; s/"$//')
curl -s -o page -b jar -c jar "$URL/setup" --data-urlencode "__RequestVerificationToken=$TOKEN" --data _handler=setup \
  --data "Model.Code=$CODE" --data Model.Username=ada --data "Model.DisplayName=Ada" \
  --data-urlencode "Model.Password=correct horse battery" --data-urlencode "Model.Repeat=correct horse battery"
check "which makes the first account and signs it in, as a site admin" test "$(at /admin)" = "$URL/admin"
check "who can add others there" holds 'id="accounts"'

# Someone with a directory uncomments that block. No directory answers here, but Harpo starts without one.
cp docker-compose.yml shipped.yml
uncomment() { # from the line with this heading to the next empty one
  sed -E "/^ *# --- $1/,/^ *\$/ s/^( *)# (Auth__(Mode|(Ldap|Oidc)__[A-Za-z]+): )/\\1\\2/" shipped.yml > docker-compose.yml
}
uncomment "Active Directory"
check "the Active Directory block has all it needs" test "$(docker compose config | grep -cE '^ +Auth__(Mode|Ldap__(Server|Port|UseSsl|UpnSuffix|SearchBase|AdminGroup)): ')" -eq 7
check "Harpo starts with it" up
rm -f jar
check "and asks for an Active Directory account" sh -c "curl -s $URL/login | grep -q 'Sign in with your Active Directory account'"

# The same for single sign-on. No provider answers either.
uncomment "Single sign-on"
check "the single sign-on block has all it needs" test "$(HARPO_OIDC_SECRET=x docker compose config | grep -cE '^ +Auth__(Mode|Oidc__(Authority|ClientId|ClientSecret|PublicUrl|UsernameClaim|AdminClaim|AdminValue)): ')" -eq 8
export HARPO_OIDC_SECRET=x
check "Harpo starts with it" up
rm -f jar
check "and has the button" sh -c "curl -s $URL/login | grep -q 'Sign in with single sign-on'"

sed -E '/^  # caddy:/,/caddy-data:\/data/ s/^  # /  /; s/^  # (caddy-data:)$/  \1/' shipped.yml > docker-compose.yml
check "the HTTPS block is a valid service" sh -c 'docker compose config --services | grep -qx caddy'
cp shipped.yml docker-compose.yml
check "back on the shipped file" up
check "the account is still there, and setup closed" test "$(at /setup)" = "$URL/login"

echo; echo "$passed/$((passed + failed)) checks passed"
[ "$failed" -eq 0 ]
