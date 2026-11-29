#!/bin/bash
# ARTEX desktop launcher (macOS) — double-click from Finder, or run ./artex.command
#
# One action, start to finish:
#   1. make sure Docker is running (starts colima if that is your runtime)
#   2. bring up the ARTEX stack with docker compose
#   3. wait until the API is healthy
#   4. decide setup-vs-login from GET /api/auth/status:
#        - not set up  -> copy the one-time setup token to the clipboard and open /setup
#        - set up      -> open /login
#   5. open the UI in your default browser
#
# It only ever brings the stack UP and opens the UI; it changes no data and sets no
# password itself. Re-running it is safe: compose is idempotent and the browser just
# reopens. Pass --no-build to skip the image rebuild (faster when nothing changed);
# pass --stop to bring the stack down instead of up.
#
# This targets the Docker Compose deployment (docker-compose.yml). For the prebuilt-
# binary path use start.sh instead.
set -u

cd "$(dirname "$0")" || exit 1

BASE_URL="http://localhost:8787"
SERVICE="artex"
BUILD=1
ACTION="up"

for arg in "$@"; do
	case "$arg" in
		--no-build) BUILD=0 ;;
		--stop) ACTION="stop" ;;
		-h|--help)
			# Print the header comment block (lines after the shebang, up to the first
			# non-comment line), stripping the leading "# ".
			awk 'NR==1{next} /^#/{sub(/^# ?/,""); print; next} {exit}' "$0"
			exit 0
			;;
		*) echo "unknown argument: $arg (try --help)" >&2; exit 2 ;;
	esac
done

# --- pretty output -----------------------------------------------------------
if [ -t 1 ]; then B=$'\033[1m'; G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; Z=$'\033[0m'; else B=; G=; Y=; R=; Z=; fi
step() { printf '%s==>%s %s\n' "$B" "$Z" "$1"; }
ok()   { printf '%s  ok%s %s\n' "$G" "$Z" "$1"; }
warn() { printf '%s  !!%s %s\n' "$Y" "$Z" "$1"; }
die()  { printf '%s error:%s %s\n' "$R" "$Z" "$1" >&2; printf '\nPress Return to close.\n'; read -r _ 2>/dev/null; exit 1; }

# A double-clicked .command window closes instantly on exit; pause so errors stay readable.
finish() { printf '\n%sDone.%s You can close this window.\n' "$B" "$Z"; }

# --- compose wrapper ---------------------------------------------------------
# Prefer the v2 plugin (`docker compose`); fall back to the legacy `docker-compose`.
compose() {
	if docker compose version >/dev/null 2>&1; then
		docker compose "$@"
	else
		docker-compose "$@"
	fi
}

command -v docker >/dev/null 2>&1 || die "Docker is not installed. Install Docker Desktop or colima (brew install colima docker), then run this again."

# --- stop path ---------------------------------------------------------------
if [ "$ACTION" = "stop" ]; then
	step "Stopping the ARTEX stack"
	compose down && ok "stack stopped" || warn "compose down reported a problem"
	finish
	exit 0
fi

# --- 1. Docker daemon --------------------------------------------------------
step "Checking the Docker engine"
if ! docker info >/dev/null 2>&1; then
	if command -v colima >/dev/null 2>&1; then
		warn "Docker engine not reachable — starting colima (this can take a minute)"
		colima start || die "colima failed to start. Run 'colima start' yourself and watch the output."
	else
		die "The Docker engine is not running. Start Docker Desktop (or your colima VM) and run this again."
	fi
	docker info >/dev/null 2>&1 || die "The Docker engine is still not reachable after starting it."
fi
ok "Docker engine is up"

# --- 2. bring the stack up ---------------------------------------------------
if [ "$BUILD" -eq 1 ]; then
	step "Building and starting the stack (docker compose up -d --build)"
	compose up -d --build || die "docker compose failed. Scroll up for the build/startup error."
else
	step "Starting the stack (docker compose up -d)"
	compose up -d || die "docker compose failed. Scroll up for the startup error."
fi
ok "containers are up"

# --- 3. wait for the API to be healthy ---------------------------------------
# /api/auth/status is auth-exempt and returns 200 only once the server AND its
# database are ready (it answers 503 while the DB is still starting), so a 200 here
# is a stronger readiness signal than a bare TCP connect.
step "Waiting for the API at $BASE_URL"
code=""
for i in $(seq 1 90); do   # up to ~180s: first build + Postgres init can be slow
	code=$(curl -fsS -o /dev/null -w '%{http_code}' --max-time 3 "$BASE_URL/api/auth/status" 2>/dev/null || true)
	[ "$code" = "200" ] && break
	printf '.'
	sleep 2
done
printf '\n'
[ "$code" = "200" ] || die "The API never became healthy. Check the logs:  docker compose logs $SERVICE"
ok "API is healthy"

# --- 4. setup vs login -------------------------------------------------------
status_body=$(curl -fsS --max-time 5 "$BASE_URL/api/auth/status" 2>/dev/null || true)
# Minimal JSON parse (no jq dependency). Only an explicit initialized:false opens
# /setup; an unreadable/ambiguous answer opens /login instead. This mirrors the
# server's own stance (authStatus): never push the user toward setup on uncertainty,
# since that is the path that could overwrite an existing admin password.
case "$status_body" in
	*'"initialized":false'*|*'"initialized": false'*) NEEDS_SETUP=1 ;;
	*) NEEDS_SETUP=0 ;;
esac

if [ "$NEEDS_SETUP" -eq 0 ]; then
	URL="$BASE_URL/login"
	step "Admin password is set — opening the login page"
else
	URL="$BASE_URL/setup"
	step "No admin password yet — fetching the one-time setup token"
	# The token is printed to the server console (stderr) once, while no password is set:
	#   [auth] ... Setup token for the /setup page: <token>
	token=$(compose logs --no-color "$SERVICE" 2>&1 | grep -F "Setup token for the /setup page:" | tail -1 | awk '{print $NF}')
	if [ -n "$token" ]; then
		if command -v pbcopy >/dev/null 2>&1; then
			printf '%s' "$token" | pbcopy && ok "setup token copied to your clipboard — just paste it on the page"
		fi
		printf '\n    %sSetup token:%s %s\n\n' "$B" "$Z" "$token"
	else
		warn "Could not read the setup token from the logs. Get it with:  docker compose logs $SERVICE | grep 'Setup token'"
	fi
fi

# --- 5. open the UI ----------------------------------------------------------
if command -v open >/dev/null 2>&1; then
	open "$URL" && ok "opened $URL"
else
	ok "open this in your browser: $URL"
fi

finish
