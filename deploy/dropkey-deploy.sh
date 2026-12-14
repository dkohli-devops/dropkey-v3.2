#!/usr/bin/env bash
# DropKey deploy: brings the server to ONE commit of main and restarts the app with it.
#
# Installed (by hand, as root) at /usr/local/sbin/dropkey-deploy:
#     install -o root -g root -m 0755 deploy/dropkey-deploy.sh /usr/local/sbin/dropkey-deploy
# GitHub Actions runs it through the SSM document DropKey-Deploy, which only accepts a 40-character commit SHA.
# The copy in the repo is for review and history; the installed copy is what runs. A change to this file takes
# effect only when someone installs it again (the script warns when the two differ).
#
#   dropkey-deploy <40-char commit SHA>
#
# Steps: lock -> checks (clean tree, commit is the tip of origin/main) -> fast-forward -> docker compose up --build
#        -> health check -> on failure: back to the previous commit, rebuild, health check again.
set -Eeuo pipefail
umask 022
export HOME="${HOME:-/root}"                         # SSM starts commands without HOME: git and ssh need it
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"

REPO="${DK_REPO:-/home/ubuntu/dropkey-organized}"
HEALTH_URL="${DK_HEALTH_URL:-https://127.0.0.1/health}"
HEALTH_HOST="${DK_HEALTH_HOST:-dropkey.org}"
HEALTH_TRIES="${DK_HEALTH_TRIES:-30}"                # x 2 s
LOCK="${DK_LOCK:-/run/lock/dropkey-deploy.lock}"
LOG="${DK_LOG:-/var/log/dropkey-deploy.log}"
LOCK_WAIT="${DK_LOCK_WAIT:-600}"                    # seconds

SHA="${1:-}"
log()  { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$LOG"; }
fail() { log "FAILED: $*"; exit 1; }
g()    { git -C "$REPO" -c safe.directory="$REPO" "$@"; }

[[ "$SHA" =~ ^[0-9a-f]{40}$ ]] || fail "usage: dropkey-deploy <40-character commit SHA>"

exec 9>"$LOCK"
flock -w "$LOCK_WAIT" 9 || fail "another deploy is still running (waited $LOCK_WAIT s)"

healthy() {
  local i code
  for ((i = 1; i <= HEALTH_TRIES; i++)); do
    code=$(curl -sk -o /dev/null -w '%{http_code}' -H "Host: $HEALTH_HOST" --max-time 5 "$HEALTH_URL" || true)
    [[ "$code" == 200 ]] && { log "health check: 200 (try $i)"; return 0; }
    sleep 2
  done
  log "health check: no 200 after $HEALTH_TRIES tries (last: ${code:-none})"
  return 1
}
build_and_start() {   # returns non-zero when the build or the start fails (handled below, not by set -e)
  local out rc=0
  out=$(cd "$REPO" && docker compose up -d --build --remove-orphans 2>&1) || rc=$?
  printf '%s\n' "$out" | tail -n 5 | tee -a "$LOG"
  [[ $rc -eq 0 ]] || log "docker compose up failed (exit $rc)"
  return "$rc"
}

log "deploy of ${SHA:0:12} requested"
cd "$REPO"

# 1. nobody changed tracked files by hand on the server (they would be lost or block the update)
if [[ -n "$(g status --porcelain --untracked-files=no)" ]]; then
  g status --short --untracked-files=no | tee -a "$LOG"
  fail "tracked files were changed on the server; commit them through a pull request or undo them first"
fi
[[ "$(g symbolic-ref --short -q HEAD || true)" == "main" ]] || fail "the server checkout is not on branch main"

# 2. only the newest commit of main is deployed (an older run must not roll the site back)
g fetch --quiet origin main
TIP=$(g rev-parse origin/main)
[[ "$SHA" == "$TIP" ]] || fail "${SHA:0:12} is not the newest commit of main (that is ${TIP:0:12}); its own run deploys it"

PREV=$(g rev-parse HEAD)
if [[ "$PREV" == "$SHA" ]]; then
  log "already at ${SHA:0:12}: rebuilding and checking it again"
else
  g merge --ff-only --quiet "$SHA" || fail "cannot fast-forward ${PREV:0:12} to ${SHA:0:12}"
  log "code: ${PREV:0:12} -> ${SHA:0:12}"
fi

# 3. the installed deploy script is the reviewed one
if [[ -f "$REPO/deploy/dropkey-deploy.sh" ]] && ! cmp -s "$REPO/deploy/dropkey-deploy.sh" "$0"; then
  log "NOTE: deploy/dropkey-deploy.sh in the repo differs from the installed $0 - review it and install it again"
fi

# 4. build, start, check; on failure back to the previous commit
if build_and_start && healthy; then
  docker image prune -f >/dev/null 2>&1 || true      # only dangling images (old builds)
  log "OK: ${SHA:0:12} is live"
  exit 0
fi

if [[ "$PREV" == "$SHA" ]]; then
  fail "the app is not healthy after a rebuild of the same commit; look at: docker compose logs --tail 80 app"
fi
log "ROLLBACK to ${PREV:0:12}"
g reset --keep --quiet "$PREV"
if build_and_start && healthy; then
  fail "${SHA:0:12} was not healthy; rolled back to ${PREV:0:12}, which is live again"
fi
fail "${SHA:0:12} was not healthy and ${PREV:0:12} is not healthy either; look at: docker compose logs --tail 80 app"
