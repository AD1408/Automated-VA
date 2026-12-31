#!/usr/bin/env bash
# Manage the Greenbone Community Edition (OpenVAS) stack and keep its admin password
# in perfect sync with VulnScan's .env — the #1 reason OpenVAS "won't authenticate".
#
#   bash scripts/openvas.sh up               # start Greenbone, set+verify the admin password
#   bash scripts/openvas.sh reset-password    # re-sync the password (fixes auth failures)
#   bash scripts/openvas.sh doctor            # check everything end to end
#   bash scripts/openvas.sh status | down
#
# The first start syncs vulnerability feeds: allow 30-60 minutes before the first scan.
set -euo pipefail
cd "$(dirname "$0")/.."
DIR=deploy/openvas
PROJECT=greenbone-community-edition
COMPOSE_URL=https://greenbone.github.io/docs/latest/_static/docker-compose.yml
ENV=.env

WORKER_CONTAINER=vulnscan-worker  # the worker shares the targets' network; the scanner must join it too
SCANNER_SVC=ospd-openvas          # the Greenbone scanner container that actually probes the target

gb() { docker compose -p "$PROJECT" -f "$DIR/docker-compose.yml" "$@"; }

# The scan targets (dvwa, …) sit on the worker's docker network (e.g. 'vulnscan_default'). The Greenbone
# scanner lives in its own network, so it can't route to them and every run reports "target reached: no".
# Auto-detect the worker's network and connect the scanner to the SAME one — no hard-coded network name,
# so it works regardless of the compose project name. Idempotent; does not touch scan logic.
scanner_cid() {
  local cid; cid=$(gb ps -q "$SCANNER_SVC" 2>/dev/null | head -1)
  [ -z "$cid" ] && cid=$(docker ps --filter "name=ospd" --format '{{.ID}}' | head -1)
  printf '%s' "$cid"
}
worker_net() {
  docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$WORKER_CONTAINER" 2>/dev/null | awk '{print $1}'
}
attach_scanner_network() {
  local wnet cid; wnet=$(worker_net)
  if [ -z "$wnet" ]; then
    echo "  ⚠ worker '$WORKER_CONTAINER' not found — start VulnScan first (bash scripts/up.sh)," >&2
    echo "    then re-run 'bash scripts/openvas.sh up' to connect the scanner." >&2
    return 0
  fi
  cid=$(scanner_cid)
  if [ -z "$cid" ]; then
    echo "  ⚠ could not find the '$SCANNER_SVC' container — skipping the network attach." >&2
    return 0
  fi
  if docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$cid" 2>/dev/null | grep -qw "$wnet"; then
    echo "  ✔ Greenbone scanner is already on the '$wnet' network"
  elif docker network connect "$wnet" "$cid" 2>/dev/null; then
    echo "  ✔ connected the Greenbone scanner to the '$wnet' network — targets are now reachable"
  else
    echo "  ⚠ could not auto-connect the scanner; do it manually:" >&2
    echo "    docker network connect $wnet $cid" >&2
  fi
}

# Read GVM_PASSWORD from .env as a literal value, stripping CR (Windows CRLF), surrounding
# quotes and whitespace — the exact corruption that makes a hand-set password never match.
read_pw() {
  local v
  v=$(grep -E '^GVM_PASSWORD=' "$ENV" 2>/dev/null | head -1 | cut -d= -f2- | tr -d '\r' || true)
  v="${v#\"}"; v="${v%\"}"; v="${v#\'}"; v="${v%\'}"
  printf '%s' "$v"
}

gen_pw() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 20; }

# Write GVM_PASSWORD back into .env with a clean LF line, replacing any existing entry.
write_pw() {
  local pw="$1" tmp
  tmp=$(mktemp)
  if grep -qE '^GVM_PASSWORD=' "$ENV" 2>/dev/null; then
    awk -v p="$pw" '/^GVM_PASSWORD=/{print "GVM_PASSWORD=" p; next} {print}' "$ENV" | tr -d '\r' > "$tmp"
  else
    { tr -d '\r' < "$ENV" 2>/dev/null || true; printf 'GVM_PASSWORD=%s\n' "$pw"; } > "$tmp"
  fi
  mv "$tmp" "$ENV"
}

# Guarantee a safe (alphanumeric, non-empty) password exists in .env; print it.
ensure_pw() {
  local pw; pw=$(read_pw)
  if [ -z "$pw" ] || printf '%s' "$pw" | grep -q '[^A-Za-z0-9]'; then
    pw=$(gen_pw); write_pw "$pw"
    echo "  → generated a safe alphanumeric GVM_PASSWORD and saved it to .env" >&2
  fi
  printf '%s' "$pw"
}

wait_for_gvmd() {
  echo "  waiting for gvmd to be ready…" >&2
  for _ in $(seq 1 60); do
    if gb exec -u gvmd gvmd gvmd --get-users >/dev/null 2>&1; then return 0; fi
    sleep 5
  done
  echo "  ✘ gvmd did not become ready in time (is it still starting / out of RAM?)" >&2
  return 1
}

apply_pw() {
  local pw; pw=$(ensure_pw)
  wait_for_gvmd
  if gb exec -u gvmd gvmd gvmd --user=admin --new-password="$pw" >/dev/null 2>&1; then
    echo ""
    echo "  ✔ OpenVAS admin password is set and in sync with .env"
    echo "    Username: admin"
    echo "    Password: $pw"
    echo "    UI:       https://127.0.0.1:9392"
  else
    echo "  ✘ could not set the admin password (see: bash scripts/openvas.sh status)" >&2
    return 1
  fi
}

case "${1:-}" in
  up)
    mkdir -p "$DIR"
    [ -f "$DIR/docker-compose.yml" ] || curl -fsSL "$COMPOSE_URL" -o "$DIR/docker-compose.yml"
    gb pull
    gb up -d
    apply_pw
    echo ""
    echo "  Connecting the Greenbone scanner to VulnScan's network…"
    attach_scanner_network
    echo ""
    echo "  Now (re)start VulnScan with OpenVAS attached so the worker picks up the password:"
    echo "    docker compose -f docker-compose.yml -f docker-compose.openvas.yml up -d --force-recreate worker"
    echo "  (or just: bash scripts/up.sh   /   .\\scripts\\up.ps1)"
    ;;
  reset-password|reset|resetpw)
    apply_pw
    echo ""
    echo "  Recreate the worker so it reloads the new password:"
    echo "    docker compose -f docker-compose.yml -f docker-compose.openvas.yml up -d --force-recreate worker"
    ;;
  doctor)
    echo "OpenVAS health check"
    echo "--------------------"
    gb ps >/dev/null 2>&1 && echo "✔ Greenbone stack is up" || { echo "✘ Greenbone stack not running — run: bash scripts/openvas.sh up"; exit 1; }
    wait_for_gvmd && echo "✔ gvmd responds"
    pw=$(read_pw); [ -n "$pw" ] && echo "✔ GVM_PASSWORD present in .env (${#pw} chars)" || echo "✘ GVM_PASSWORD missing in .env"
    printf '%s' "$pw" | grep -q '[^A-Za-z0-9]' && echo "⚠ GVM_PASSWORD has special characters — run reset-password to replace it with a safe one" || true
    if docker compose exec -T worker test -S /run/gvmd/gvmd.sock 2>/dev/null; then
      echo "✔ worker can see the gvmd socket"
    else
      echo "✘ worker cannot see /run/gvmd/gvmd.sock — bring the stack up with the openvas override (bash scripts/up.sh)"
    fi
    wnet=$(worker_net); scid=$(scanner_cid)
    if [ -n "$scid" ] && [ -n "$wnet" ] && docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$scid" 2>/dev/null | grep -qw "$wnet"; then
      echo "✔ Greenbone scanner shares the worker's network '$wnet' (can reach scan targets)"
    else
      echo "✘ Greenbone scanner is NOT on the worker's network${wnet:+ ('$wnet')} — run: bash scripts/openvas.sh up  (auto-connects it)"
    fi
    echo ""
    echo "If all ✔ and auth still fails, run: bash scripts/openvas.sh reset-password"
    ;;
  status) gb ps ;;
  down)   gb down ;;
  *) echo "usage: $0 up|reset-password|doctor|status|down"; exit 1 ;;
esac
