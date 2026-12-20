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

gb() { docker compose -p "$PROJECT" -f "$DIR/docker-compose.yml" "$@"; }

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
    echo ""
    echo "If all ✔ and auth still fails, run: bash scripts/openvas.sh reset-password"
    ;;
  status) gb ps ;;
  down)   gb down ;;
  *) echo "usage: $0 up|reset-password|doctor|status|down"; exit 1 ;;
esac
