#!/usr/bin/env bash
# Bring up VulnScan WITH OpenVAS attached (so the Greenbone socket is always mounted).
# Any extra args are passed through, e.g.:  bash scripts/up.sh --force-recreate worker
exec docker compose -f docker-compose.yml -f docker-compose.openvas.yml up -d "$@"
