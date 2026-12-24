# Bring up VulnScan WITH OpenVAS attached (so the Greenbone socket is always mounted).
# --build is important: without it `docker compose up` reuses the existing vulnscan:latest image
# and your code changes never reach the running worker. With it, only changed layers rebuild (fast).
# Any extra args are passed through, e.g.:  .\scripts\up.ps1 --force-recreate worker
docker compose -f docker-compose.yml -f docker-compose.openvas.yml up -d --build @args
