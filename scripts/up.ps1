# Bring up VulnScan WITH OpenVAS attached (so the Greenbone socket is always mounted).
# Any extra args are passed through, e.g.:  .\scripts\up.ps1 --force-recreate worker
docker compose -f docker-compose.yml -f docker-compose.openvas.yml up -d @args
