"""A human-readable build tag, surfaced in the scan log and the report so it is always obvious which
code produced a given report. Bump BUILD_TAG whenever behaviour that affects the report changes, so a
stale Docker image (built before the latest fixes) is self-evident instead of being guessed at.

The running container can also be checked directly:
    docker compose exec worker python -c "import vulnscan.version as v; print(v.BUILD_TAG)"
"""
from __future__ import annotations

import os

# date-feature tag; bump on every report-affecting change
BUILD_TAG = "2026-12-28-redact-no-leak+dirlist-autocwe+conf-fix+default-login-birth+openvas-note+auth-link"


def build_tag() -> str:
    """The build tag, overridable at image-build time via the VULNSCAN_BUILD env var."""
    return os.environ.get("VULNSCAN_BUILD") or BUILD_TAG
