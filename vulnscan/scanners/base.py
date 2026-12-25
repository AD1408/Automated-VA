"""Scanner interface and the shared per-scan context."""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from ..config import Settings
from ..models import Finding, ScanRequest, TargetKind

PROFILES = ("quick", "standard", "full")

# A spider sometimes turns non-URLs into "links": stack-trace frames scraped from an error page
# ("/build/routes/fileServer.js:43:13"), server-side source/dependency folders leaked in those traces
# ("/juice-shop/build/routes/...", "/node_modules/express/lib/router/..."), or relative links it
# resolved in a loop ("/assets/public/assets/public/..."). None are reachable web routes that a client
# browses — they are filesystem paths inside the server — so drop them everywhere.
_NOISE_URL = re.compile(
    r":\d+:\d+/?(\?|#|$)"                     # stack-trace frame:  something.js:43:13
    r"|/node_modules/"                        # server dependency path, never a browsable route
    r"|/(?:build|dist|src|lib|app)/routes/"   # server-side source/route folder from a stack trace
    r"|(/[^/?#]+/[^/?#]+)\2")                 # two-segment group repeated back-to-back = resolution loop


def _is_noise_url(url: str) -> bool:
    return bool(_NOISE_URL.search(url))


# kept for callers/tests that import the old name
_is_stack_frame = _is_noise_url


@dataclass
class ScanContext:
    scan_id: str
    request: ScanRequest
    kind: TargetKind
    workdir: Path
    settings: Settings
    source_dir: Path | None = None  # code to analyse (repo / zip)
    base_url: str | None = None  # website to test
    host: str | None = None
    recon: dict = field(default_factory=dict)
    notes: dict = field(default_factory=dict)  # tool name -> short note shown in the Tool runs table (even on success)
    crawled_urls: set[str] = field(default_factory=set)  # filled by ZAP spider, used by sqlmap etc.
    page_texts: dict[str, str] = field(default_factory=dict)  # url -> text, for prompt-guard
    log: Callable[[str], None] = print
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def profile(self) -> str:
        return self.request.profile if self.request.profile in PROFILES else "standard"

    def artifact(self, name: str) -> Path:
        d = self.workdir / "artifacts"
        d.mkdir(parents=True, exist_ok=True)
        return d / name

    def add_urls(self, urls) -> None:
        with self._lock:
            self.crawled_urls.update(u for u in urls if u and not _is_noise_url(u))

    def command(self, text: str) -> None:
        """Report a backend operation this scanner is performing (an HTTP request, an API call,
        an in-process analysis step) so it shows up in the live log + the Tool runs table — the
        same place CLI commands appear. Subprocess commands are captured automatically."""
        try:
            from ..runner import record_action
            record_action(text)
        except Exception:
            pass


class Scanner:
    """Subclass and implement `run`. Raise ToolSkipped / ToolNotInstalled when appropriate."""

    name: str = "base"
    # what kind of target it needs: "code" (source_dir) or "web" (base_url) or "llm" or "cloud"
    needs: str = "code"
    # lowest profile that includes this scanner
    min_profile: str = "quick"
    # pipeline stage: scanners in a later stage can use what earlier stages discovered
    stage: int = 1
    # heavy scanners don't run in parallel with each other
    heavy: bool = False
    description: str = ""

    def applicable(self, ctx: ScanContext) -> tuple[bool, str]:
        if self.needs == "code" and not ctx.source_dir:
            return False, "no source code for this target"
        if self.needs == "web" and not ctx.base_url:
            return False, "no website URL for this target"
        if self.needs == "llm" and not ctx.request.llm_endpoint:
            return False, "no llm_endpoint configured for this scan"
        if self.needs == "cloud" and not ctx.request.cloud_provider:
            return False, "no cloud_provider configured for this scan"
        if PROFILES.index(ctx.profile) < PROFILES.index(self.min_profile):
            return False, f"only runs in '{self.min_profile}' profile or higher"
        return True, ""

    def run(self, ctx: ScanContext) -> list[Finding]:  # pragma: no cover - interface
        raise NotImplementedError
