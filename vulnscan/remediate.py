"""Auto-remediation: turn findings into safe, reviewable source fixes.

Design / safety contract
------------------------
* The original ingested tree is NEVER modified in place. We copy it to a sibling
  ``remediated/`` directory and patch the copy, so the user always keeps the
  original (that is the "rollback" guarantee).
* Fixes are grouped into two buckets:
    - ``auto_fixed``    deterministic, scanner-verifiable edits that we applied.
                       Re-scanning the fixed tree should no longer report them.
                       (dependency version bumps, env-var-ising secrets, a small
                       set of safe code pattern swaps.)
    - ``needs_review`` findings we deliberately did NOT rewrite because a safe,
                       automatic fix isn't possible without risking breaking the
                       code (SQLi logic, auth bypass, live-site issues, etc.).
                       We surface the existing remediation guidance instead.
* We only touch findings the accuracy engine left ``status == "open"`` — never
  the ones it flagged as likely false positives.
* Every change is captured as a unified diff so the user can review (and reverse)
  exactly what we did before trusting it.
"""
from __future__ import annotations

import json
import re
import shutil
from datetime import datetime, timezone
from difflib import unified_diff
from pathlib import Path

from .models import Finding

# directories we never copy into the remediated tree / never edit
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache",
             ".pytest_cache", "dist", "build", ".idea", ".tox"}

# ---------------------------------------------------------------- dependency fix
PY_REQ_RE = re.compile(r"^(?P<name>[A-Za-z0-9._-]+)\s*(?P<op>==|>=|~=|<=)?\s*(?P<ver>[0-9][^\s;#]*)?", re.M)


def _pick_fixed_version(fixed_version: str | None, current: str | None) -> str | None:
    """fixed_version may be '1.2.3' or '1.2.3, 2.0.1'. Pick the lowest that is
    strictly greater than the current version (the least-disruptive safe bump)."""
    if not fixed_version:
        return None
    cands = [v.strip() for v in re.split(r"[,\s]+", fixed_version) if v.strip()]
    cands = [v for v in cands if re.match(r"^\d", v)]
    if not cands:
        return None

    def key(v: str):
        return [int(x) if x.isdigit() else 0 for x in re.split(r"[.\-+]", v)[:4]]

    if current:
        greater = [v for v in cands if key(v) > key(current)]
        if greater:
            return sorted(greater, key=key)[0]
    return sorted(cands, key=key)[0]


def _fix_requirements_txt(text: str, name: str, newver: str) -> tuple[str, bool]:
    lname = name.lower()
    changed = False
    out_lines = []
    for line in text.splitlines(keepends=True):
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            m = re.match(r"^\s*([A-Za-z0-9._-]+)\s*(==|>=|~=|<=)?\s*([^\s;#]*)", line)
            if m and m.group(1).lower().replace("_", "-") == lname.replace("_", "-"):
                indent = line[: len(line) - len(line.lstrip())]
                tail = ""
                # keep trailing comment / env marker if any
                extra = re.search(r"(\s*;.*|\s*#.*)$", line.rstrip("\n"))
                if extra:
                    tail = extra.group(1)
                nl = "\n" if line.endswith("\n") else ""
                out_lines.append(f"{indent}{m.group(1)}>={newver}{tail}{nl}")
                changed = True
                continue
        out_lines.append(line)
    return "".join(out_lines), changed


def _fix_json_manifest(text: str, name: str, newver: str) -> tuple[str, bool]:
    """package.json / composer.json: bump a "name": "range" entry in the dependency maps."""
    changed = False
    # match "name": "..."  under a dependencies-like block (we just match the pair globally)
    pat = re.compile(r'("' + re.escape(name) + r'"\s*:\s*")(\^|~|>=|)?[^"\\]*(")')

    def repl(m):
        nonlocal changed
        changed = True
        prefix = m.group(2) if m.group(2) else "^"
        return f'{m.group(1)}{prefix}{newver}{m.group(3)}'

    new = pat.sub(repl, text)
    return new, changed


def _fix_generic_version(text: str, name: str, oldver: str | None, newver: str) -> tuple[str, bool]:
    """pom.xml / go.mod / Gemfile / Cargo.toml: replace the exact old version string next to the name."""
    if not oldver:
        return text, False
    changed = False
    # look for the package name within ~60 chars before the version, replace that version
    pat = re.compile(r"(" + re.escape(name) + r"[^\n]{0,80}?)" + re.escape(oldver))

    def repl(m):
        nonlocal changed
        changed = True
        return m.group(1) + newver

    new = pat.sub(repl, text, count=1)
    return new, changed


DEP_MANIFESTS = ("requirements.txt", "requirements", "package.json", "composer.json",
                 "pom.xml", "go.mod", "Gemfile", "Cargo.toml", "build.gradle")


def _find_manifest_for(root: Path, finding: Finding) -> Path | None:
    """Locate the dependency manifest to edit for a finding."""
    # 1) the path grype/trivy reported
    fp = finding.location.file
    if fp:
        cand = (root / fp)
        if cand.is_file():
            return cand
        cand2 = root / Path(fp).name
        if cand2.is_file():
            return cand2
    # 2) fall back to the first manifest in the tree that mentions the component
    name = (finding.location.component or "").lower()
    manifests = []
    for p in root.rglob("*"):
        if p.is_dir() or any(d in p.parts for d in SKIP_DIRS):
            continue
        base = p.name.lower()
        if base.startswith("requirements") and base.endswith(".txt") or base in {m.lower() for m in DEP_MANIFESTS}:
            manifests.append(p)
    for p in manifests:
        try:
            if name and name in p.read_text(errors="ignore").lower():
                return p
        except Exception:
            continue
    return manifests[0] if manifests else None


def _remediate_dependency(root: Path, f: Finding) -> dict | None:
    name = f.location.component or ""
    if not name:
        return {"skip_reason": "The scanner did not report which package is affected, so no version can be bumped automatically."}
    newver = _pick_fixed_version(f.fixed_version, f.location.version)
    if not newver:
        return {"skip_reason": f"No fixed version is published for {name} yet — a version bump now would not clear this advisory."}
    manifest = _find_manifest_for(root, f)
    if not manifest:
        return {"skip_reason": f"Couldn't locate a dependency manifest for {name} (requirements.txt / package.json / pom.xml …) in the project to edit."}
    text = manifest.read_text(errors="ignore")
    base = manifest.name.lower()
    if base.startswith("requirements") or base.endswith(".txt"):
        new, ok = _fix_requirements_txt(text, name, newver)
    elif base in ("package.json", "composer.json"):
        new, ok = _fix_json_manifest(text, name, newver)
    else:
        new, ok = _fix_generic_version(text, name, f.location.version, newver)
    if not ok or new == text:
        return {"skip_reason": f"Found {manifest.name} but couldn't match {name} to rewrite its version — it's likely a transitive/indirect dependency or uses unusual pinning. Upgrade the top-level package that pulls it in."}
    manifest.write_text(new)
    rel = str(manifest.relative_to(root))
    lock_note = ""
    if base in ("package.json", "composer.json"):
        lock_note = " Run a dependency reinstall (npm/composer install) to regenerate the lockfile."
    return {"file": rel, "summary": f"Upgrade {name} {f.location.version or ''} → {newver}".strip() + lock_note,
            "kind": "dependency"}


# ---------------------------------------------------------------- secret fix
SECRET_TOKEN_RE = re.compile(
    r"""(['"])(?P<val>
        (?:AKIA|ASIA)[A-Z0-9]{16} |            # AWS access key id
        ghp_[A-Za-z0-9]{30,} |                 # GitHub PAT
        gh[oprsu]_[A-Za-z0-9]{30,} |
        sk-[A-Za-z0-9]{20,} |                  # OpenAI style
        xox[baprs]-[A-Za-z0-9-]{10,} |         # Slack
        AIza[A-Za-z0-9_\-]{30,} |              # Google API key
        [A-Za-z0-9+/]{40,}={0,2} |             # long base64-ish blob
        [A-Fa-f0-9]{32,}                       # long hex blob
    )\1""",
    re.X,
)
ASSIGN_RE = re.compile(r"""^(?P<pre>\s*(?P<key>[A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*)(?P<q>['"])(?P<val>[^'"]{8,})(?P=q)""")


def _env_reference(file_suffix: str, envname: str) -> str:
    s = file_suffix.lower()
    if s in (".py",):
        return f'os.getenv("{envname}")'
    if s in (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"):
        return f'process.env.{envname}'
    if s in (".rb",):
        return f'ENV["{envname}"]'
    if s in (".go",):
        return f'os.Getenv("{envname}")'
    if s in (".php",):
        return f'getenv("{envname}")'
    if s in (".yml", ".yaml", ".env", ".properties", ".toml"):
        return f'${{{envname}}}'
    return f'os.getenv("{envname}")'


def _remediate_secret(root: Path, f: Finding, used_names: set[str]) -> dict | None:
    fp = f.location.file
    if not fp:
        return {"skip_reason": "No source file was reported for the secret, so it can't be located to replace."}
    target = root / fp
    if not target.is_file():
        alt = root / Path(fp).name
        target = alt if alt.is_file() else target
    if not target.is_file():
        return {"skip_reason": f"The reported file '{fp}' is not in the ingested source tree (it may live outside the scanned path)."}
    try:
        lines = target.read_text(errors="ignore").splitlines(keepends=True)
    except Exception:
        return {"skip_reason": f"Couldn't read '{fp}' as text to edit (binary or unreadable)."}
    ln = (f.location.line or 0) - 1
    if not (0 <= ln < len(lines)):
        return {"skip_reason": "No usable line number was reported, so the exact secret can't be targeted without risking the wrong edit."}
    line = lines[ln]
    # derive a stable ENV name from the assignment key, else from the rule
    mkey = ASSIGN_RE.match(line)
    base = (mkey.group("key") if mkey else (f.rule_id or "secret")).upper()
    envname = re.sub(r"[^A-Z0-9]+", "_", base).strip("_") or "SECRET"
    orig = envname
    i = 2
    while envname in used_names:
        envname = f"{orig}_{i}"
        i += 1
    used_names.add(envname)
    ref = _env_reference(target.suffix, envname)
    new_line, replaced = line, False
    m = SECRET_TOKEN_RE.search(line)
    if m:
        new_line = line[: m.start()] + ref + line[m.end():]
        replaced = True
    elif mkey:
        new_line = mkey.group("pre") + ref + line[mkey.end():]
        replaced = True
    if not replaced:
        return {"skip_reason": "The value on that line didn't match a recognised secret/assignment shape, so an automatic env-var swap could corrupt the code — move it to an env var by hand."}
    lines[ln] = new_line
    target.write_text("".join(lines))
    # record the env var in .env.example and make sure .env is git-ignored
    _append_env_example(root, envname)
    _ensure_gitignore(root, ".env")
    return {"file": fp, "summary": f"Moved hard-coded secret to env var {envname} (added to .env.example; .env git-ignored)",
            "kind": "secret"}


def _append_env_example(root: Path, envname: str) -> None:
    ex = root / ".env.example"
    try:
        existing = ex.read_text(errors="ignore") if ex.exists() else ""
        if re.search(rf"^{re.escape(envname)}=", existing, re.M):
            return
        with ex.open("a") as fh:
            if existing and not existing.endswith("\n"):
                fh.write("\n")
            fh.write(f"{envname}=\n")
    except Exception:
        pass


def _ensure_gitignore(root: Path, entry: str) -> None:
    gi = root / ".gitignore"
    try:
        existing = gi.read_text(errors="ignore") if gi.exists() else ""
        if entry in existing.split():
            return
        with gi.open("a") as fh:
            if existing and not existing.endswith("\n"):
                fh.write("\n")
            fh.write(f"{entry}\n")
    except Exception:
        pass


# ---------------------------------------------------------------- code pattern fix
# Each rule: (matcher on the line, replacement fn, human summary). Only SAFE,
# scanner-clearing swaps that will not change program behaviour in a risky way.
def _swap(pattern, repl):
    rx = re.compile(pattern)
    return lambda line: (rx.sub(repl, line), bool(rx.search(line)))


CODE_RULES = [
    ("insecure YAML load", _swap(r"yaml\.load\((?![^)]*Loader\s*=)", "yaml.safe_load(")),
    ("TLS verification disabled", _swap(r"verify\s*=\s*False", "verify=True")),
    ("Flask debug mode in production", _swap(r"debug\s*=\s*True", "debug=False")),
    ("Django DEBUG enabled", _swap(r"^(\s*DEBUG\s*=\s*)True\b", r"\1False")),
    ("insecure request without timeout", None),  # placeholder (handled as needs_review)
]
# keywords -> which rule applies, matched against the finding evidence/title/rule_id
CODE_HINTS = {
    "yaml.load": 0, "yaml_load": 0, "unsafe-yaml": 0, "yaml_unsafe_load": 0,
    "verify=false": 1, "request-with-http-verify-false": 1, "disabled-cert": 1, "verify_false": 1,
    "flask_debug_true": 2, "debug=true": 2, "debug-enabled": 2,
    "django-debug": 3, "settings-debug": 3,
}


def _is_dockerfile(path: str | None) -> bool:
    if not path:
        return False
    name = Path(path).name.lower()
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def _insert_before_cmd(lines: list[str], block_lines: list[str]) -> list[str]:
    """Insert block before the last CMD/ENTRYPOINT so earlier build steps keep root."""
    last = None
    for i, ln in enumerate(lines):
        if re.match(r"^\s*(CMD|ENTRYPOINT)\b", ln, re.I):
            last = i
    if last is None:
        return lines + ([""] if (lines and lines[-1].strip()) else []) + block_lines
    return lines[:last] + block_lines + lines[last:]


def _remediate_iac(root: Path, f: Finding) -> dict | None:
    """Fix the common Dockerfile hardening findings trivy reports (non-root USER, HEALTHCHECK)."""
    fp = f.location.file
    if not _is_dockerfile(fp):
        return {"skip_reason": "Kubernetes/Terraform/cloud IaC has no safe generic auto-fix (edits risk breaking your deployment) — apply the guidance to the manifest and re-scan."}
    target = root / fp
    if not target.is_file():
        alt = root / Path(fp).name
        target = alt if alt.is_file() else target
    if not target.is_file():
        return {"skip_reason": f"The reported Dockerfile '{fp}' is not in the ingested source tree."}
    text = target.read_text(errors="ignore")
    rid = (f.rule_id or "").upper()
    hay = f"{f.rule_id} {f.title} {f.description}".lower()
    lines = text.splitlines()

    # --- HEALTHCHECK (AVD-DS-0026) ---
    if "ds026" in rid.lower() or "0026" in rid or "healthcheck" in hay:
        if re.search(r"(?im)^\s*HEALTHCHECK\b", text):
            return {"file": fp, "summary": "HEALTHCHECK already present", "kind": "iac"}
        block = ["", "# VulnScan: basic container healthcheck — replace the probe with one that hits your app's port/health endpoint",
                 "HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD exit 0"]
        lines = _insert_before_cmd(lines, block)
        target.write_text("\n".join(lines) + ("\n" if text.endswith("\n") else ""))
        return {"file": fp, "summary": "Added HEALTHCHECK instruction (customize the probe for your app)", "kind": "iac"}

    # --- non-root USER (AVD-DS-0002 "should not be root" / "Missing user") ---
    if "ds002" in rid.lower() or "0002" in rid or "should not be 'root'" in hay or "missing user" in hay \
            or ("user" in hay and "root" in hay):
        if re.search(r"(?im)^\s*USER\s+(?!root\b|0\b)\S+", text):
            return {"file": fp, "summary": "Non-root USER already set", "kind": "iac"}
        # numeric UID: passes the scanner, needs no user creation, and Docker allows an unlisted UID
        # (so it never breaks the build or container start). A comment points to a named-user upgrade.
        block = ["", "# VulnScan: drop root — run as a non-root user.",
                 "# For a named user with proper file ownership, create one (adduser/useradd) and USER it instead.",
                 "USER 10001"]
        lines = _insert_before_cmd(lines, block)
        target.write_text("\n".join(lines) + ("\n" if text.endswith("\n") else ""))
        return {"file": fp, "summary": "Added non-root USER (uid 10001)", "kind": "iac"}
    return {"skip_reason": "This Dockerfile finding isn't one of the hardening fixes we apply automatically (non-root USER / HEALTHCHECK) — fix it per the guidance."}


def _remediate_code(root: Path, f: Finding) -> dict | None:
    fp = f.location.file
    if not fp:
        return {"skip_reason": "No source file was reported for this code finding, so there's nothing to patch automatically."}
    target = root / fp
    if not target.is_file():
        return {"skip_reason": f"The reported file '{fp}' is not in the ingested source tree."}
    hay = f"{f.rule_id} {f.title} {f.evidence}".lower()
    rule_idx = next((idx for key, idx in CODE_HINTS.items() if key in hay), None)
    if rule_idx is None:
        return {"skip_reason": "No safe, behaviour-preserving rewrite exists for this pattern — an automatic change could alter program logic (e.g. SQLi/auth fixes need to be designed), so a human must apply it."}
    label, fn = CODE_RULES[rule_idx]
    if fn is None:
        return {"skip_reason": f"The fix for '{label}' can't be applied safely without context — follow the guidance and re-scan."}
    try:
        lines = target.read_text(errors="ignore").splitlines(keepends=True)
    except Exception:
        return {"skip_reason": f"Couldn't read '{fp}' as text to edit."}
    # prefer the reported line; fall back to scanning the file
    idxs = []
    if f.location.line and 0 < f.location.line <= len(lines):
        idxs.append(f.location.line - 1)
    idxs += [i for i in range(len(lines)) if i not in idxs]
    for i in idxs:
        new, hit = fn(lines[i])
        if hit and new != lines[i]:
            lines[i] = new
            target.write_text("".join(lines))
            return {"file": fp, "summary": f"Fixed: {label}", "kind": "code"}
    return {"skip_reason": f"Recognised this as '{label}' but couldn't find the exact vulnerable code on the reported line to rewrite (it may have moved or been refactored) — apply the fix manually."}


# ---------------------------------------------------------------- orchestration
def _eligible(f: Finding) -> bool:
    return f.status == "open" and f.user_verdict != "dismissed"


def _copy_tree(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst, ignore_errors=True)

    def ignore(_dir, names):
        return [n for n in names if n in SKIP_DIRS]

    shutil.copytree(src, dst, ignore=ignore, symlinks=False)


def _diff(before_root: Path, after_root: Path, rel_files: set[str]) -> str:
    chunks = []
    for rel in sorted(rel_files):
        a = (before_root / rel)
        b = (after_root / rel)
        at = a.read_text(errors="ignore").splitlines(keepends=True) if a.is_file() else []
        bt = b.read_text(errors="ignore").splitlines(keepends=True) if b.is_file() else []
        d = list(unified_diff(at, bt, fromfile=f"a/{rel}", tofile=f"b/{rel}"))
        if d:
            chunks.append("".join(d))
    return "\n".join(chunks)


def _dispatch_fixer(fixed_root: Path, f: Finding, used_env_names: set[str]) -> dict | None:
    """Route a finding to the right fixer. Returns a success dict ({file,summary,kind}),
    a skip dict ({skip_reason}), or None. Shared by bulk remediate() and apply_single()."""
    if f.category == "dependency":
        return _remediate_dependency(fixed_root, f)
    if f.category == "secret":
        return _remediate_secret(fixed_root, f, used_env_names)
    if f.category == "iac":
        return _remediate_iac(fixed_root, f)
    if f.category == "code":
        return _remediate_code(fixed_root, f)
    return {"skip_reason": _why_manual(f)}  # web / network / tls / cloud / ai — no source patch


def _ensure_trees(source_dir: Path, out_dir: Path) -> tuple[Path, Path]:
    """Make sure the pristine (rollback) and remediated working copies exist."""
    pristine = out_dir / "original"
    fixed = out_dir / "remediated"
    out_dir.mkdir(parents=True, exist_ok=True)
    if not pristine.exists():
        _copy_tree(source_dir, pristine)
    if not fixed.exists():
        _copy_tree(source_dir, fixed)
    return pristine, fixed


def apply_single(source_dir: Path, finding: Finding, out_dir: Path,
                 used_env_names: set[str] | None = None) -> dict:
    """Fix ONE finding in the remediated working copy (creating it from source if needed).
    Returns {fixed, file, kind, summary, diff} on success, or {fixed: False, reason} otherwise.
    Used by the per-finding 'Fix' button so a user can fix exactly what they're looking at."""
    source_dir, out_dir = Path(source_dir), Path(out_dir)
    pristine, fixed = _ensure_trees(source_dir, out_dir)
    used = used_env_names if used_env_names is not None else set()
    if not _eligible(finding):
        return {"fixed": False, "reason": "This finding was triaged as a likely false positive — nothing to fix."}
    try:
        res = _dispatch_fixer(fixed, finding, used)
    except Exception as e:
        return {"fixed": False, "reason": f"The automatic fixer errored ({e.__class__.__name__}) — apply the guidance manually."}
    if res and res.get("summary"):
        rel = res["file"]
        return {"fixed": True, "file": rel, "kind": res["kind"], "summary": res["summary"],
                "diff": _diff(pristine, fixed, {rel})}
    return {"fixed": False, "reason": (res or {}).get("skip_reason") or _why_manual(finding)}


def rebuild_patch(out_dir: Path, files_changed: list[str]) -> str:
    """Recompute the unified diff (original vs remediated) across the changed files and persist it."""
    out_dir = Path(out_dir)
    patch = _diff(out_dir / "original", out_dir / "remediated", set(files_changed))
    (out_dir / "remediation.patch").write_text(patch)
    return patch


def remediate(source_dir: Path, findings: list[Finding], out_dir: Path, log=print) -> dict:
    """Patch a copy of ``source_dir`` to fix what we safely can. Returns a report dict."""
    source_dir = Path(source_dir)
    out_dir = Path(out_dir)
    pristine = out_dir / "original"       # untouched copy (rollback baseline + diff base)
    fixed = out_dir / "remediated"        # the patched tree
    out_dir.mkdir(parents=True, exist_ok=True)
    log("remediation: copying source tree")
    _copy_tree(source_dir, pristine)
    _copy_tree(source_dir, fixed)

    auto_fixed: list[dict] = []
    needs_review: list[dict] = []
    changed_files: set[str] = set()
    used_env_names: set[str] = set()

    # order: dependencies first (manifest edits), then secrets, then code
    elig = [f for f in findings if _eligible(f)]
    log(f"remediation: {len(elig)} open finding(s) to consider")

    def record(f: Finding, res: dict | None) -> tuple[bool, str]:
        """Returns (fixed?, reason-if-not-fixed)."""
        if res and res.get("summary"):
            changed_files.add(res["file"])
            auto_fixed.append({"id": f.fingerprint, "title": f.title, "severity": f.severity.value,
                               "file": res["file"], "kind": res["kind"], "summary": res["summary"]})
            return True, ""
        # the fixer told us precisely why it couldn't; fall back to a category-level reason
        return False, (res or {}).get("skip_reason") or _why_manual(f)

    for f in elig:
        done, reason = False, ""
        try:
            done, reason = record(f, _dispatch_fixer(fixed, f, used_env_names))
        except Exception as e:  # one bad fix must never abort remediation
            log(f"remediation: skipped {f.fingerprint} ({e.__class__.__name__}: {e})")
            done, reason = False, f"The automatic fixer hit an unexpected error ({e.__class__.__name__}) on this finding — apply the guidance manually."
        if not done:
            needs_review.append({
                "id": f.fingerprint, "title": f.title, "severity": f.severity.value,
                "category": f.category, "location": f.location.short(),
                "guidance": (f.remediation or f.guidance or "Review and fix manually.")[:600],
                "reason": reason,
            })

    patch = _diff(pristine, fixed, changed_files)
    (out_dir / "remediation.patch").write_text(patch)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "counts": {"auto_fixed": len(auto_fixed), "needs_review": len(needs_review),
                   "files_changed": len(changed_files)},
        "downloadable": len(changed_files) > 0,
        "auto_fixed": auto_fixed,
        "needs_review": needs_review,
        "files_changed": sorted(changed_files),
        "has_patch": bool(patch),
    }
    (out_dir / "remediation.json").write_text(json.dumps(report, indent=1))
    log(f"remediation: {len(auto_fixed)} auto-fixed, {len(needs_review)} need review, "
        f"{len(changed_files)} file(s) changed")
    return report


def _why_manual(f: Finding) -> str:
    if f.category in ("web", "network", "tls", "cloud"):
        return "Runtime/config issue — no source file to patch automatically; apply the guidance to the server/config."
    if f.category == "dependency":
        return "No fixed version is available yet, or the manifest could not be located."
    if f.category == "ai":
        return "LLM/guardrail issue — fix by hardening the system prompt and adding input/output filtering."
    return "A safe automatic fix isn't possible without risking breaking the code — apply the guidance and re-scan."


def zip_dir(folder: Path, zip_path: Path) -> Path:
    """Zip a directory tree into zip_path (…/foo.zip)."""
    base = zip_path.with_suffix("")
    if zip_path.exists():
        zip_path.unlink()
    shutil.make_archive(str(base), "zip", root_dir=str(folder))
    return zip_path
