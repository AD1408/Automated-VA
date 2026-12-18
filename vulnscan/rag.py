"""Lightweight RAG over the security knowledge base in vulnscan/knowledge/*.md.

BM25 keyword retrieval: no embedding model or vector DB needed, runs instantly on CPU.
Add more knowledge by dropping Markdown files (one '## ' section per topic) into that folder,
or run `python scripts/build_kb.py` to import the full MITRE CWE catalogue.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from rank_bm25 import BM25Okapi

from .models import Finding

KB_DIR = Path(__file__).resolve().parent / "knowledge"
TOKEN = re.compile(r"[a-z0-9]+(?:[-:][a-z0-9]+)*")


@dataclass
class Chunk:
    source: str
    heading: str
    text: str


def _tokens(text: str) -> list[str]:
    toks = TOKEN.findall(text.lower())
    extra = []
    for t in toks:  # make "cwe-89" also match "89" and "llm01:2025" match "llm01"
        if "-" in t or ":" in t:
            extra += re.split(r"[-:]", t)
    return toks + extra


class KnowledgeBase:
    def __init__(self, kb_dir: Path = KB_DIR):
        self.chunks: list[Chunk] = []
        for f in sorted(kb_dir.glob("*.md")):
            parts = re.split(r"(?m)^## ", f.read_text())
            for part in parts[1:]:
                heading, _, body = part.partition("\n")
                self.chunks.append(Chunk(f.stem, heading.strip(), body.strip()))
        self.bm25 = BM25Okapi([_tokens(c.heading + " " + c.heading + " " + c.text) for c in self.chunks]) \
            if self.chunks else None

    def search(self, query: str, k: int = 3) -> list[tuple[float, Chunk]]:
        if not self.bm25:
            return []
        scores = self.bm25.get_scores(_tokens(query))
        ranked = sorted(zip(scores, self.chunks), key=lambda x: -x[0])
        return [(s, c) for s, c in ranked[:k] if s > 0]

    def for_finding(self, f: Finding, k: int = 2) -> list[Chunk]:
        """Match guidance to a finding by its EXACT CWE / OWASP identifiers only.

        A previous version fell back to loose BM25 text-similarity whenever it had fewer
        than k exact hits, which produced wrong guidance (SQLi advice attached to a
        robots.txt finding, LLM07 prompt-leakage attached to a CORS finding, etc.).
        Guidance must be correct or absent, so we attach nothing when no identifier matches."""
        exact: list[Chunk] = []
        for key in f.cwe + f.owasp + f.owasp_llm:
            ku = key.upper()
            for c in self.chunks:
                hu = c.heading.upper()
                # exact id, or id followed by a separator so "A01" can't match "A010", "CWE-89" can't match "CWE-894"
                if (hu == ku or hu.startswith(ku + " ") or hu.startswith(ku + ":") or hu.startswith(ku + "-")) \
                        and c not in exact:
                    exact.append(c)
        return exact[:k]


@lru_cache
def get_kb() -> KnowledgeBase:
    return KnowledgeBase()


def guidance_text(f: Finding) -> str:
    return "\n\n".join(f"**{c.heading}** — {c.text}" for c in get_kb().for_finding(f))
