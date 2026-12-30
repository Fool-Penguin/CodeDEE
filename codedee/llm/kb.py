"""Local RAG Knowledge Base (D2) & Language-Filtered Hybrid Retriever (FR-LLM-01 / FR-LLM-02).

Design goals:
  - Dynamic card count (NFR-EXT-01): drops in any number of `.jsonl` / `.json` /
    `.yaml` cards from `data/kb/` without code changes. If `data/kb/` is empty,
    auto-seeds 83 language-scoped starter cards from Rule Catalog D1 so Module 5
    works out of the box.
  - 100% local embeddings via ChromaDB + `ONNXMiniLM_L6_V2` (zero cloud calls).
  - Language-filtered hybrid retrieval: combines vector similarity with sink
    signature lexical overlap and returns Top-K (default 5) distinct CWE cards.
"""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Sequence

import yaml

from codedee.security.catalog import RuleCatalog, load_catalog

DEFAULT_KB_DIR = Path(__file__).resolve().parents[2] / "data" / "kb"
DEFAULT_CHROMA_DIR = Path(__file__).resolve().parents[2] / "data" / "chroma_db"
COLLECTION_NAME = "codedee_knowledge_base"
FALLBACK_COLLECTION_NAMES = ("codedee_knowledge_base", "codedee_security_kb")

_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*")


@dataclass(frozen=True)
class KnowledgeCard:
    """One language-scoped security card in Knowledge Base D2 (Proposal Section 4.4)."""

    kb_id: str
    catalogue_id: str
    cwe_id: str
    cwe_name: str
    language: str
    owasp_category: str
    source_pattern: str
    sink_pattern: str
    sanitizer_pattern: str
    vulnerable_example: str = ""
    fixed_example: str = ""
    description: str = ""

    def document_text(self) -> str:
        """Text embedded into ChromaDB for semantic retrieval."""
        parts = [
            f"{self.cwe_id} {self.cwe_name} ({self.catalogue_id})",
            f"Language: {self.language}",
            f"OWASP: {self.owasp_category}",
            f"Description: {self.description}",
            f"Sources: {self.source_pattern}",
            f"Sinks: {self.sink_pattern}",
            f"Sanitizers: {self.sanitizer_pattern}",
        ]
        if self.vulnerable_example:
            parts.append(f"Vulnerable Example:\n{self.vulnerable_example[:500]}")
        if self.fixed_example:
            parts.append(f"Safe Example:\n{self.fixed_example[:500]}")
        return "\n".join(p for p in parts if p)

    def metadata(self) -> dict[str, str]:
        return {
            "kb_id": self.kb_id,
            "catalogue_id": self.catalogue_id,
            "cwe_id": self.cwe_id,
            "cwe_name": self.cwe_name,
            "language": self.language,
            "owasp_category": self.owasp_category,
            "source_pattern": self.source_pattern,
            "sink_pattern": self.sink_pattern,
            "sanitizer_pattern": self.sanitizer_pattern,
            "vulnerable_example": self.vulnerable_example[:500],
            "fixed_example": self.fixed_example[:500],
            "description": self.description[:500],
        }

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class RetrievedCard:
    card: KnowledgeCard
    vector_score: float
    sink_score: float
    hybrid_score: float

    def to_dict(self) -> dict[str, object]:
        return {
            **self.card.to_dict(),
            "vector_score": round(self.vector_score, 4),
            "sink_score": round(self.sink_score, 4),
            "hybrid_score": round(self.hybrid_score, 4),
        }


# Starter paired examples for key active CWEs when external RAG files are not yet dropped in
_STARTER_EXAMPLES: dict[tuple[str, str], tuple[str, str, str, str, str]] = {
    ("VULN-INJ-001", "python"): (
        "request.args, request.form, request.json, input()",
        "cursor.execute(query), conn.execute(sql), raw()",
        "Parameterized query: cursor.execute('SELECT * FROM t WHERE id = ?', (val,)) or int(val)",
        'query = f"SELECT * FROM users WHERE username = \'{username}\'"\ncursor.execute(query)',
        'cursor.execute("SELECT * FROM users WHERE username = ?", (username,))',
    ),
    ("VULN-INJ-001", "javascript"): (
        "req.query, req.body, req.params",
        "db.query(sql), connection.execute(sql)",
        "Parameterized query: db.query('SELECT * FROM users WHERE email = $1', [email])",
        "const sql = `SELECT * FROM users WHERE email = '${req.query.email}'`;\ndb.query(sql);",
        'db.query("SELECT * FROM users WHERE email = $1", [req.query.email]);',
    ),
    ("VULN-INJ-001", "typescript"): (
        "req.query, req.body, req.params",
        "db.query(sql), connection.execute(sql)",
        "Parameterized query: db.query('SELECT * FROM users WHERE email = $1', [email])",
        "const sql = `SELECT * FROM users WHERE id = ${req.params.id}`;\ndb.query(sql);",
        'db.query("SELECT * FROM users WHERE id = $1", [req.params.id]);',
    ),
    ("VULN-AUTH-001", "python"): (
        "Hardcoded string literal assigned to API_KEY / PASSWORD / SECRET",
        "Plaintext secret in source file",
        "Load from environment variables (os.getenv) or a secret manager",
        'API_KEY = "sk-live-1234567890"',
        'API_KEY = os.getenv("API_KEY")',
    ),
    ("VULN-AUTH-001", "typescript"): (
        "Hardcoded string literal assigned to jwtSecret / clientSecret / apiKey",
        "Plaintext secret in source file",
        "Load from process.env or a secret manager",
        'const jwtSecret = "super-secret-key";',
        'const jwtSecret = process.env.JWT_SECRET ?? "";',
    ),
    ("VULN-ERR-001", "python"): (
        "DEBUG = True, app.run(debug=True), traceback.format_exc()",
        "Debug mode or stack trace returned to HTTP clients",
        "Set DEBUG = False in production and log stack traces server-side only",
        "DEBUG = True",
        "DEBUG = False",
    ),
}


def _card_from_dict(raw: dict[str, Any], index: int) -> KnowledgeCard:
    lang = str(raw.get("language", "python")).lower().strip()
    cat_id = str(raw.get("catalogue_id") or raw.get("cwe_id") or f"CARD-{index:04d}")
    cwe_id = str(raw.get("cwe_id") or "CWE-UNKNOWN").upper().strip()
    kb_id = str(raw.get("kb_id") or f"{cat_id}:{lang}")
    return KnowledgeCard(
        kb_id=kb_id,
        catalogue_id=cat_id,
        cwe_id=cwe_id,
        cwe_name=str(raw.get("cwe_name") or raw.get("name") or cwe_id),
        language=lang,
        owasp_category=str(raw.get("owasp_category") or raw.get("owasp_web") or raw.get("owasp_llm") or ""),
        source_pattern=str(raw.get("source_pattern") or raw.get("sources") or ""),
        sink_pattern=str(raw.get("sink_pattern") or raw.get("sinks") or ""),
        sanitizer_pattern=str(raw.get("sanitizer_pattern") or raw.get("sanitizers") or ""),
        vulnerable_example=str(
            raw.get("vulnerable_example")
            or raw.get("example_original_code")
            or raw.get("original_code")
            or ""
        ),
        fixed_example=str(
            raw.get("fixed_example")
            or raw.get("example_fixed_code")
            or raw.get("fixed_code")
            or ""
        ),
        description=str(raw.get("description") or raw.get("cwe_description") or ""),
    )


def load_cards_from_dir(kb_dir: str | Path) -> list[KnowledgeCard]:
    """Load any `.jsonl`, `.json`, or `.yaml`/`.yml` security cards dropped into `kb_dir`."""
    root = Path(kb_dir)
    if not root.exists():
        return []

    cards: list[KnowledgeCard] = []
    idx = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        suffix = path.suffix.lower()
        if suffix == ".jsonl":
            for line in path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                idx += 1
                cards.append(_card_from_dict(json.loads(line), idx))
        elif suffix == ".json":
            data = json.loads(path.read_text(encoding="utf-8"))
            items = data if isinstance(data, list) else data.get("cards", [data])
            for item in items:
                idx += 1
                cards.append(_card_from_dict(item, idx))
        elif suffix in (".yaml", ".yml"):
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            items = data if isinstance(data, list) else (data or {}).get("cards", [])
            for item in items:
                idx += 1
                cards.append(_card_from_dict(item, idx))
    return cards


def seed_cards_from_catalog(catalog: RuleCatalog | None = None) -> list[KnowledgeCard]:
    """Generate 83 language-scoped starter D2 cards from Rule Catalog D1."""
    cat = catalog or load_catalog()
    cards: list[KnowledgeCard] = []
    for rule in cat.rules:
        owasp = " / ".join(x for x in (rule.owasp_web, rule.owasp_llm) if x)
        for lang, lrs in rule.languages.items():
            starter = _STARTER_EXAMPLES.get((rule.catalogue_id, lang))
            if starter:
                src_p, sink_p, san_p, vuln_ex, fix_ex = starter
            else:
                src_p = ", ".join(lrs.sources) or f"Untrusted input for {rule.name}"
                sink_p = ", ".join(lrs.sinks) or ", ".join(p.id for p in lrs.patterns) or rule.name
                san_p = ", ".join(lrs.sanitizers) or "Apply context-specific validation, escaping, or safe API."
                vuln_ex, fix_ex = "", ""
            cards.append(
                KnowledgeCard(
                    kb_id=f"KB-{rule.catalogue_id}-{lang.upper()[:2]}",
                    catalogue_id=rule.catalogue_id,
                    cwe_id=rule.cwe_id,
                    cwe_name=rule.name,
                    language=lang,
                    owasp_category=owasp,
                    source_pattern=src_p,
                    sink_pattern=sink_p,
                    sanitizer_pattern=san_p,
                    vulnerable_example=vuln_ex,
                    fixed_example=fix_ex,
                    description=rule.description,
                )
            )
    return cards


def _tokens(text: str) -> set[str]:
    out: set[str] = set()
    for tok in _TOKEN_RE.findall(text.lower()):
        out.add(tok)
        if "." in tok:
            out.update(tok.split("."))
    return out


def _sink_overlap_score(code_tokens: set[str], card: KnowledgeCard) -> float:
    sig_text = f"{card.sink_pattern} {card.source_pattern} {card.cwe_id} {card.cwe_name}"
    sig_tokens = _tokens(sig_text)
    if not sig_tokens or not code_tokens:
        return 0.0
    hits = len(code_tokens & sig_tokens)
    return min(1.0, hits / max(3.0, len(sig_tokens) * 0.35))


class SecurityKnowledgeBase:
    """Local RAG Knowledge Base (D2) with ChromaDB + ONNXMiniLM_L6_V2 (or TF-IDF fallback)."""

    def __init__(
        self,
        persist_dir: str | Path | None = DEFAULT_CHROMA_DIR,
        kb_dir: str | Path | None = DEFAULT_KB_DIR,
        use_chromadb: bool = True,
    ) -> None:
        self.persist_dir = Path(persist_dir) if persist_dir is not None else None
        self.kb_dir = Path(kb_dir) if kb_dir is not None else DEFAULT_KB_DIR
        self._cards: dict[str, KnowledgeCard] = {}
        self._collection: Any = None
        self.backend: str = "memory-tfidf"

        if use_chromadb:
            self._init_chromadb()

    def _init_chromadb(self) -> None:
        try:
            import chromadb
            from chromadb.utils.embedding_functions import ONNXMiniLM_L6_V2
        except ImportError:
            return

        ef = ONNXMiniLM_L6_V2()
        if self.persist_dir is not None:
            self.persist_dir.mkdir(parents=True, exist_ok=True)
            client = chromadb.PersistentClient(path=str(self.persist_dir))
        else:
            client = chromadb.EphemeralClient()

        existing_names = {c.name for c in client.list_collections()}
        chosen_name = next((n for n in FALLBACK_COLLECTION_NAMES if n in existing_names), COLLECTION_NAME)
        self._collection = client.get_or_create_collection(
            name=chosen_name,
            embedding_function=ef,
            metadata={"hnsw:space": "cosine"},
        )
        self.backend = f"chromadb ({chosen_name}, ONNXMiniLM_L6_V2)"

    def index_cards(self, cards: Sequence[KnowledgeCard], reset: bool = False) -> int:
        """Upsert `cards` into the local vector store (and in-memory mirror)."""
        if reset:
            self._cards.clear()
            if self._collection is not None:
                existing = self._collection.get()
                if existing and existing.get("ids"):
                    self._collection.delete(ids=existing["ids"])

        if not cards:
            return 0

        deduped: dict[str, KnowledgeCard] = {}
        for c in cards:
            deduped[c.kb_id] = c
        card_list = list(deduped.values())
        for c in card_list:
            self._cards[c.kb_id] = c

        if self._collection is not None:
            self._collection.upsert(
                ids=[c.kb_id for c in card_list],
                documents=[c.document_text() for c in card_list],
                metadatas=[c.metadata() for c in card_list],
            )
        return len(card_list)

    def ensure_loaded(self) -> int:
        """Load cards from `kb_dir` if present, otherwise seed 83 starter cards from D1."""
        if self._cards:
            return len(self._cards)

        # If persisted ChromaDB already has cards, hydrate in-memory mirror
        if self._collection is not None and self._collection.count() > 0:
            res = self._collection.get(include=["metadatas", "documents"])
            docs = res.get("documents") or []
            for idx, meta in enumerate(res.get("metadatas") or (), 1):
                if meta:
                    merged = dict(meta)
                    if not merged.get("description") and idx - 1 < len(docs) and docs[idx - 1]:
                        merged["description"] = docs[idx - 1]
                    card = _card_from_dict(merged, idx)
                    self._cards[card.kb_id] = card
            return len(self._cards)

        external = load_cards_from_dir(self.kb_dir)
        cards = external if external else seed_cards_from_catalog()
        return self.index_cards(cards)

    def count(self) -> int:
        return len(self._cards)

    def count_by_language(self) -> dict[str, int]:
        return dict(sorted(Counter(c.language for c in self._cards.values()).items()))

    def retrieve(
        self,
        code_snippet: str,
        language: str,
        top_k: int = 5,
        hint_cwe: str | None = None,
    ) -> list[RetrievedCard]:
        """Language-filtered hybrid Top-K retrieval returning distinct CWE cards (FR-LLM-02)."""
        self.ensure_loaded()
        lang = language.lower().strip()
        code_toks = _tokens(code_snippet)

        candidates: list[tuple[KnowledgeCard, float]] = []

        if self._collection is not None:
            lang_total = sum(1 for c in self._cards.values() if c.language == lang)
            n_results = min(max(top_k * 3, 15), max(1, lang_total))
            res = self._collection.query(
                query_texts=[code_snippet],
                n_results=n_results,
                where={"language": lang},
                include=["metadatas", "distances"],
            )
            metas = (res.get("metadatas") or [[]])[0]
            dists = (res.get("distances") or [[]])[0]
            for idx, (meta, dist) in enumerate(zip(metas, dists), 1):
                card = self._cards.get(meta.get("kb_id", "")) or _card_from_dict(meta, idx)
                # Chroma cosine distance is in [0, 2]; convert to similarity in [0, 1]
                vec_sim = max(0.0, 1.0 - float(dist))
                candidates.append((card, vec_sim))
            # Always include matching hint_cwe cards for this language in the re-rank pool
            if hint_cwe:
                present_ids = {c.kb_id for c, _ in candidates}
                for card in self._cards.values():
                    if card.language == lang and card.cwe_id.upper() == hint_cwe.upper() and card.kb_id not in present_ids:
                        candidates.append((card, 0.25))
        else:
            # Pure-Python cosine similarity fallback over token frequencies
            q_counts = Counter(_TOKEN_RE.findall(code_snippet.lower()))
            q_norm = math.sqrt(sum(v * v for v in q_counts.values())) or 1.0
            for card in self._cards.values():
                if card.language != lang:
                    continue
                d_counts = Counter(_TOKEN_RE.findall(card.document_text().lower()))
                d_norm = math.sqrt(sum(v * v for v in d_counts.values())) or 1.0
                dot = sum(q_counts[t] * d_counts[t] for t in q_counts)
                vec_sim = dot / (q_norm * d_norm)
                candidates.append((card, vec_sim))

        scored: list[RetrievedCard] = []
        for card, vec_sim in candidates:
            sink_sim = _sink_overlap_score(code_toks, card)
            cwe_boost = 0.25 if (hint_cwe and card.cwe_id.upper() == hint_cwe.upper()) else 0.0
            hybrid = 0.65 * vec_sim + 0.35 * sink_sim + cwe_boost
            scored.append(RetrievedCard(card=card, vector_score=vec_sim, sink_score=sink_sim, hybrid_score=hybrid))

        scored.sort(key=lambda r: (-r.hybrid_score, r.card.catalogue_id))

        # Return Top-K distinct CWEs (preserving LLM02 vs LLM07 distinction via catalogue_id)
        selected: list[RetrievedCard] = []
        seen_keys: set[str] = set()
        for item in scored:
            dedup_key = item.card.catalogue_id if item.card.cwe_id == "CWE-200" else item.card.cwe_id
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)
            selected.append(item)
            if len(selected) >= top_k:
                break
        return selected
