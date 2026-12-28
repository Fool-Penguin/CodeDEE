"""Rule Catalog D1 loader and validator (FR-SEC-01 / T-14).

Loads the data-driven 28-class vulnerability catalog from YAML so rules can be
added, updated, or activated without changing core scanner code (NFR-EXT-01).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CATALOG_PATH = Path(__file__).resolve().parent / "rules" / "catalog.yaml"
SUPPORTED_LANGUAGES = ("python", "javascript", "typescript")
VALID_DETECTION_MODES = ("taint", "pattern", "both")
VALID_STATUSES = ("placeholder", "active")


class CatalogError(ValueError):
    """Raised when the D1 rule catalog is missing required fields or malformed."""


@dataclass(frozen=True)
class PatternRule:
    """Declarative Tree-sitter CST pattern rule for non-flow/config CWEs (T-17)."""

    id: str
    description: str
    query: str
    capture: str = "finding"
    match: dict[str, str] = field(default_factory=dict)
    not_match: dict[str, str] = field(default_factory=dict)
    enclosing_match: str | None = None
    enclosing_not_match: str | None = None
    check: str | None = None
    message: str = ""


@dataclass(frozen=True)
class LanguageRuleSet:
    """Per-language symbolic specifications for a single vulnerability class."""

    sources: tuple[str, ...] = ()
    sinks: tuple[str, ...] = ()
    sanitizers: tuple[str, ...] = ()
    patterns: tuple[PatternRule, ...] = ()


@dataclass(frozen=True)
class VulnerabilityRule:
    """One entry in the 28-class CodeDEE Rule Catalog (D1)."""

    catalogue_id: str
    cwe_id: str
    name: str
    category: str
    description: str
    owasp_web: str | None
    owasp_llm: str | None
    cvss_v31_score: float
    cvss_v31_vector: str
    severity: str
    detection_mode: str
    status: str
    languages: dict[str, LanguageRuleSet]

    @property
    def is_active(self) -> bool:
        return self.status == "active"

    def supports_language(self, language: str) -> bool:
        return language in self.languages

    def patterns_for(self, language: str) -> tuple[PatternRule, ...]:
        ruleset = self.languages.get(language)
        return ruleset.patterns if ruleset else ()


@dataclass(frozen=True)
class RuleCatalog:
    """In-memory representation of the D1 Rule Catalog."""

    version: str
    rules: tuple[VulnerabilityRule, ...]
    by_catalogue_id: dict[str, VulnerabilityRule] = field(init=False)
    by_cwe_id: dict[str, tuple[VulnerabilityRule, ...]] = field(init=False)

    def __post_init__(self) -> None:
        by_cat: dict[str, VulnerabilityRule] = {}
        by_cwe: dict[str, list[VulnerabilityRule]] = {}
        for rule in self.rules:
            if rule.catalogue_id in by_cat:
                raise CatalogError(f"Duplicate catalogue_id: {rule.catalogue_id}")
            by_cat[rule.catalogue_id] = rule
            by_cwe.setdefault(rule.cwe_id, []).append(rule)
        object.__setattr__(self, "by_catalogue_id", by_cat)
        object.__setattr__(
            self, "by_cwe_id", {k: tuple(v) for k, v in by_cwe.items()}
        )

    def active_pattern_rules(self, language: str) -> list[tuple[VulnerabilityRule, PatternRule]]:
        """Return all active (VulnerabilityRule, PatternRule) pairs for `language`."""
        out: list[tuple[VulnerabilityRule, PatternRule]] = []
        for rule in self.rules:
            if not rule.is_active:
                continue
            if rule.detection_mode not in ("pattern", "both"):
                continue
            for pat in rule.patterns_for(language):
                out.append((rule, pat))
        return out

    def active_taint_rules(self, language: str) -> list[VulnerabilityRule]:
        """Return all active taint rules applicable to `language` (used by T-15)."""
        return [
            rule
            for rule in self.rules
            if rule.is_active
            and rule.detection_mode in ("taint", "both")
            and rule.supports_language(language)
        ]

    @property
    def language_card_count(self) -> int:
        """Total (rule, language) pairs — matches D2's 83 language-scoped cards."""
        return sum(len(r.languages) for r in self.rules)


def _parse_pattern_rule(raw: dict[str, Any], catalogue_id: str) -> PatternRule:
    for req in ("id", "query"):
        if not raw.get(req):
            raise CatalogError(f"{catalogue_id}: pattern missing required field '{req}'")
    return PatternRule(
        id=str(raw["id"]),
        description=str(raw.get("description", "")),
        query=str(raw["query"]),
        capture=str(raw.get("capture", "finding")),
        match={str(k): str(v) for k, v in (raw.get("match") or {}).items()},
        not_match={str(k): str(v) for k, v in (raw.get("not_match") or {}).items()},
        enclosing_match=raw.get("enclosing_match"),
        enclosing_not_match=raw.get("enclosing_not_match"),
        check=raw.get("check"),
        message=str(raw.get("message", "")),
    )


def _parse_language_ruleset(raw: dict[str, Any] | None, catalogue_id: str) -> LanguageRuleSet:
    raw = raw or {}
    return LanguageRuleSet(
        sources=tuple(str(x) for x in (raw.get("sources") or ())),
        sinks=tuple(str(x) for x in (raw.get("sinks") or ())),
        sanitizers=tuple(str(x) for x in (raw.get("sanitizers") or ())),
        patterns=tuple(
            _parse_pattern_rule(p, catalogue_id) for p in (raw.get("patterns") or ())
        ),
    )


def load_catalog(path: Path | str | None = None) -> RuleCatalog:
    """Load and validate the D1 Rule Catalog YAML file."""
    catalog_path = Path(path) if path is not None else DEFAULT_CATALOG_PATH
    if not catalog_path.exists():
        raise CatalogError(f"Rule catalog not found: {catalog_path}")

    data = yaml.safe_load(catalog_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "rules" not in data:
        raise CatalogError("Catalog YAML must be a mapping containing a 'rules' list")

    version = str(data.get("version", "0.1.0"))
    raw_rules = data["rules"]
    if not isinstance(raw_rules, list) or not raw_rules:
        raise CatalogError("Catalog 'rules' must be a non-empty list")

    parsed_rules: list[VulnerabilityRule] = []
    for entry in raw_rules:
        cid = entry.get("catalogue_id")
        if not cid:
            raise CatalogError("Rule entry missing 'catalogue_id'")
        for req in ("cwe_id", "name", "category", "description", "detection_mode", "status", "languages"):
            if req not in entry or entry[req] is None:
                raise CatalogError(f"{cid}: missing required field '{req}'")

        mode = str(entry["detection_mode"])
        if mode not in VALID_DETECTION_MODES:
            raise CatalogError(f"{cid}: invalid detection_mode '{mode}'")

        status = str(entry["status"])
        if status not in VALID_STATUSES:
            raise CatalogError(f"{cid}: invalid status '{status}'")

        raw_langs = entry["languages"]
        if not isinstance(raw_langs, dict) or not raw_langs:
            raise CatalogError(f"{cid}: 'languages' must be a non-empty mapping")

        langs: dict[str, LanguageRuleSet] = {}
        for lang_name, lang_cfg in raw_langs.items():
            if lang_name not in SUPPORTED_LANGUAGES:
                raise CatalogError(f"{cid}: unsupported language '{lang_name}'")
            langs[lang_name] = _parse_language_ruleset(lang_cfg, cid)

        parsed_rules.append(
            VulnerabilityRule(
                catalogue_id=str(cid),
                cwe_id=str(entry["cwe_id"]),
                name=str(entry["name"]),
                category=str(entry["category"]),
                description=str(entry["description"]),
                owasp_web=entry.get("owasp_web"),
                owasp_llm=entry.get("owasp_llm"),
                cvss_v31_score=float(entry.get("cvss_v31_score", 0.0)),
                cvss_v31_vector=str(entry.get("cvss_v31_vector", "")),
                severity=str(entry.get("severity", "medium")),
                detection_mode=mode,
                status=status,
                languages=langs,
            )
        )

    return RuleCatalog(version=version, rules=tuple(parsed_rules))
