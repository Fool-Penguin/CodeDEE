"""Tests for Rule Catalog D1 (FR-SEC-01 / T-14 & NFR-EXT-01)."""
from pathlib import Path

import pytest
from tree_sitter import Query
from tree_sitter_language_pack import get_language

from codedee.security.catalog import CatalogError, load_catalog
from codedee.security.pattern_scanner import CUSTOM_CHECKS, scan_source

EXPECTED_PATTERN_CWES = {
    "CWE-798",
    "CWE-327",
    "CWE-328",
    "CWE-338",
    "CWE-347",
    "CWE-862",
    "CWE-352",
    "CWE-611",
    "CWE-1333",
    "CWE-209",
}


def test_catalog_has_28_classes_27_unique_cwes_and_83_language_entries():
    cat = load_catalog()
    assert len(cat.rules) == 28
    assert len(cat.by_cwe_id) == 27
    assert cat.language_card_count == 83


def test_cwe_200_split_into_llm02_and_llm07():
    cat = load_catalog()
    cwe200_rules = cat.by_cwe_id["CWE-200"]
    ids = {r.catalogue_id: r.owasp_llm for r in cwe200_rules}
    assert ids == {
        "VULN-LLM-002": "LLM02:2025",
        "VULN-LLM-007": "LLM07:2025",
    }


def test_prototype_pollution_js_ts_only():
    cat = load_catalog()
    proto = cat.by_catalogue_id["VULN-PROTO-001"]
    assert proto.cwe_id == "CWE-1321"
    assert not proto.supports_language("python")
    assert proto.supports_language("javascript")
    assert proto.supports_language("typescript")


def test_active_vs_placeholder_partition():
    cat = load_catalog()
    active = [r for r in cat.rules if r.is_active]
    pattern_rules = [r for r in active if r.detection_mode == "pattern"]
    taint_rules = [r for r in active if r.detection_mode == "taint"]
    assert len(active) == 28
    assert {r.cwe_id for r in pattern_rules} == EXPECTED_PATTERN_CWES
    assert len(taint_rules) == 18


def test_all_tree_sitter_queries_compile_cleanly():
    cat = load_catalog()
    grammars_for = {
        "python": ("python",),
        "javascript": ("javascript",),
        "typescript": ("typescript", "tsx"),
    }
    for lang, grammars in grammars_for.items():
        for vuln_rule, pat in cat.active_pattern_rules(lang):
            if pat.check:
                assert pat.check in CUSTOM_CHECKS, f"Unknown check '{pat.check}' in {pat.id}"
            for g in grammars:
                q = Query(get_language(g), pat.query)
                assert q is not None, f"Failed to compile {vuln_rule.catalogue_id}/{pat.id} on {g}"


def test_extensibility_custom_catalog_requires_zero_code_changes(tmp_path: Path):
    """NFR-EXT-01: Adding a custom rule in YAML works with zero core code changes."""
    custom_yaml = tmp_path / "custom_catalog.yaml"
    custom_yaml.write_text(
        """
version: "test"
rules:
  - catalogue_id: VULN-CUSTOM-001
    cwe_id: CWE-999
    name: Custom Forbidden Call
    category: Custom
    description: Detects forbidden_helper() calls.
    owasp_web: null
    owasp_llm: null
    cvss_v31_score: 5.0
    cvss_v31_vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
    severity: medium
    detection_mode: pattern
    status: active
    languages:
      python:
        sources: []
        sinks: []
        sanitizers: []
        patterns:
          - id: py-custom-forbidden
            query: |
              (call function: (identifier) @fn) @finding
            match:
              fn: "^forbidden_helper$"
            message: "Do not call {fn}()."
""",
        encoding="utf-8",
    )
    cat = load_catalog(custom_yaml)
    findings = scan_source("demo.py", "forbidden_helper(123)\n", catalog=cat)
    assert len(findings) == 1
    assert findings[0].catalogue_id == "VULN-CUSTOM-001"
    assert findings[0].cwe_id == "CWE-999"


def test_invalid_catalog_raises_error(tmp_path: Path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: '1'\nrules: []\n", encoding="utf-8")
    with pytest.raises(CatalogError):
        load_catalog(bad)
