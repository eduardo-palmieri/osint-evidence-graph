"""
Tests that the implementation matches the specified design in the paper
(Sections 4.1-4.7, Algorithm 1, Table 7). No model is loaded and no API is called:
the embedder and the single-fact check are replaced by fakes.
"""
from __future__ import annotations

import numpy as np
import pytest

from osint_api.schemas import EvidenceHit, ToolResult
from osint_api.services.claim_decomposer import DecomposedClaim, DecompositionResult
from osint_api.services.claim_normaliser import ClaimNormaliser
from osint_api.services.claim_values import compatible, extract_values, has_negation
from osint_api.services.claim_verifier import ClaimVerifier
from osint_api.services.evidence_graph import (
    LEGACY_BATCH_CONFIG,
    EvidenceStateGraph,
    EvidenceStatus,
)
from osint_api.services.source_families import SEED_TOOLS, get_family

TARGET = "Jane Doe"


class FakeEmbedder:
    """Unit vectors from a text->vector table; unknown texts share one direction."""

    def __init__(self, table: dict[str, list[float]] | None = None) -> None:
        self.table = table or {}

    def embed_documents(self, texts):
        out = []
        for t in texts:
            v = np.array(self.table.get(t, [1.0, 0.0]), dtype=np.float32)
            out.append(v / np.linalg.norm(v))
        return out


def _hit(summary: str, url: str | None = None, entity: str = TARGET, title: str | None = None) -> EvidenceHit:
    return EvidenceHit(entity=entity, entity_type="person", summary=summary, source_url=url, title=title)


def _graph(results: list[tuple[str, list[EvidenceHit]]], **kwargs) -> EvidenceStateGraph:
    trs = [ToolResult(source=tool, query=TARGET, hits=hits) for tool, hits in results]
    kwargs.setdefault("_skip_normalisation", True)
    return EvidenceStateGraph.from_tool_results(TARGET, "person", trs, **kwargs)


def _by_text(graph: EvidenceStateGraph, fragment: str):
    matches = [c for c in graph.claims.values() if fragment in c.claim_text]
    assert len(matches) == 1, (fragment, [c.claim_text for c in graph.claims.values()])
    return matches[0]


# ── Value extraction and negation (guard inputs) ──────────────────────────────

def test_years_and_numbers_are_values():
    assert extract_values("Born in Pretoria in 1971.") == extract_values("Musk was born in 1971 in Pretoria.")
    assert extract_values("born in 1961") != extract_values("born in 1962")


def test_amounts_keep_their_magnitude():
    assert extract_values("raised $5 billion") != extract_values("raised $5 million")
    assert extract_values("raised $1,200") == extract_values("raised $1200")


def test_identifiers_are_values():
    assert "email:a@x.org" in extract_values("Contact A@X.org today")
    assert "cve:CVE-2021-44228" in extract_values("tracked as cve-2021-44228")
    assert "ip:8.8.8.8" in extract_values("the host 8.8.8.8 belongs to Google")
    assert "domain:example.com" in extract_values("registered at Example.com")


def test_year_range_is_not_a_phone_number():
    values = extract_values("served from 1971-1985")
    assert not any(v.startswith("tel:") for v in values)
    assert {"num:1971", "num:1985"} <= values


def test_phone_number_is_normalised():
    assert extract_values("call +44 20 7946 0958") == extract_values("call +44 (20) 7946-0958")


def test_month_names_are_values():
    assert extract_values("born 14 June 1946") != extract_values("born 14 July 1946")


def test_negation_indicator():
    assert has_negation("He is not the chief executive.")
    assert has_negation("She never held office.")
    assert has_negation("It doesn't exist.")
    assert not has_negation("He is the chief executive.")


def test_compatible_requires_equal_values_and_polarity():
    assert compatible("Born in 1971 in Pretoria.", "Was born in Pretoria in 1971.")
    assert not compatible("Born in 1961.", "Born in 1962.")
    assert not compatible("X is the chief executive of Y.", "X is not the chief executive of Y.")


# ── Compatibility guard in the normaliser (Algorithm 1) ───────────────────────

def _normalise(guard: bool, texts_by_tool: list[tuple[str, str]]):
    graph = _graph([(tool, [_hit(text)]) for tool, text in texts_by_tool])
    normaliser = ClaimNormaliser(tau=0.82, compat_guard=guard)
    normaliser._embedder = FakeEmbedder()   # every pair has similarity 1.0
    stats = normaliser.normalise(graph)
    return graph, stats


def test_guard_blocks_claims_that_differ_in_a_year():
    texts = [("wikipedia", "Jane Doe was born in 1961."), ("news", "Jane Doe was born in 1962.")]
    graph, stats = _normalise(True, texts)
    assert len(graph.claims) == 2
    assert stats["merged_total"] == 0 and stats["guard_blocked"] == 1


def test_guard_blocks_claims_that_differ_in_polarity():
    texts = [
        ("wikipedia", "Jane Doe is the chief executive of Acme."),
        ("news", "Jane Doe is not the chief executive of Acme."),
    ]
    graph, _ = _normalise(True, texts)
    assert len(graph.claims) == 2


def test_guard_merges_compatible_paraphrases():
    texts = [("wikipedia", "Jane Doe was born in 1961."), ("news", "Born in 1961, Jane Doe is a person.")]
    graph, stats = _normalise(True, texts)
    assert len(graph.claims) == 1 and stats["merged_total"] == 1 and stats["guard_blocked"] == 0


def test_without_guard_similarity_alone_merges():
    texts = [("wikipedia", "Jane Doe was born in 1961."), ("news", "Jane Doe was born in 1962.")]
    graph, stats = _normalise(False, texts)
    assert len(graph.claims) == 1 and stats["merged_total"] == 1


def test_guard_cannot_be_bypassed_by_chaining():
    # all three pairs are similar, but the 1961 and 1962 claims differ in a value:
    # the 1961 claims merge with each other and nothing joins them to the 1962 claim
    texts = [
        ("wikipedia", "Jane Doe was born in 1961."),
        ("news", "Jane Doe was born in 1961 in Leeds."),
        ("gdelt", "Jane Doe was born in 1962."),
    ]
    graph, _ = _normalise(True, texts)
    assert len(graph.claims) == 2
    for claim in graph.claims.values():
        values = extract_values(claim.claim_text)
        assert not ({"num:1961", "num:1962"} <= values)


def test_merge_keeps_source_spans_of_all_members():
    texts = [("wikipedia", "Jane Doe was born in 1961."), ("news", "Born in 1961, Jane Doe is a person.")]
    graph, _ = _normalise(True, texts)
    (claim,) = graph.claims.values()
    assert {sid for sid, _, _ in claim.source_span} == set(claim.supporting_sources)
    assert len(claim.source_span) == 2


# ── Source spans and node fields (Definition 1) ───────────────────────────────

def test_source_span_offsets_index_the_source_summary():
    summary = "  Jane Doe was born in 1961. She chairs the board of Acme Corp. | Based in Leeds, UK.  "
    graph = _graph([("wikipedia", [_hit(summary, "https://en.wikipedia.org/wiki/Jane_Doe")])])
    assert graph.claims
    for claim in graph.claims.values():
        assert claim.source_span, claim.claim_text
        for sid, start, end in claim.source_span:
            assert graph.sources[sid].summary[start:end] == claim.claim_text


def test_source_span_offsets_with_several_hits_of_one_source():
    first = _hit("Jane Doe was born in 1961.", "https://example.org/a")
    second = _hit("Jane Doe chairs the board of Acme.", "https://example.org/a")
    graph = _graph([("wikipedia", [first, second])])
    (source,) = graph.sources.values()
    for claim in graph.claims.values():
        for sid, start, end in claim.source_span:
            assert source.summary[start:end] == claim.claim_text
    assert len(graph.claims) == 2


def test_title_claim_has_no_span():
    graph = _graph([("wikipedia", [_hit("Jane Doe was born in 1961.", title="Jane Doe - Wikipedia article")])])
    title_claim = _by_text(graph, "Wikipedia article")
    assert title_claim.source_span == []


def test_source_node_records_target_summary_and_upstream_url():
    graph = _graph([("wikipedia", [_hit("Jane Doe was born in 1961.", "https://en.wikipedia.org/wiki/Jane_Doe")])])
    (source,) = graph.sources.values()
    assert source.target == TARGET
    assert source.summary == "Jane Doe was born in 1961."
    assert source.upstream_url == "https://en.wikipedia.org/wiki/Jane_Doe"
    assert graph.to_dict()["sources"][0]["upstream_url"] == source.upstream_url


def test_tool_without_url_has_no_upstream_url():
    graph = _graph([("whois", [_hit("Jane Doe was born in 1961.")])])
    (source,) = graph.sources.values()
    assert source.upstream_url is None


# ── Pairwise contradiction detector (Section 4.1) ─────────────────────────────

BORN_61 = "Jane Doe was born in 1961."
BORN_62 = "Jane Doe was born in 1962."
POST_A = "Jane Doe was director of the ministry from 2001 to 2005."
POST_B = "Jane Doe has been president of the bank since 2009."


def test_incompatible_birth_years_contradict_each_other_symmetrically():
    graph = _graph([("wikipedia", [_hit(BORN_61)]), ("news", [_hit(BORN_62)])])
    a, b = _by_text(graph, "1961"), _by_text(graph, "1962")
    assert set(a.contradicting_sources) == set(b.supporting_sources)
    assert set(b.contradicting_sources) == set(a.supporting_sources)
    assert a.status == b.status == EvidenceStatus.CONTRADICTED


def test_overlapping_year_sets_are_compatible():
    graph = _graph([
        ("wikipedia", [_hit("Jane Doe was born in 1961 and became a minister in 1990.")]),
        ("news", [_hit("Jane Doe, minister since 1990, was born in 1961.")]),
    ])
    assert all(not c.contradicting_sources for c in graph.claims.values())


def test_claim_without_a_year_is_never_marked():
    graph = _graph([
        ("wikipedia", [_hit(BORN_61)]),
        ("news", [_hit(BORN_62)]),
        ("gdelt", [_hit("Jane Doe was born in Leeds.")]),
    ])
    assert not _by_text(graph, "Leeds").contradicting_sources


def test_successive_posts_are_not_contradictions():
    graph = _graph([("wikipedia", [_hit(POST_A)]), ("news", [_hit(POST_B)])])
    assert all(c.status != EvidenceStatus.CONTRADICTED for c in graph.claims.values())


def test_group_detector_of_the_batch_runs_marks_successive_posts():
    graph = _graph([("wikipedia", [_hit(POST_A)]), ("news", [_hit(POST_B)])], contradiction_mode="group")
    assert any(c.status == EvidenceStatus.CONTRADICTED for c in graph.claims.values())


def test_pairwise_marks_a_subset_of_group_marks():
    results = [("wikipedia", [_hit(BORN_61)]), ("news", [_hit(BORN_62)]), ("gdelt", [_hit(POST_A)]),
               ("search", [_hit(POST_B)])]
    pairwise = _graph(results, contradiction_mode="pairwise")
    group = _graph(results, contradiction_mode="group")
    marked_pair = {c.claim_id for c in pairwise.claims.values() if c.contradicting_sources}
    marked_group = {c.claim_id for c in group.claims.values() if c.contradicting_sources}
    assert marked_pair <= marked_group and marked_pair != marked_group


def test_invalid_modes_are_rejected():
    with pytest.raises(ValueError):
        EvidenceStateGraph(TARGET, "person", contradiction_mode="other")
    with pytest.raises(ValueError):
        EvidenceStateGraph(TARGET, "person", independence_rule="other")


# ── Effective supporters (Eq. 1) ──────────────────────────────────────────────

FACT = "Jane Doe chairs the board of Acme Corporation."


def test_two_families_make_a_claim_supported():
    graph = _graph([("wikipedia", [_hit(FACT)]), ("news", [_hit(FACT)])])
    assert _by_text(graph, "Acme").status == EvidenceStatus.SUPPORTED


def test_same_family_repeats_stay_unresolved():
    graph = _graph([("shodan", [_hit(FACT)]), ("censys", [_hit(FACT)])])
    assert _by_text(graph, "Acme").status == EvidenceStatus.UNRESOLVED


def test_source_derived_from_another_supporter_is_excluded():
    # gnews is recorded as derived from news: only one effective family remains
    graph = _graph([("news", [_hit(FACT, "https://a.example/1")]), ("gnews", [_hit(FACT, "https://b.example/2")])])
    gnews = next(s for s in graph.sources.values() if s.tool_name == "gnews")
    news = next(s for s in graph.sources.values() if s.tool_name == "news")
    gnews.derived_from.add(news.source_id)
    graph._resolve_all_claims()
    assert _by_text(graph, "Acme").status == EvidenceStatus.UNRESOLVED


def test_aggregator_domain_excluded_only_when_the_flag_is_set():
    results = [("wikipedia", [_hit(FACT)]), ("news", [_hit(FACT, "https://biztoc.com/x")])]
    assert _by_text(_graph(results), "Acme").status == EvidenceStatus.SUPPORTED
    assert _by_text(_graph(results, aggregator_rule=True), "Acme").status == EvidenceStatus.UNRESOLVED


def test_legacy_batch_config_is_the_documented_one():
    assert LEGACY_BATCH_CONFIG == {
        "independence_rule": "source",
        "contradiction_mode": "group",
        "compat_guard": False,
        "aggregator_rule": True,
    }
    defaults = EvidenceStateGraph(TARGET, "person")
    assert (defaults.independence_rule, defaults.contradiction_mode,
            defaults.compat_guard, defaults.aggregator_rule) == ("family", "pairwise", True, False)


# ── Verifier (Section 4.7) ────────────────────────────────────────────────────

def _verifier(single_fact) -> ClaimVerifier:
    verifier = ClaimVerifier(single_fact_fn=single_fact)
    verifier._embedder = FakeEmbedder()
    return verifier


def _decomposition(*texts: str) -> DecompositionResult:
    return DecompositionResult(
        target=TARGET,
        claims=[DecomposedClaim(entity=TARGET, claim_type="other", claim_text=t) for t in texts],
    )


def test_single_fact_link_transfers_status():
    graph = _graph([("wikipedia", [_hit(FACT)]), ("news", [_hit(FACT)])])
    result = _verifier(lambda text: True).verify(_decomposition("Jane chairs Acme."), graph)
    assert result.supported == 1 and result.partial == 0 and result.unmatched == 0
    assert result.claims[0].verification_status == "Supported"


def test_multi_fact_sentence_gives_partial_and_does_not_count_as_support():
    graph = _graph([("wikipedia", [_hit(FACT)]), ("news", [_hit(FACT)])])
    result = _verifier(lambda text: False).verify(_decomposition("Jane chairs Acme."), graph)
    assert result.partial == 1 and result.supported == 0
    claim = result.claims[0]
    assert claim.verification_status == "Partial" and claim.candidate_status == "Supported"
    assert result.verification_score == 0.0 and result.unmatched_rate == 0.0


def test_unlinked_claim_is_unmatched():
    graph = _graph([("wikipedia", [_hit(FACT)])])
    verifier = _verifier(lambda text: True)
    verifier._embedder = FakeEmbedder({"Jane flew to Mars.": [0.0, 1.0]})
    result = verifier.verify(_decomposition("Jane flew to Mars."), graph)
    assert result.unmatched == 1 and result.unmatched_rate == 1.0


def test_counts_sum_and_scores_follow_eq_5():
    graph = _graph([("wikipedia", [_hit(FACT), _hit("Jane Doe lives in Leeds, UK.")]), ("news", [_hit(FACT)])])
    texts = {
        "Jane chairs Acme.": [1.0, 0.0],
        "Jane lives in Leeds.": [0.0, 1.0],
        "Jane flew to Mars.": [-1.0, 0.0],
    }
    verifier = ClaimVerifier(single_fact_fn=lambda text: "Leeds" not in text)
    verifier._embedder = FakeEmbedder({**texts, FACT: [1.0, 0.0], "Jane Doe lives in Leeds, UK.": [0.0, 1.0]})
    result = verifier.verify(_decomposition(*texts), graph)
    assert result.total == 3
    assert result.total == (
        result.supported + result.unresolved + result.contradicted + result.partial + result.unmatched
    )
    assert (result.supported, result.partial, result.unmatched) == (1, 1, 1)
    assert result.unmatched_rate == round(1 / 3, 3)
    assert result.verification_score == round(1 / 3, 3)


def test_single_fact_result_is_cached_per_esg_claim():
    graph = _graph([("wikipedia", [_hit(FACT)])])
    calls: list[str] = []

    def check(text: str) -> bool:
        calls.append(text)
        return True

    _verifier(check).verify(_decomposition("Jane chairs Acme.", "Jane is chair of Acme."), graph)
    assert len(calls) == 1


def test_unknown_single_fact_result_keeps_the_status_and_is_counted():
    graph = _graph([("wikipedia", [_hit(FACT)])])
    result = _verifier(lambda text: None).verify(_decomposition("Jane chairs Acme."), graph)
    assert result.unresolved == 1 and result.single_fact_unknown == 1


def test_single_fact_check_can_be_disabled():
    graph = _graph([("wikipedia", [_hit(FACT)])])
    verifier = ClaimVerifier(single_fact_check=False, single_fact_fn=lambda t: pytest.fail("called"))
    verifier._embedder = FakeEmbedder()
    result = verifier.verify(_decomposition("Jane chairs Acme."), graph)
    assert result.unresolved == 1 and result.single_fact_checked is False


# ── Seed sets (Section 4.5) ───────────────────────────────────────────────────

@pytest.mark.parametrize("target_type", sorted(SEED_TOOLS))
def test_every_seed_set_spans_at_least_three_families(target_type):
    families = {get_family(tool) for tool in SEED_TOOLS[target_type]}
    assert len(families) >= 3, (target_type, families)


def test_seed_set_sizes_match_the_paper():
    sizes = {t: len(tools) for t, tools in SEED_TOOLS.items()}
    for t in ("person", "org", "domain", "ip", "email", "username"):
        assert sizes[t] == 5, t
    assert sizes["phone"] == 3
    assert sizes["query"] == 4 and sizes["cve"] == 4


# ── Six-family scheme (paper Section 3.1) ─────────────────────────────────────

def test_paper_scheme_has_six_families():
    from osint_api.services.source_families import TOOL_FAMILIES, get_paper_family
    assert {get_paper_family(t) for t in TOOL_FAMILIES} == {
        "wiki", "news", "scan", "breach", "data_broker", "other"}
    assert get_paper_family("whois") == get_paper_family("search") == "other"


def test_paper_scheme_merges_fine_families_into_other():
    # whois (infra) and search (websearch) are two families in the code but one in the paper
    results = [("whois", [_hit(FACT)]), ("search", [_hit(FACT)])]
    assert _by_text(_graph(results), "Acme").status == EvidenceStatus.SUPPORTED
    assert _by_text(_graph(results, family_scheme="paper"), "Acme").status == EvidenceStatus.UNRESOLVED
