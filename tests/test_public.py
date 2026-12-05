"""Public smoke tests for CIS benchmark scoring."""

from __future__ import annotations

import pytest

from cisbench import (
    DEFAULT_POLICY,
    STAGES,
    filter_rules,
    judge,
    load_results,
    normalize_rule,
    profile,
    run_cis_review,
    score_results,
)


def rule(rid="1.1.1", level=1, scored=True, status="pass", weight=1, exemption=None):
    return {
        "id": rid,
        "level": level,
        "scored": scored,
        "status": status,
        "weight": weight,
        "exemption": exemption,
    }


def assessment(rules=None, profile="l1"):
    return {
        "id": "as-1",
        "rules": [rule()] if rules is None else list(rules),
        "profile": profile,
    }


def filtered(document, now=100):
    return filter_rules(load_results(document), now)


def scored(document, policy="strict", now=100):
    return score_results(filtered(document, now), policy)


def test_profile_and_rule_folding():
    front = profile()
    assert front["policy"] == DEFAULT_POLICY and front["strict"] is True
    assert front["stages"] == list(STAGES)
    assert front["thresholds"] == {"lenient": 80, "strict": 90}
    assert front["critical_weight"] == 3
    assert front["profiles"] == ["l1", "l2"]
    assert normalize_rule("1.1.1") == "1.1.1"
    assert normalize_rule(" 1 1 1 ") == "1.1.1"
    assert normalize_rule("1-1-1") == "1.1.1"
    assert normalize_rule("01.1.1") == "1.1.1"
    with pytest.raises(ValueError):
        normalize_rule("1.a.1")
    with pytest.raises(ValueError):
        normalize_rule("1")
    with pytest.raises(ValueError):
        profile("balanced")


def test_parsing_refuses_duplicates_and_critical_exemptions():
    twice = assessment([rule("1.1.1"), rule("01.1.1", status="fail")])
    with pytest.raises(ValueError):
        load_results(twice)
    exempt_critical = assessment([rule("1.1.1", weight=3, exemption={"until": 200})])
    with pytest.raises(ValueError):
        load_results(exempt_critical)
    bad_weight = assessment([rule("1.1.1", weight=4)])
    with pytest.raises(ValueError):
        load_results(bad_weight)
    assert load_results(assessment())["stages"] == ["parse"]


def test_filtering_follows_profile_and_exemptions():
    mixed = assessment([rule("1.1.1", level=1), rule("2.1.1", level=2)], profile="l2")
    assert len(filtered(mixed)["rules"]) == 2
    low = assessment([rule("1.1.1", level=1), rule("2.1.1", level=2)], profile="l1")
    assert len(filtered(low)["rules"]) == 1
    skipped = assessment([rule("1.1.1", status="not-applicable"), rule("1.1.2")])
    assert len(filtered(skipped)["rules"]) == 1
    live = assessment([rule("1.1.1", exemption={"until": 100}), rule("1.1.2")])
    assert filtered(live)["exempt"] == ["1.1.1"]
    expired = assessment([rule("1.1.1", exemption={"until": 99}), rule("1.1.2")])
    assert len(filtered(expired)["rules"]) == 2


def test_manual_and_weighted_scoring():
    manual = assessment([rule("1.1.1", status="manual")])
    strict = scored(manual, "strict")
    assert strict["counted"] == {"1.1.1": "fail"}
    assert strict["score"] == 0
    lenient = scored(manual, "lenient")
    assert lenient["counted"] == {}
    assert lenient["score"] == 100
    weighted = assessment(
        [rule("1.1.1", weight=3, status="pass"), rule("1.1.2", weight=1, status="fail")]
    )
    out = scored(weighted, "strict")
    assert out["score"] == 75
    assert out["critical"] == []
    assert out["stages"] == ["parse", "filter", "score"]


def test_threshold_and_critical_override():
    edge = assessment(
        [rule("1.1.%d" % n) for n in range(1, 10)] + [rule("1.1.10", status="fail")]
    )
    out = run_cis_review(edge, 100)
    assert out["score"] == 90
    assert out["threshold"] == 90
    assert out["verdict"] == "pass"
    critical = assessment(
        [rule("1.1.1", weight=3, status="fail")]
        + [rule("2.1.%d" % n, weight=3) for n in range(1, 6)]
    )
    lenient = run_cis_review(critical, 100, "lenient")
    assert lenient["score"] == 83
    assert lenient["verdict"] == "fail"
    assert lenient["counts"]["blocking"] == ["1.1.1"]
    assert judge(scored(assessment(), "strict"), "strict")["verdict"] == "pass"