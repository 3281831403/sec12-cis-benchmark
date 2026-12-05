"""CIS benchmark scoring across profiles, exemptions and critical rules."""

from __future__ import annotations

ERROR = "invalid benchmark assessment"
STAGES = ("parse", "filter", "score", "policy", "report")
POLICIES = ("strict", "lenient")
DEFAULT_POLICY = "strict"
PROFILES = ("l1", "l2")
STATUSES = ("fail", "manual", "not-applicable", "pass")
LEVELS = (1, 2)
THRESHOLDS = {"lenient": 80, "strict": 90}
CRITICAL_WEIGHT = 3
MAX_RULES = 16
MAX_LABEL = 16
MAX_WEIGHT = 3
MAX_UNTIL = 1000000
SEPARATORS = " ()/._-"


def _base(state, stage):
    state = dict(state)
    state["stage"] = stage
    state["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    return state


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "verdict": "undetermined",
        "counted": {},
        "counts": {"rules": 0, "counted": 0, "critical": 0, "score": 0},
    }


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    if any(char.isspace() for char in value):
        raise ValueError(ERROR)
    return value


def _stamp(value):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not 0 <= value <= MAX_UNTIL:
        raise ValueError(ERROR)
    return value


def profile(policy=DEFAULT_POLICY):
    """Report the scoring bands and the vocabulary an assessment accepts."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "profiles": list(PROFILES),
        "statuses": list(STATUSES),
        "thresholds": dict(THRESHOLDS),
        "critical_weight": CRITICAL_WEIGHT,
        "strict": policy == "strict",
        "stages": list(STAGES),
    }


def normalize_rule(value):
    """Fold one benchmark rule number into canonical dotted form."""
    if not isinstance(value, str):
        raise ValueError(ERROR)
    text = value.strip().lower()
    parts = []
    for chunk in (
        text.replace("/", " ")
        .replace("-", " ")
        .replace("_", " ")
        .replace("(", " ")
        .replace(")", " ")
        .replace(".", " ")
        .split()
    ):
        if not chunk.isdigit():
            raise ValueError(ERROR)
        parts.append(str(int(chunk)))
    if not 2 <= len(parts) <= 4:
        raise ValueError(ERROR)
    result = ".".join(parts)
    if len(result) > MAX_LABEL:
        raise ValueError(ERROR)
    return result


def load_results(document):
    """Parse one benchmark assessment and index its rules."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"id", "rules", "profile"}:
        raise ValueError(ERROR)
    ident = _text(document["id"], MAX_LABEL)
    if document["profile"] not in PROFILES:
        raise ValueError(ERROR)
    rules_in = document["rules"]
    if not isinstance(rules_in, list) or not 1 <= len(rules_in) <= MAX_RULES:
        raise ValueError(ERROR)
    rules = []
    seen = set()
    for item in rules_in:
        if not isinstance(item, dict) or set(item) != {
            "id",
            "level",
            "scored",
            "status",
            "weight",
            "exemption",
        }:
            raise ValueError(ERROR)
        rid = normalize_rule(item["id"])
        if rid in seen:
            raise ValueError(ERROR)
        seen.add(rid)
        if item["level"] not in LEVELS:
            raise ValueError(ERROR)
        if not isinstance(item["scored"], bool):
            raise ValueError(ERROR)
        if item["status"] not in STATUSES:
            raise ValueError(ERROR)
        weight = item["weight"]
        if not isinstance(weight, int) or isinstance(weight, bool):
            raise ValueError(ERROR)
        if not 1 <= weight <= MAX_WEIGHT:
            raise ValueError(ERROR)
        exemption = item["exemption"]
        until = None
        if exemption is not None:
            if not isinstance(exemption, dict) or set(exemption) != {"until"}:
                raise ValueError(ERROR)
            until = _stamp(exemption["until"])
            if weight >= CRITICAL_WEIGHT:
                raise ValueError(ERROR)
        rules.append(
            {
                "id": rid,
                "level": item["level"],
                "scored": item["scored"],
                "status": item["status"],
                "weight": weight,
                "until": until,
            }
        )
    state = {"state": "parsed", "id": ident, "rules": rules, "profile": document["profile"]}
    return _base(state, "parse")


def filter_rules(parsed, now):
    """Drop rules the profile does not cover and exemptions that still hold."""
    if parsed.get("state") != "parsed":
        return parsed
    now = _stamp(now)
    kept = []
    exempt = []
    for item in parsed["rules"]:
        if parsed["profile"] == "l1" and item["level"] > 1:
            continue
        if item["status"] == "not-applicable":
            continue
        until = item["until"]
        if until is not None and until >= now:
            exempt.append(item["id"])
            continue
        kept.append(dict(item))
    exempt.sort()
    state = dict(parsed)
    state["rules"] = kept
    state["exempt"] = exempt
    state["now"] = now
    state["state"] = "filtered"
    return _base(state, "filter")


def score_results(filtered, policy=DEFAULT_POLICY):
    """Sum weighted outcomes and score the assessment out of one hundred."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if filtered.get("state") != "filtered":
        return filtered
    counted = {}
    total = 0
    earned = 0
    critical = []
    for item in filtered["rules"]:
        if item["status"] == "manual":
            if policy == "lenient":
                continue
            counted[item["id"]] = "fail"
        elif item["status"] == "not-applicable":
            continue
        else:
            counted[item["id"]] = item["status"]
        total += item["weight"]
        if item["status"] == "pass":
            earned += item["weight"]
        elif item["weight"] == CRITICAL_WEIGHT:
            critical.append(item["id"])
    score = 100 if total == 0 else earned * 100 // total
    state = dict(filtered)
    state["counted"] = counted
    state["score"] = score
    state["critical"] = sorted(critical)
    state["state"] = "scored"
    return _base(state, "score")


def judge(state, policy=DEFAULT_POLICY):
    """Decide the verdict a policy draws from the scored assessment."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "scored":
        return state
    threshold = THRESHOLDS[policy]
    blocking = []
    if state["score"] < threshold:
        blocking.append("score")
    for rid in state["critical"]:
        blocking.append(rid)
    verdict = "fail" if blocking else "pass"
    state = dict(state)
    state["verdict"] = verdict
    state["threshold"] = threshold
    state["counts"] = {
        "rules": len(state["rules"]),
        "counted": len(state["counted"]),
        "critical": len(state["critical"]),
        "score": state["score"],
        "blocking": blocking,
    }
    state["policy"] = policy
    state["state"] = "judged"
    return _base(state, "policy")


def run_cis_review(document, now, policy=DEFAULT_POLICY):
    """Walk parse, filter, score, policy and report for one assessment."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = load_results(document)
    except ValueError:
        return _reject("parse", "malformed_assessment")
    try:
        filtered = filter_rules(parsed, now)
    except ValueError:
        return _reject("filter", "bad_exemption")
    scored = score_results(filtered, policy)
    if scored.get("state") != "scored":
        return _reject("score", "incomplete_scoring")
    judged = judge(scored, policy)
    return {
        "state": "reported",
        "stage": "report",
        "reason": "",
        "stages": list(STAGES),
        "verdict": judged["verdict"],
        "counted": dict(judged["counted"]),
        "exempt": list(judged["exempt"]),
        "score": judged["score"],
        "threshold": judged["threshold"],
        "counts": dict(judged["counts"]),
        "policy": policy,
    }