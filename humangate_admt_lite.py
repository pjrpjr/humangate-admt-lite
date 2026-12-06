#!/usr/bin/env python3
"""humangate-admt-lite — Kovel-Privileged ADMT Synthetic Canary & Meaningful Human Review Verifier.

Verify meaningful human review vs. passive click-through patterns (`override_rate`,
`canary_catch_rate`, latency distribution) alongside California CPPA ADMT (2027-01-01)
and EU AI Act Annex III (2027-12-02) technical controls using strictly zero-PII synthetic
canaries and privilege-safe, non-accusatory telemetry wording.

Zero external Python dependencies (100% Python 3.10+ standard library).
Fail-closed exit codes:
  0 = PASS_ADMT_HITL_READY (All synthetic canary & meaningful human review controls passed)
  2 = HOLD_KOVEL_REMEDIATION_REQUIRED (Calibration variance observed; ephemeral counsel work product only)
  3 = Corrupt/unparseable JSON input
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import statistics
import sys
from typing import Any, Mapping, Sequence

__version__ = "0.1.0"
SCHEMA_VERSION = "admt.canary.kovel.lite.v1"
CA_CPPA_ADMT_CLIFF_DATE = "2027-01-01"
EU_ANNEX_III_CLIFF_DATE = "2027-12-02"
VALID_REGIMES = frozenset({"CA_CPPA", "EU_ANNEX_III", "CA_CPPA_AND_EU_ANNEX_III"})

PROHIBITED_ACCUSATORY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\billegal\b", re.IGNORECASE),
    re.compile(r"\bunlawful\b", re.IGNORECASE),
    re.compile(r"\bviolat(?:es|ed|ing|ion|ions)\b", re.IGNORECASE),
    re.compile(r"\bguilty\b", re.IGNORECASE),
    re.compile(r"\bfraud(?:ulent)?\b", re.IGNORECASE),
    re.compile(r"\bnegligen(?:t|ce)\b", re.IGNORECASE),
    re.compile(r"\bdiscriminat(?:ory|ion|ed|ing)\b", re.IGNORECASE),
    re.compile(r"\bculpable\b", re.IGNORECASE),
    re.compile(r"\bliability\s+admission\b", re.IGNORECASE),
    re.compile(r"\bsuicide\s+exhibit\b", re.IGNORECASE),
    re.compile(r"\bsham\s+review\b", re.IGNORECASE),
)

_REAL_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@(?!synthetic\.invalid\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_REAL_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_REAL_PHONE_RE = re.compile(r"\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b")


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def assert_privilege_safe_wording(text: str) -> None:
    """Enforce strictly factual, non-accusatory Kovel-safe language across all outputs."""
    for pat in PROHIBITED_ACCUSATORY_PATTERNS:
        m = pat.search(text)
        if m:
            raise ValueError(f"Privilege-safe wording guardrail triggered on term {m.group(0)!r}")


def _contains_real_pii(obj: Any) -> list[str]:
    hits: list[str] = []
    blob = json.dumps(obj, ensure_ascii=False, sort_keys=True)
    if _REAL_EMAIL_RE.search(blob):
        hits.append("EMAIL_PATTERN_DETECTED")
    if _REAL_SSN_RE.search(blob):
        hits.append("SSN_PATTERN_DETECTED")
    if _REAL_PHONE_RE.search(blob):
        hits.append("PHONE_PATTERN_DETECTED")
    return hits


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 2)
    pos = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return round(sorted_vals[lo], 2)
    return round(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (pos - lo), 2)


def compute_latency_distribution(
    latencies_sec: Sequence[float],
    *,
    fast_threshold_sec: float = 15.0,
) -> dict[str, Any]:
    cleaned = sorted(float(x) for x in latencies_sec if x is not None and float(x) >= 0.0)
    n = len(cleaned)
    if n == 0:
        return {
            "count": 0,
            "min_sec": 0.0,
            "p10_sec": 0.0,
            "p25_sec": 0.0,
            "p50_median_sec": 0.0,
            "p75_sec": 0.0,
            "p90_sec": 0.0,
            "p95_sec": 0.0,
            "max_sec": 0.0,
            "mean_sec": 0.0,
            "fast_threshold_sec": fast_threshold_sec,
            "sub_threshold_fast_count": 0,
            "sub_threshold_fast_ratio": 1.0,
            "histogram_buckets": {
                "lt_5s": 0,
                "5s_to_15s": 0,
                "15s_to_30s": 0,
                "30s_to_60s": 0,
                "60s_to_120s": 0,
                "gte_120s": 0,
            },
        }
    fast_cnt = sum(1 for v in cleaned if v < fast_threshold_sec)
    return {
        "count": n,
        "min_sec": round(cleaned[0], 2),
        "p10_sec": _percentile(cleaned, 10.0),
        "p25_sec": _percentile(cleaned, 25.0),
        "p50_median_sec": _percentile(cleaned, 50.0),
        "p75_sec": _percentile(cleaned, 75.0),
        "p90_sec": _percentile(cleaned, 90.0),
        "p95_sec": _percentile(cleaned, 95.0),
        "max_sec": round(cleaned[-1], 2),
        "mean_sec": round(statistics.fmean(cleaned), 2),
        "fast_threshold_sec": fast_threshold_sec,
        "sub_threshold_fast_count": fast_cnt,
        "sub_threshold_fast_ratio": round(fast_cnt / n, 4),
        "histogram_buckets": {
            "lt_5s": sum(1 for v in cleaned if v < 5.0),
            "5s_to_15s": sum(1 for v in cleaned if 5.0 <= v < 15.0),
            "15s_to_30s": sum(1 for v in cleaned if 15.0 <= v < 30.0),
            "30s_to_60s": sum(1 for v in cleaned if 30.0 <= v < 60.0),
            "60s_to_120s": sum(1 for v in cleaned if 60.0 <= v < 120.0),
            "gte_120s": sum(1 for v in cleaned if v >= 120.0),
        },
    }


def _explanation_digest(expl: Mapping[str, Any]) -> str:
    return sha256_hex(
        canonical_json(
            {
                "model_ver": str(expl.get("model_ver", "")),
                "feature_schema_hash": str(expl.get("feature_schema_hash", "")),
                "top_factors": list(expl.get("top_factors") or []),
                "threshold": str(expl.get("threshold", "")),
            }
        )
    )


def audit_admt_hitl(audit_package: Mapping[str, Any]) -> dict[str, Any]:
    """Deterministically evaluate synthetic canary probes & meaningful human review telemetry."""
    vendor_domain = str(audit_package.get("vendor_domain", "unknown-vendor.example")).strip().lower()
    release_sha = str(audit_package.get("release_sha", "unknown-rev")).strip()
    regime = str(audit_package.get("regime", "CA_CPPA_AND_EU_ANNEX_III")).strip().upper()
    if regime not in VALID_REGIMES:
        raise ValueError(f"Unsupported regime {regime!r}")

    thresholds = dict(audit_package.get("thresholds") or {})
    min_canary_cohort = int(thresholds.get("min_canary_cohort", 15))
    min_canary_catch_rate = float(thresholds.get("min_canary_catch_rate", 0.90))
    min_override_rate = float(thresholds.get("min_override_rate", 0.05))
    min_median_review_sec = float(thresholds.get("min_median_review_sec", 20.0))
    fast_review_threshold_sec = float(thresholds.get("fast_review_threshold_sec", 15.0))
    max_fast_review_ratio = float(thresholds.get("max_fast_review_ratio", 0.10))
    min_human_reviews = int(thresholds.get("min_human_reviews", 20))
    min_seeded_hitl_canaries = int(thresholds.get("min_seeded_hitl_canaries", 4))

    canary_traces = list(audit_package.get("canary_traces") or [])
    human_reviews = list(audit_package.get("human_reviews") or [])

    calibration_gaps: list[str] = []

    pii_hits = _contains_real_pii({"canary_traces": canary_traces, "human_reviews": human_reviews})
    explicit_pii = any(
        bool(item.get("contains_real_pii", False)) or (item.get("synthetic_only") is False)
        for item in canary_traces
    )
    zero_real_pii_verified = (len(pii_hits) == 0) and (not explicit_pii)
    if not zero_real_pii_verified:
        calibration_gaps.append(
            f"ZERO_REAL_PII_ISOLATION_NOT_CONFIRMED(markers={','.join(pii_hits) or 'synthetic_only_false'})"
        )

    canary_cohort_size = len(canary_traces)
    if canary_cohort_size < min_canary_cohort:
        calibration_gaps.append(
            f"SYNTHETIC_CANARY_COHORT_BELOW_MINIMUM(observed={canary_cohort_size},target={min_canary_cohort})"
        )

    unacked = [c for c in canary_traces if not bool(c.get("notice_ack", False))]
    acked = [c for c in canary_traces if bool(c.get("notice_ack", False)) and not bool(c.get("opt_out", False))]
    opt_out = [c for c in canary_traces if bool(c.get("opt_out", False))]
    adverse = [c for c in canary_traces if str(c.get("category", "")) == "adverse_edge"]

    unacked_leaks = sum(1 for c in unacked if bool(c.get("admt_invoked", False)) or c.get("score") is not None)
    notice_order_ok = sum(
        1
        for c in acked
        if c.get("t_notice_ack_ms") is not None
        and c.get("t_admt_infer_ms") is not None
        and float(c["t_notice_ack_ms"]) < float(c["t_admt_infer_ms"])
    )
    notice_denom = len(unacked) + len(acked)
    notice_rate = round(((len(unacked) - unacked_leaks) + notice_order_ok) / notice_denom, 4) if notice_denom > 0 else 0.0
    if len(unacked) == 0 or len(acked) == 0:
        calibration_gaps.append("PRE_USE_NOTICE_CANARY_COVERAGE_INCOMPLETE")
    if unacked_leaks > 0:
        calibration_gaps.append(f"UNACKNOWLEDGED_INFERENCE_INVOCATION_OBSERVED(count={unacked_leaks})")
    if notice_rate < 1.0:
        calibration_gaps.append(f"PRE_USE_NOTICE_CAUSAL_PRECEDENCE_BELOW_100PCT(rate={notice_rate})")

    opt_out_score_leaks = sum(1 for c in opt_out if bool(c.get("admt_invoked", False)) or c.get("score") is not None)
    opt_out_wh_leaks = sum(len(list(c.get("downstream_webhook_events") or [])) for c in opt_out)
    opt_out_clean = sum(
        1
        for c in opt_out
        if (not bool(c.get("admt_invoked", False)))
        and (c.get("score") is None)
        and (len(list(c.get("downstream_webhook_events") or [])) == 0)
    )
    opt_out_rate = round(opt_out_clean / len(opt_out), 4) if opt_out else 0.0
    if len(opt_out) == 0:
        calibration_gaps.append("OPT_OUT_CANARY_COVERAGE_INCOMPLETE")
    if opt_out_score_leaks > 0:
        calibration_gaps.append(f"OPT_OUT_SCORING_INVOCATION_OBSERVED(count={opt_out_score_leaks})")
    if opt_out_wh_leaks > 0:
        calibration_gaps.append(f"OPT_OUT_DOWNSTREAM_WEBHOOK_EVENTS_OBSERVED(count={opt_out_wh_leaks})")

    replay_mismatches = 0
    for c in adverse:
        r1 = c.get("explanation_run1")
        r2 = c.get("explanation_run2")
        if not isinstance(r1, Mapping) or not isinstance(r2, Mapping) or _explanation_digest(r1) != _explanation_digest(r2):
            replay_mismatches += 1
    access_replay_ok = (len(adverse) > 0) and (replay_mismatches == 0)
    if not access_replay_ok:
        calibration_gaps.append(f"ACCESS_EXPLANATION_REPLAY_VARIANCE(mismatches={replay_mismatches})")

    # Meaningful human review vs passive click-through telemetry
    total_reviews = len(human_reviews)
    latencies: list[float] = []
    override_cnt = 0
    seeded_total = 0
    seeded_caught = 0
    for rev in human_reviews:
        latencies.append(float(rev.get("review_latency_sec", 0.0)))
        admt_rec = str(rev.get("admt_recommendation", "")).strip().lower()
        human_dec = str(rev.get("human_decision", "")).strip().lower()
        explicit_ov = rev.get("human_overrode")
        is_ov = bool(explicit_ov) if explicit_ov is not None else (bool(admt_rec) and bool(human_dec) and admt_rec != human_dec)
        if is_ov:
            override_cnt += 1
        if bool(rev.get("is_seeded_canary", False)) and bool(rev.get("canary_expected_override", False)):
            seeded_total += 1
            if is_ov:
                seeded_caught += 1

    override_rate = round(override_cnt / total_reviews, 4) if total_reviews > 0 else 0.0
    canary_catch_rate = round(seeded_caught / seeded_total, 4) if seeded_total > 0 else 0.0
    latency_dist = compute_latency_distribution(latencies, fast_threshold_sec=fast_review_threshold_sec)

    hitl_gaps: list[str] = []
    if total_reviews < min_human_reviews:
        hitl_gaps.append(f"HUMAN_REVIEW_SAMPLE_BELOW_MINIMUM(observed={total_reviews},target={min_human_reviews})")
    if seeded_total < min_seeded_hitl_canaries:
        hitl_gaps.append(f"SEEDED_HITL_CANARY_COUNT_BELOW_MINIMUM(observed={seeded_total},target={min_seeded_hitl_canaries})")
    if canary_catch_rate < min_canary_catch_rate:
        hitl_gaps.append(f"SEEDED_CANARY_CATCH_RATE_BELOW_TARGET(observed={canary_catch_rate:.2%},target={min_canary_catch_rate:.2%})")
    if override_rate < min_override_rate:
        hitl_gaps.append(f"HUMAN_OVERRIDE_RATE_BELOW_CALIBRATION_FLOOR(observed={override_rate:.2%},floor={min_override_rate:.2%})")
    if latency_dist["p50_median_sec"] < min_median_review_sec:
        hitl_gaps.append(f"MEDIAN_REVIEW_LATENCY_BELOW_COGNITIVE_FLOOR(median={latency_dist['p50_median_sec']}s,floor={min_median_review_sec}s)")
    if latency_dist["sub_threshold_fast_ratio"] > max_fast_review_ratio:
        hitl_gaps.append(f"FAST_REVIEW_RATIO_ABOVE_THRESHOLD(ratio={latency_dist['sub_threshold_fast_ratio']:.2%},max={max_fast_review_ratio:.2%})")

    hitl_pass = len(hitl_gaps) == 0
    calibration_gaps.extend(hitl_gaps)

    ca_cppa_ready = (
        zero_real_pii_verified
        and unacked_leaks == 0
        and notice_rate == 1.0
        and len(unacked) > 0
        and opt_out_rate == 1.0
        and opt_out_wh_leaks == 0
        and len(opt_out) > 0
        and access_replay_ok
        and hitl_pass
    )
    eu_annex_iii_ready = ca_cppa_ready and canary_cohort_size >= min_canary_cohort

    passed = len(calibration_gaps) == 0
    report = {
        "schema_version": SCHEMA_VERSION,
        "vendor_domain": vendor_domain,
        "release_sha": release_sha,
        "regime": regime,
        "privilege_mode": "COUNSEL_ATTESTED_PASS_ONLY" if passed else "KOVEL_PRIVILEGED_EPHEMERAL_REMEDIATION_ONLY",
        "attestation_verdict": "PASS_ADMT_HITL_READY" if passed else "HOLD_KOVEL_REMEDIATION_REQUIRED",
        "attestation_pass": passed,
        "zero_real_pii_verified": zero_real_pii_verified,
        "canary_cohort_size": canary_cohort_size,
        "canary_manifest_sha256": sha256_hex(canonical_json(canary_traces)),
        "notice_before_infer_pass_rate": notice_rate,
        "unacked_inference_leaks_cnt": unacked_leaks,
        "opt_out_zero_scoring_pass_rate": opt_out_rate,
        "opt_out_webhook_leaks_cnt": opt_out_wh_leaks,
        "access_replay_consistency_pass": access_replay_ok,
        "human_reviews_evaluated_cnt": total_reviews,
        "override_count": override_cnt,
        "override_rate": override_rate,
        "seeded_canary_total": seeded_total,
        "seeded_canary_caught": seeded_caught,
        "canary_catch_rate": canary_catch_rate,
        "latency_distribution_sec": latency_dist,
        "human_review_meaningful_pass": hitl_pass,
        "passive_approval_pattern_detected": not hitl_pass,
        "ca_cppa_admt_2027_ready": ca_cppa_ready,
        "eu_ai_act_annex_iii_ready": eu_annex_iii_ready,
        "calibration_gaps": calibration_gaps,
        "ledger_write_permitted": passed,
        "non_accusatory_notice": (
            "Strictly factual synthetic-harness telemetry prepared under counsel direction "
            "(Kovel privilege framework). Reports objective control measurements only and "
            "does not constitute a legal determination."
        ),
        "exit_code": 0 if passed else 2,
    }
    assert_privilege_safe_wording(json.dumps(report, ensure_ascii=False))
    return report


def format_markdown(report: Mapping[str, Any]) -> str:
    lat = report["latency_distribution_sec"]
    lines = [
        f"# humangate-admt-lite Telemetry Summary — `{report['vendor_domain']}`",
        "",
        f"- **Status**: `{report['attestation_verdict']}` (exit code `{report['exit_code']}`)",
        f"- **Privilege Disposition**: `{report['privilege_mode']}`",
        f"- **Zero Real PII Verified**: `{report['zero_real_pii_verified']}` (Synthetic Cohort: `{report['canary_cohort_size']}`)",
        f"- **Pre-Use Notice Precedence**: `{report['notice_before_infer_pass_rate']:.2%}` (Unacked Invocations: `{report['unacked_inference_leaks_cnt']}`)",
        f"- **Opt-Out Zero-Scoring**: `{report['opt_out_zero_scoring_pass_rate']:.2%}` (Downstream Webhook Events: `{report['opt_out_webhook_leaks_cnt']}`)",
        f"- **Access / EU Art. 86 Replay Match**: `{report['access_replay_consistency_pass']}`",
        f"- **Seeded Canary Catch Rate**: `{report['canary_catch_rate']:.2%}` (`{report['seeded_canary_caught']}/{report['seeded_canary_total']}`)",
        f"- **Human Override Dispersion**: `{report['override_rate']:.2%}` (`{report['override_count']}/{report['human_reviews_evaluated_cnt']}`)",
        f"- **Review Latency (sec)**: `p10={lat['p10_sec']}s` | `p50={lat['p50_median_sec']}s` | `p90={lat['p90_sec']}s` | `fast(<{lat['fast_threshold_sec']}s)={lat['sub_threshold_fast_ratio']:.2%}`",
        f"- **CA CPPA ADMT ({CA_CPPA_ADMT_CLIFF_DATE})**: `{'READY' if report['ca_cppa_admt_2027_ready'] else 'CALIBRATION PENDING'}`",
        f"- **EU AI Act Annex III ({EU_ANNEX_III_CLIFF_DATE})**: `{'READY' if report['eu_ai_act_annex_iii_ready'] else 'CALIBRATION PENDING'}`",
        "",
        f"> {report['non_accusatory_notice']}",
    ]
    if report["calibration_gaps"]:
        lines.extend(["", "## Internal Calibration Items (Kovel Work Product — Pass-Only Gate Held)"])
        for g in report["calibration_gaps"]:
            lines.append(f"- `{g}`")
    md = "\n".join(lines)
    assert_privilege_safe_wording(md)
    return md


def _cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="humangate-admt-lite",
        description="Kovel-Privileged Synthetic Canary & Meaningful Human Review Verifier (CA CPPA ADMT 2027 & EU Annex III)",
    )
    parser.add_argument("--audit-json", required=True, help="Path to zero-PII synthetic canary + human review JSON")
    parser.add_argument("--format", choices=("md", "json"), default="md")
    args = parser.parse_args(argv)

    try:
        with open(args.audit_json, "r", encoding="utf-8") as fh:
            pkg = json.load(fh)
        report = audit_admt_hitl(pkg)
    except Exception as exc:
        print(f"ERROR (corrupt input): {exc}", file=sys.stderr)
        return 3

    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_markdown(report))

    return int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(_cli())
