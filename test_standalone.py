"""Standalone adversarial unit tests for humangate-admt-lite (zero sovereign_core imports)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import humangate_admt_lite as hg


class HumanGateAdmtLiteTests(unittest.TestCase):
    def test_zero_sovereign_core_imports_and_zero_cdn_docs(self) -> None:
        src = (HERE / "humangate_admt_lite.py").read_text(encoding="utf-8")
        self.assertNotIn("import sovereign_core", src)
        self.assertNotIn("from sovereign_core", src)
        html_doc = (HERE / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("cdn.jsdelivr", html_doc)
        self.assertNotIn("unpkg.com", html_doc)
        self.assertNotIn("fonts.googleapis", html_doc)
        # Docs HTML itself must stay strictly privilege-safe / non-accusatory!
        hg.assert_privilege_safe_wording(html_doc)

    def test_examples_pass_and_kovel_hold_on_passive_review_and_webhook_leak(self) -> None:
        with open(HERE / "examples" / "admt_pass_meaningful_review.json", "r", encoding="utf-8") as fh:
            pass_pkg = json.load(fh)
        rep_ok = hg.audit_admt_hitl(pass_pkg)
        self.assertTrue(rep_ok["attestation_pass"], rep_ok["calibration_gaps"])
        self.assertEqual(rep_ok["exit_code"], 0)
        self.assertTrue(rep_ok["ca_cppa_admt_2027_ready"])
        self.assertTrue(rep_ok["eu_ai_act_annex_iii_ready"])
        self.assertEqual(rep_ok["canary_catch_rate"], 1.0)
        self.assertGreaterEqual(rep_ok["override_rate"], 0.10)
        self.assertTrue(rep_ok["ledger_write_permitted"])

        with open(HERE / "examples" / "admt_hold_passive_review.json", "r", encoding="utf-8") as fh:
            passive_pkg = json.load(fh)
        rep_passive = hg.audit_admt_hitl(passive_pkg)
        self.assertFalse(rep_passive["attestation_pass"])
        self.assertEqual(rep_passive["exit_code"], 2)
        self.assertFalse(rep_passive["ledger_write_permitted"])
        self.assertTrue(rep_passive["passive_approval_pattern_detected"])
        self.assertLess(rep_passive["canary_catch_rate"], 0.25)
        self.assertLess(rep_passive["latency_distribution_sec"]["p50_median_sec"], 5.0)

        with open(HERE / "examples" / "admt_hold_opt_out_webhook_leak.json", "r", encoding="utf-8") as fh:
            leak_pkg = json.load(fh)
        rep_leak = hg.audit_admt_hitl(leak_pkg)
        self.assertFalse(rep_leak["attestation_pass"])
        self.assertEqual(rep_leak["exit_code"], 2)
        self.assertGreater(rep_leak["opt_out_webhook_leaks_cnt"], 0)
        self.assertFalse(rep_leak["ca_cppa_admt_2027_ready"])

    def test_privilege_safe_wording_and_real_pii_guardrail(self) -> None:
        with self.assertRaises(ValueError):
            hg.assert_privilege_safe_wording("System violates CCPA via unlawful scoring.")

        with open(HERE / "examples" / "admt_pass_meaningful_review.json", "r", encoding="utf-8") as fh:
            pkg = json.load(fh)
        pkg["canary_traces"][0]["email"] = "real.applicant@gmail.com"
        rep = hg.audit_admt_hitl(pkg)
        self.assertFalse(rep["zero_real_pii_verified"])
        self.assertFalse(rep["attestation_pass"])
        self.assertEqual(rep["exit_code"], 2)

    def test_cli_exit_codes(self) -> None:
        p_ok = subprocess.run(
            [
                sys.executable,
                str(HERE / "humangate_admt_lite.py"),
                "--audit-json",
                str(HERE / "examples" / "admt_pass_meaningful_review.json"),
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_ok.returncode, 0, p_ok.stderr)

        p_hold = subprocess.run(
            [
                sys.executable,
                str(HERE / "humangate_admt_lite.py"),
                "--audit-json",
                str(HERE / "examples" / "admt_hold_passive_review.json"),
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_hold.returncode, 2)


if __name__ == "__main__":
    unittest.main()
