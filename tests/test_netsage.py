import os
import sys
import py_compile
import unittest

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC_DIR = os.path.join(ROOT_DIR, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from checker import NetworkRuleChecker
from engine import DiagnosticEngine
from generate_cases import generate_synthetic_case


class TestNetworkRuleChecker(unittest.TestCase):
    def setUp(self):
        self.checker = NetworkRuleChecker()

    def test_admin_down_extracts_interface(self):
        res = self.checker.evaluate("GigabitEthernet0/0.20 is administratively down line protocol is down")
        self.assertTrue(res["flagged"])
        self.assertIn("interface GigabitEthernet0/0.20", res["suggested_fix"])

    def test_nat_missing_overload_flags_without_false_positive(self):
        missing = self.checker.evaluate("ip nat inside source list 1 interface Gi0/1 (missing overload keyword)")
        self.assertTrue(missing["flagged"])
        self.assertIn("ip nat inside source list 1 interface Gi0/1 overload", missing["suggested_fix"])

        valid = self.checker.evaluate("ip nat inside source list 1 interface Gi0/1 overload")
        self.assertFalse(valid["flagged"])

    def test_missing_encapsulation_matches_cases_csv_format(self):
        res = self.checker.evaluate("interface GigabitEthernet0/0.20; ip address 192.168.20.1 255.255.255.0 (missing encapsulation dot1Q 20)")
        self.assertTrue(res["flagged"])
        self.assertIn("encapsulation dot1Q 20", res["suggested_fix"])

    def test_cdp_disabled_both_formats(self):
        self.assertTrue(self.checker.evaluate("CDP is not enabled")["flagged"])
        self.assertTrue(self.checker.evaluate("no cdp run globally active")["flagged"])

    def test_err_disabled_extracts_port(self):
        res = self.checker.evaluate("Log: %PORT_SECURITY-2-PSECURE_VIOLATION on port Fa0/10")
        self.assertTrue(res["flagged"])
        self.assertIn("interface Fa0/10", res["suggested_fix"])


class TestDiagnosticEngine(unittest.TestCase):
    def setUp(self):
        self.engine = DiagnosticEngine()

    def test_all_cases_diagnose_cleanly_without_placeholders(self):
        self.assertGreaterEqual(len(self.engine.df), 30)
        for case_id in self.engine.df["case_id"]:
            diag = self.engine.diagnose(case_id)
            self.assertEqual(diag["case_id"], case_id)
            self.assertTrue(diag["suggested_fix"], f"Empty fix for {case_id}")
            for line in diag["suggested_fix"]:
                self.assertNotIn("! Remediation for", line, f"Placeholder fix found in {case_id}")
            self.assertTrue(diag["next_command"].startswith("show "), f"Invalid next_command in {case_id}: {diag['next_command']}")
            self.assertNotIn("/", diag["next_command"], f"Slash in next_command for {case_id}")

    def test_metrics_summary_accuracy(self):
        summary = self.engine.get_metrics_summary()
        self.assertEqual(summary["total_cases"], len(self.engine.df))
        self.assertGreater(summary["deterministic_count"], 10)
        self.assertGreater(summary["deterministic_rate"], 30.0)

    def test_diagnose_custom_sandbox(self):
        res = self.engine.diagnose_custom(
            "OSPF adjacency stuck",
            "R1: ip ospf hello-interval 10; R2: ip ospf hello-interval 20",
            "R1 Gi0/0 to R2 Gi0/0",
        )
        self.assertEqual(res["concept_tag"], "OSPF")
        self.assertEqual(res["next_command"], "show ip ospf neighbor")
        self.assertTrue(res["suggested_fix"])


class TestSyntheticGenerator(unittest.TestCase):
    def test_generated_cases_are_internally_consistent(self):
        for i in range(1, 31):
            case = generate_synthetic_case(i)
            self.assertEqual(case["case_id"], f"SYN-{i:03d}")
            if "port 22" in case["expected_fault"]:
                self.assertIn("eq 22", case["show_outputs"])
            if "port 443" in case["expected_fault"]:
                self.assertIn("eq 443", case["show_outputs"])
            if "SNMP" in case["expected_fault"]:
                self.assertIn("eq 161", case["show_outputs"])


class TestAppSyntax(unittest.TestCase):
    def test_app_py_compiles(self):
        app_path = os.path.join(SRC_DIR, "app.py")
        py_compile.compile(app_path, doraise=True)


if __name__ == "__main__":
    unittest.main()
