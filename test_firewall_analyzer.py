#!/usr/bin/env python3
"""Tests for firewall_analyzer.py — run: python3 -m unittest -v"""

import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from firewall_analyzer import parse_cisco_ios, analyze, summarise

HERE = os.path.dirname(os.path.abspath(__file__))


def load_example(name):
    with open(os.path.join(HERE, "examples", name), encoding="utf-8") as fh:
        return fh.read()


def checks(findings):
    return {f.check for f in findings}


class WeakLabTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dev = parse_cisco_ios(load_example("weak-lab.cfg"))
        cls.findings = analyze(cls.dev)
        cls.checks = checks(cls.findings)

    def test_hostname_and_interfaces_parsed(self):
        self.assertEqual(self.dev.hostname, "CUTZOO-WEAK-LAB")
        self.assertGreaterEqual(len(self.dev.interfaces), 4)

    def test_telnet_flagged_critical(self):
        self.assertIn("telnet-enabled", self.checks)
        sev = [f.severity for f in self.findings if f.check == "telnet-enabled"]
        self.assertEqual(sev, ["critical"])

    def test_any_any_flagged(self):
        self.assertIn("acl-any-any", self.checks)

    def test_snmp_default_communities_flagged(self):
        snmp = [f for f in self.findings if f.check == "snmp-default-community"]
        self.assertEqual(len(snmp), 2)  # public RO + private RW
        self.assertIn("critical", {f.severity for f in snmp})

    def test_plaintext_enable_and_http_flagged(self):
        self.assertIn("enable-password-plaintext", self.checks)
        self.assertIn("http-server", self.checks)
        self.assertIn("no-password-encryption", self.checks)

    def test_unused_port_and_no_port_security(self):
        self.assertIn("unused-port-up", self.checks)
        self.assertIn("no-port-security", self.checks)

    def test_trunk_all_vlans_and_vty_no_acl(self):
        self.assertIn("trunk-all-vlans", self.checks)
        self.assertIn("vty-no-acl", self.checks)


class HardenedLabTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.findings = analyze(parse_cisco_ios(load_example("hardened-lab.cfg")))

    def test_no_critical_or_high(self):
        bad = [f for f in self.findings if f.severity in ("critical", "high")]
        self.assertEqual(bad, [], f"unexpected findings: {bad}")

    def test_no_telnet_or_any_any(self):
        self.assertNotIn("telnet-enabled", checks(self.findings))
        self.assertNotIn("acl-any-any", checks(self.findings))


class PartialInputTest(unittest.TestCase):
    def test_show_vlan_only_tolerated(self):
        text = ("VLAN Name Status Ports\n"
                "1    default active Gi0/1\n"
                "10   USERS   active Gi0/2\n")
        dev = parse_cisco_ios(text)
        findings = analyze(dev)  # must not crash or invent config findings
        self.assertEqual(dev.vlans.get("10"), "USERS")
        self.assertNotIn("telnet-enabled", checks(findings))
        self.assertNotIn("no-enable-secret", checks(findings))

    def test_empty_input_tolerated(self):
        self.assertEqual(analyze(parse_cisco_ios("")), [])


class CliTest(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(HERE, "firewall_analyzer.py"), *args],
            capture_output=True, text=True)

    def test_json_shape_and_exit_code_weak(self):
        r = self.run_cli("--json", os.path.join(HERE, "examples", "weak-lab.cfg"))
        self.assertEqual(r.returncode, 3)  # critical present
        report = json.loads(r.stdout)
        for key in ("vendor", "hostname", "counts", "max_severity", "findings"):
            self.assertIn(key, report)
        self.assertEqual(report["max_severity"], "critical")
        first = report["findings"][0]
        for key in ("severity", "check", "title", "explanation",
                    "evidence", "recommendation"):
            self.assertIn(key, first)

    def test_exit_code_hardened(self):
        r = self.run_cli(os.path.join(HERE, "examples", "hardened-lab.cfg"))
        self.assertIn(r.returncode, (0, 1))  # no high/critical
        self.assertIn("read-only report", r.stdout)


if __name__ == "__main__":
    unittest.main()
