#!/usr/bin/env python3
"""
tests/test_palo_alto_e2e.py - End-to-End & Unit Tests for Palo Alto Baseline Generator
Exercises scripts/palo_alto_ccdc_inv_2026.py CLI flags, team subnet math,
PAN-OS CLI scripting-mode wrapper, *Private rule destinations, and feature toggles.
"""

import os
import subprocess
import sys
import tempfile
import unittest

WORKSPACE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if WORKSPACE_DIR not in sys.path:
    sys.path.insert(0, WORKSPACE_DIR)

from scripts.palo_alto_ccdc_inv_2026 import build_default_config


class TestPaloAltoBaselineGenerator(unittest.TestCase):
    """Unit tests for build_default_config in scripts/palo_alto_ccdc_inv_2026.py."""

    def test_wrapper_and_comment_free_output(self):
        """Verify output starts with scripting-mode/configure and ends with commit/exit/scripting-mode off."""
        out = build_default_config(team=1)
        lines = out.splitlines()
        self.assertEqual(lines[0], "set cli scripting-mode on")
        self.assertEqual(lines[1], "configure")
        self.assertEqual(lines[-3], "commit")
        self.assertEqual(lines[-2], "exit")
        self.assertEqual(lines[-1], "set cli scripting-mode off")
        for line in lines:
            self.assertTrue(line.strip())
            self.assertFalse(line.lstrip().startswith("#"))

    def test_team_subnet_calculations(self):
        """Verify practice team 0 uses 172.25.20.* and competition teams use 172.25.<20+team>.*."""
        t0 = build_default_config(team=0)
        self.assertIn("set address EcommPublic ip-netmask 172.25.20.10/32", t0)
        self.assertIn("set address ADPublic ip-netmask 172.25.20.100/32", t0)

        t1 = build_default_config(team=1)
        self.assertIn("set address EcommPublic ip-netmask 172.25.21.10/32", t1)
        self.assertIn("set address EmailPublic ip-netmask 172.25.21.15/32", t1)
        self.assertIn("set address SplunkPublic ip-netmask 172.25.21.20/32", t1)
        self.assertIn("set address ADPublic ip-netmask 172.25.21.100/32", t1)
        self.assertIn("set address MSSQLPublic ip-netmask 172.25.21.120/32", t1)

        t20 = build_default_config(team=20)
        self.assertIn("set address EcommPublic ip-netmask 172.25.40.10/32", t20)

    def test_invalid_team_raises_value_error(self):
        """Verify team numbers outside 0-20 are rejected."""
        with self.assertRaises(ValueError):
            build_default_config(team=-1)
        with self.assertRaises(ValueError):
            build_default_config(team=21)

    def test_upstream_vyos_nat_and_private_destinations(self):
        """Verify Palo Alto deletes local NAT rules and matches *Private objects on inbound rules."""
        out = build_default_config(team=1)
        self.assertIn("delete rulebase nat", out)
        self.assertIn("delete rulebase security", out)
        for target in (
            "destination EcommPrivate",
            "destination EmailPrivate",
            "destination SplunkPrivate",
            "destination ADPrivate",
            "destination MSSQLPrivate",
        ):
            self.assertIn(target, out)

    def test_dos_rules_use_from_zone_and_to_zone_syntax(self):
        """Verify all DoS rules including ProtectDefault use 'from zone' / 'to zone' syntax."""
        out = build_default_config(team=1)
        self.assertIn("set rulebase dos rules Ecomm-DOS from zone External", out)
        self.assertIn("set rulebase dos rules Ecomm-DOS to zone Internal", out)
        self.assertIn("set rulebase dos rules ProtectDefault from zone [ any ]", out)
        self.assertIn("set rulebase dos rules ProtectDefault to zone [ any ]", out)
        self.assertNotIn("set rulebase dos rules ProtectDefault from [ any ]", out)
        self.assertNotIn("set rulebase dos rules ProtectDefault to [ any ]", out)

    def test_feature_toggles_disable_blocks(self):
        """Verify disabling optional flags omits corresponding rules and profiles."""
        out = build_default_config(
            team=2,
            include_subnet_fallback=False,
            enable_custom_fallback=False,
            enable_kill_shells=False,
            enable_dos_rules=False,
            enable_threat_inbound=False,
            enable_threat_outbound=False,
            enable_dns_sinkhole=False,
            enable_auto_updates=False,
        )
        self.assertNotIn("permitted-ip 172.20.240.0/24", out)
        self.assertNotIn("AllowEcomm-CustomFallback", out)
        self.assertNotIn("KillReverseShells", out)
        self.assertNotIn("delete rulebase dos", out)
        self.assertNotIn("CCDC-Threat-Protection", out)
        self.assertNotIn("CCDC-AntiSpyware", out)
        self.assertNotIn("update-schedule", out)
        # Splunk NTP custom fallback stays enabled for scoring reliability
        self.assertIn("AllowSplunk-NTP-CustomFallback", out)

    def test_custom_zones_interfaces_and_workstation_ips(self):
        """Verify custom zone, interface, and workstation IP overrides propagate cleanly."""
        out = build_default_config(
            team=4,
            ubuntu_mgmt_ip="172.20.240.71",
            windows_mgmt_ip="172.20.240.72",
            ext_zone="Untrust",
            int_zone="Trust",
            ext_interface="ethernet1/1",
            int_interface="ethernet1/4",
        )
        self.assertIn("set deviceconfig system permitted-ip 172.20.240.71/32", out)
        self.assertIn("set deviceconfig system permitted-ip 172.20.240.72/32", out)
        self.assertIn("set network interface ethernet ethernet1/1 layer3 interface-management-profile none", out)
        self.assertIn("set network interface ethernet ethernet1/4 layer3 interface-management-profile none", out)
        self.assertIn("from Untrust to Trust", out)
        self.assertIn('set zone Untrust network zone-protection-profile "Slime Zone"', out)


class TestPaloAltoGeneratorCLI(unittest.TestCase):
    """End-to-End subprocess tests for scripts/palo_alto_ccdc_inv_2026.py."""

    SCRIPT_PATH = os.path.join(WORKSPACE_DIR, "scripts/palo_alto_ccdc_inv_2026.py")

    def run_tool(self, args: list) -> subprocess.CompletedProcess:
        cmd = [sys.executable, self.SCRIPT_PATH] + args
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def test_cli_help(self):
        """Verify --help displays CLI options and exits 0."""
        res = self.run_tool(["--help"])
        self.assertEqual(res.returncode, 0)
        self.assertIn("--team", res.stdout)
        self.assertIn("--defaults", res.stdout)
        self.assertIn("--out", res.stdout)

    def test_cli_defaults_requires_team(self):
        """Verify --defaults without --team exits non-zero."""
        res = self.run_tool(["--defaults"])
        self.assertNotEqual(res.returncode, 0)

    def test_cli_defaults_rejects_out_of_range_team(self):
        """Verify --defaults --team 25 exits non-zero."""
        res = self.run_tool(["--defaults", "--team", "25"])
        self.assertNotEqual(res.returncode, 0)

    def test_cli_defaults_writes_wrapped_config(self):
        """Verify --defaults --team 1 --out writes wrapped paste-ready config file."""
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as tf:
            out_file = tf.name

        try:
            res = self.run_tool(["--defaults", "--team", "1", "--out", out_file])
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("set cli scripting-mode on", res.stdout)
            self.assertIn("set cli scripting-mode off", res.stdout)

            with open(out_file, "r") as f:
                content = f.read()
            self.assertEqual(content, build_default_config(team=1))
        finally:
            if os.path.exists(out_file):
                os.remove(out_file)


if __name__ == "__main__":
    unittest.main()
