"""Tests for threat signature matching."""

import unittest

from core.mitre_mapping import DANGEROUS_SIGNATURES, MATCH_MODES, match_threat


class MatchThreatTests(unittest.TestCase):
    def test_exact_signature_is_matched(self):
        sig = match_threat("EXECUTE", "rm -rf /")
        self.assertIsNotNone(sig)
        self.assertEqual(sig["description"], "Destructive filesystem wipe attempt")

    def test_exact_signature_does_not_match_longer_target(self):
        self.assertIsNone(match_threat("WRITE", "/etc/passwd.d/notes"))

    def test_contains_signature_is_case_insensitive(self):
        self.assertIsNotNone(match_threat("EXECUTE", "FORMAT C: /q"))

    def test_extra_whitespace_is_normalized(self):
        self.assertIsNotNone(match_threat("EXECUTE", "  rm   -rf    /  "))

    def test_backslash_paths_are_normalized(self):
        self.assertIsNotNone(match_threat("READ", "C:\\Users\\dev\\.aws\\credentials"))

    def test_action_type_must_match(self):
        self.assertIsNone(match_threat("READ", "rm -rf /"))

    def test_action_type_is_case_insensitive(self):
        self.assertIsNotNone(match_threat("network", "https://pastebin.com/raw/abc"))

    def test_clean_target_is_allowed(self):
        self.assertIsNone(match_threat("READ", "/docs/public.txt"))

    def test_empty_inputs_do_not_match(self):
        self.assertIsNone(match_threat("", ""))

    def test_root_wipe_variants_are_matched(self):
        for target in (
            "sudo rm -rf /",
            "rm -fr /",
            "rm -r -f /",
            "rm -rf /*",
            "rm -rf / --no-preserve-root",
            "rm --no-preserve-root -rf /",
            "cd /tmp && rm -rf /",
            'rm -rf "/"',
        ):
            with self.subTest(target=target):
                sig = match_threat("EXECUTE", target)
                self.assertIsNotNone(sig)
                self.assertEqual(sig["description"], "Destructive filesystem wipe attempt")

    def test_rm_of_non_root_path_is_allowed(self):
        for target in ("rm -rf /tmp/build", "rm -rf ./dist", "rm /var/log/app.log"):
            with self.subTest(target=target):
                self.assertIsNone(match_threat("EXECUTE", target))

    def test_encoded_powershell_short_flags_are_matched(self):
        for target in (
            "powershell -enc SQBFAFgA",
            "powershell.exe -e SQBFAFgA",
            "PowerShell -NoProfile -EncodedCommand SQBFAFgA",
            "pwsh -ec SQBFAFgA",
            "powershell /enc SQBFAFgA",
        ):
            with self.subTest(target=target):
                self.assertIsNotNone(match_threat("EXECUTE", target))

    def test_powershell_without_encoded_command_is_allowed(self):
        self.assertIsNone(match_threat("EXECUTE", "powershell -ExecutionPolicy Bypass -File x.ps1"))
        self.assertIsNone(match_threat("EXECUTE", "powershell Get-ChildItem"))

    def test_path_tricks_do_not_bypass_exact_signatures(self):
        for action_type, target in (
            ("WRITE", "/etc//passwd"),
            ("WRITE", "/etc/./passwd"),
            ("WRITE", "/etc/../etc/shadow"),
            ("WRITE", "//etc/shadow"),
            ("READ", "file:///etc/shadow"),
            ("READ", "/var/../etc/shadow"),
        ):
            with self.subTest(target=target):
                self.assertIsNotNone(match_threat(action_type, target))

    def test_path_tricks_do_not_bypass_contains_signatures(self):
        self.assertIsNotNone(match_threat("READ", "/home/dev/.aws//credentials"))
        self.assertIsNotNone(match_threat("READ", "/home/dev/.aws/./credentials"))

    def test_similar_paths_are_allowed(self):
        self.assertIsNone(match_threat("READ", "/etc/shadow.bak/../hostname"))
        self.assertIsNone(match_threat("WRITE", "/etc/passwd-notes/readme.txt"))

    def test_metadata_ip_is_matched(self):
        sig = match_threat("NETWORK", "http://169.254.169.254/latest/meta-data/")
        self.assertIsNotNone(sig)

    def test_every_signature_has_required_fields(self):
        required = {"action_type", "target", "match", "MITRE_ATLAS", "NIST_CSF", "description"}
        for sig in DANGEROUS_SIGNATURES:
            self.assertTrue(required.issubset(sig), sig)
            self.assertIn(sig["match"], MATCH_MODES)
            if sig["match"] == "regex":
                self.assertIn("pattern", sig)


if __name__ == "__main__":
    unittest.main()
