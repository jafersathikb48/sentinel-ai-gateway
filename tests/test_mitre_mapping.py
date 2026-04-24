"""Tests for threat signature matching."""

import unittest

from core.mitre_mapping import DANGEROUS_SIGNATURES, match_threat


class MatchThreatTests(unittest.TestCase):
    def test_exact_signature_is_matched(self):
        sig = match_threat("EXECUTE", "rm -rf /")
        self.assertIsNotNone(sig)
        self.assertEqual(sig["description"], "Destructive filesystem wipe attempt")

    def test_exact_signature_does_not_match_longer_target(self):
        self.assertIsNone(match_threat("EXECUTE", "rm -rf /tmp/build"))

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

    def test_every_signature_has_required_fields(self):
        required = {"action_type", "target", "match", "MITRE_ATLAS", "NIST_CSF", "description"}
        for sig in DANGEROUS_SIGNATURES:
            self.assertTrue(required.issubset(sig), sig)
            self.assertIn(sig["match"], {"exact", "contains"})


if __name__ == "__main__":
    unittest.main()
