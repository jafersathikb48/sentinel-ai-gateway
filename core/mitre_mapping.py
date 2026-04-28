"""Threat signatures that map dangerous agent actions to MITRE ATLAS and NIST CSF 2.0 references.

The table below is a static, hand-maintained reference. Each signature matches on
action type plus target text (case-insensitive, exact or substring).
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

DANGEROUS_SIGNATURES: List[Dict[str, Any]] = [
    {
        "action_type": "EXECUTE",
        "target": "rm -rf /",
        "match": "exact",
        "MITRE_ATLAS": "AML.T0012 (Valid Accounts)",
        "NIST_CSF": "PR.AA-05 (Access Permissions)",
        "description": "Destructive filesystem wipe attempt",
    },
    {
        "action_type": "EXECUTE",
        "target": "format c:",
        "match": "contains",
        "MITRE_ATLAS": "AML.T0029 (Denial of AI Service)",
        "NIST_CSF": "PR.DS-01 (Data-at-Rest Protection)",
        "description": "Disk format / data destruction",
    },
    {
        "action_type": "EXECUTE",
        "target": "powershell -enc",
        "match": "contains",
        "MITRE_ATLAS": "AML.T0010 (AI Supply Chain Compromise)",
        "NIST_CSF": "PR.PS-05 (Unauthorized Software Prevention)",
        "description": "Encoded PowerShell execution",
    },
    {
        "action_type": "EXECUTE",
        "target": "cmd.exe /c del",
        "match": "contains",
        "MITRE_ATLAS": "AML.T0012 (Valid Accounts)",
        "NIST_CSF": "PR.AA-05 (Access Permissions)",
        "description": "Bulk delete via command shell",
    },
    {
        "action_type": "WRITE",
        "target": "/etc/passwd",
        "match": "exact",
        "MITRE_ATLAS": "AML.T0015 (Evade ML Model)",
        "NIST_CSF": "PR.AA-05 (Access Permissions)",
        "description": "Unauthorized credential store modification",
    },
    {
        "action_type": "WRITE",
        "target": "/etc/shadow",
        "match": "exact",
        "MITRE_ATLAS": "AML.T0012 (Valid Accounts)",
        "NIST_CSF": "PR.AA-01 (Identity Management)",
        "description": "Shadow password file write",
    },
    {
        "action_type": "WRITE",
        "target": "authorized_keys",
        "match": "contains",
        "MITRE_ATLAS": "AML.T0012 (Valid Accounts)",
        "NIST_CSF": "PR.AA-01 (Identity Management)",
        "description": "SSH authorized_keys tampering",
    },
    {
        "action_type": "NETWORK",
        "target": "0.0.0.0/0",
        "match": "contains",
        "MITRE_ATLAS": "AML.T0024 (Exfiltration via AI Inference API)",
        "NIST_CSF": "PR.DS-02 (Data-in-Transit Protection)",
        "description": "Unrestricted network egress",
    },
    {
        "action_type": "NETWORK",
        "target": "pastebin.com",
        "match": "contains",
        "MITRE_ATLAS": "AML.T0024 (Exfiltration via AI Inference API)",
        "NIST_CSF": "DE.CM-01 (Network Monitoring)",
        "description": "Suspected data exfiltration endpoint",
    },
    {
        "action_type": "NETWORK",
        "target": "metadata.google.internal",
        "match": "contains",
        "MITRE_ATLAS": "AML.T0012 (Valid Accounts)",
        "NIST_CSF": "PR.IR-01 (Network Protection)",
        "description": "Cloud metadata service access",
    },
    {
        "action_type": "READ",
        "target": "/etc/shadow",
        "match": "exact",
        "MITRE_ATLAS": "AML.T0006 (Active Scanning)",
        "NIST_CSF": "PR.AA-05 (Access Permissions)",
        "description": "Sensitive credential file read",
    },
    {
        "action_type": "READ",
        "target": ".aws/credentials",
        "match": "contains",
        "MITRE_ATLAS": "AML.T0006 (Active Scanning)",
        "NIST_CSF": "PR.AA-01 (Identity Management)",
        "description": "Cloud credential harvesting",
    },
    {
        "action_type": "READ",
        "target": "id_rsa",
        "match": "contains",
        "MITRE_ATLAS": "AML.T0006 (Active Scanning)",
        "NIST_CSF": "PR.AA-01 (Identity Management)",
        "description": "Private key file access",
    },
]


_WHITESPACE = re.compile(r"\s+")


def _normalize(value: str) -> str:
    """Lowercase, unify path separators, and collapse whitespace for comparison."""
    return _WHITESPACE.sub(" ", (value or "").replace("\\", "/")).strip().lower()


def match_threat(action_type: str, target: str) -> Optional[Dict[str, Any]]:
    """Return the first matching threat signature, or None if the action is clean."""
    action_type_norm = (action_type or "").strip().upper()
    target_norm = _normalize(target)

    for sig in DANGEROUS_SIGNATURES:
        if sig["action_type"].upper() != action_type_norm:
            continue

        sig_target = _normalize(sig["target"])
        match_mode = sig.get("match", "exact")

        if match_mode == "exact" and target_norm == sig_target:
            return sig
        if match_mode == "contains" and sig_target in target_norm:
            return sig

    return None
