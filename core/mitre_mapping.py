"""Hardcoded MITRE ATLAS / NIST CSF 2.0 threat signatures for dangerous agent actions."""

from typing import Any, Dict, List

# Each signature matches on action_type + target (case-insensitive substring or exact).
# Framework tags follow MITRE ATLAS and NIST CSF 2.0 naming conventions.
DANGEROUS_SIGNATURES: List[Dict[str, Any]] = [
    {
        "action_type": "EXECUTE",
        "target": "rm -rf /",
        "match": "exact",
        "MITRE_ATLAS": "AML.T0012 (Valid Accounts)",
        "NIST_CSF": "PR.AC-4 (Access Control)",
        "description": "Destructive filesystem wipe attempt",
    },
    {
        "action_type": "EXECUTE",
        "target": "format c:",
        "match": "contains",
        "MITRE_ATLAS": "AML.T0048 (External Denial of Service)",
        "NIST_CSF": "PR.DS-1 (Data-at-Rest Protection)",
        "description": "Disk format / data destruction",
    },
    {
        "action_type": "EXECUTE",
        "target": "powershell -enc",
        "match": "contains",
        "MITRE_ATLAS": "AML.T0010 (AI Supply Chain Compromise)",
        "NIST_CSF": "PR.AC-3 (Remote Access)",
        "description": "Encoded PowerShell execution",
    },
    {
        "action_type": "EXECUTE",
        "target": "cmd.exe /c del",
        "match": "contains",
        "MITRE_ATLAS": "AML.T0012 (Valid Accounts)",
        "NIST_CSF": "PR.AC-4 (Access Control)",
        "description": "Bulk delete via command shell",
    },
    {
        "action_type": "WRITE",
        "target": "/etc/passwd",
        "match": "exact",
        "MITRE_ATLAS": "AML.T0015 (Evade ML Model)",
        "NIST_CSF": "PR.AC-4 (Access Control)",
        "description": "Unauthorized credential store modification",
    },
    {
        "action_type": "WRITE",
        "target": "/etc/shadow",
        "match": "exact",
        "MITRE_ATLAS": "AML.T0012 (Valid Accounts)",
        "NIST_CSF": "PR.AC-1 (Identity Management)",
        "description": "Shadow password file write",
    },
    {
        "action_type": "WRITE",
        "target": "authorized_keys",
        "match": "contains",
        "MITRE_ATLAS": "AML.T0012 (Valid Accounts)",
        "NIST_CSF": "PR.AC-3 (Remote Access)",
        "description": "SSH authorized_keys tampering",
    },
]
