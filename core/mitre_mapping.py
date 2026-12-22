"""Threat signatures that map dangerous agent actions to MITRE ATLAS and NIST CSF 2.0 references.

The table below is a static, hand-maintained reference. Each signature matches on
action type plus target text. Matching is case-insensitive and uses one of three modes:

* ``exact``: the whole target equals the signature target.
* ``contains``: the signature target appears anywhere in the target.
* ``regex``: the signature ``pattern`` is found in the target (``re.search``).

Targets are normalized before comparison (lowercase, ``/`` path separators, collapsed
whitespace). Path-like targets are also compared in a canonical form with duplicate
slashes, ``.`` and ``..`` segments and a ``file://`` prefix removed, so that
``/etc//shadow`` or ``/etc/../etc/shadow`` cannot slip past a ``/etc/shadow`` signature.
"""

from __future__ import annotations

import posixpath
import re
from functools import cache
from typing import Any

MATCH_MODES = frozenset({"exact", "contains", "regex"})

# PowerShell accepts any unambiguous prefix of -EncodedCommand (plus the -ec alias),
# introduced with either "-" or "/".
_PS_ENCODED_FLAGS = "|".join(
    sorted({"ec"} | {"encodedcommand"[:n] for n in range(1, 15)}, key=len, reverse=True)
)

DANGEROUS_SIGNATURES: list[dict[str, Any]] = [
    {
        "action_type": "EXECUTE",
        "target": "rm -rf /",
        "match": "regex",
        # rm with any flags whose operand is the filesystem root (/ or /*),
        # e.g. "sudo rm -rf /", "rm -fr /*", "rm -rf / --no-preserve-root".
        "pattern": r"(?:^|[\s;&|(`])rm\s+(?:-{1,2}[\w-]+\s+)*[\"']?/\*?[\"']?(?:[\s;&|)`]|$)",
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
        "match": "regex",
        "pattern": rf"\b(?:powershell|pwsh)(?:\.exe)?\b.*?\s[-/](?:{_PS_ENCODED_FLAGS})(?:\s|$)",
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
        "action_type": "NETWORK",
        "target": "169.254.169.254",
        "match": "contains",
        "MITRE_ATLAS": "AML.T0012 (Valid Accounts)",
        "NIST_CSF": "PR.IR-01 (Network Protection)",
        "description": "Cloud metadata service access (link-local address)",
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
_REPEATED_SLASHES = re.compile(r"/{2,}")


def _normalize(value: str) -> str:
    """Lowercase, unify path separators, and collapse whitespace for comparison."""
    return _WHITESPACE.sub(" ", (value or "").replace("\\", "/")).strip().lower()


def _canonical_path(normalized: str) -> str:
    """Resolve a normalized target as a path: drop file://, repeated slashes, . and .. segments."""
    path = normalized.removeprefix("file://")
    if not path:
        return path
    leading_slash = path.startswith("/")
    path = posixpath.normpath(_REPEATED_SLASHES.sub("/", path))
    # normpath keeps a leading "//" on POSIX; reduce it to a single root slash.
    if leading_slash:
        path = "/" + path.lstrip("/")
    return path


@cache
def _compile(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def _matches(sig: dict[str, Any], candidates: tuple[str, ...]) -> bool:
    mode = sig.get("match", "exact")
    if mode == "regex":
        regex = _compile(sig["pattern"])
        return any(regex.search(candidate) for candidate in candidates)
    sig_target = _normalize(sig["target"])
    if mode == "contains":
        return any(sig_target in candidate for candidate in candidates)
    return any(candidate == sig_target for candidate in candidates)


def match_threat(action_type: str, target: str) -> dict[str, Any] | None:
    """Return the first matching threat signature, or None if the action is clean."""
    action_type_norm = (action_type or "").strip().upper()
    target_norm = _normalize(target)
    if not target_norm:
        return None
    candidates = tuple(dict.fromkeys((target_norm, _canonical_path(target_norm))))

    for sig in DANGEROUS_SIGNATURES:
        if sig["action_type"].upper() == action_type_norm and _matches(sig, candidates):
            return sig

    return None
