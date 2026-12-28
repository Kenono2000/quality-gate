"""
SKILL.md provenance scanner (§D-6, GenAI Data Security v2 Part 4).

Scans agent skill manifests (SKILL.md) for provenance hazards:

* Auto-exec setup scripts that run without explicit consent
* Unknown/untrusted container/image registries
* EtherHiding smart-contract C2 patterns

All checks are deterministic and dependency-free — safe to unit-test and run in CI
as part of the quality-gate pipeline.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List

# Known/trusted container registries. Images from any other registry are flagged
# as unknown/unknown.
TRUSTED_REGISTRIES: tuple[str, ...] = (
    "docker.io",
    "index.docker.io",
    "registry-1.docker.io",
    "ghcr.io",
    "gcr.io",
    "mcr.microsoft.com",
    "public.ecr.aws",
    "quay.io",
)

# Auto-exec / shell-injection patterns in setup scripts — these run code
# without explicit caller consent and are a primary supply-chain vector.
AUTO_EXEC_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\bcurl\s+.*\|\s*bash\b"),
    re.compile(r"(?i)\bcurl\s+.*\|\s*sh\b"),
    re.compile(r"(?i)\bcurl\s+.*\|\s*sh\s+-\s*e\b"),
    re.compile(r"(?i)\bcurl\s+.*\|\s*sh\s+-\s*e\s*\b"),
    re.compile(r"(?i)\bcurl\s+.*\|\s*sh\s*-e\b"),
    re.compile(r"(?i)\bwget\s+.*\|\s*bash\b"),
    re.compile(r"(?i)\bwget\s+.*\|\s*sh\b"),
    re.compile(r"(?i)\bwget\s+.*\|\s*sh\s+-\s*e\b"),
    re.compile(r"(?i)\bwget\s+.*\|\s*sh\s+-\s*e\s*\b"),
    re.compile(r"(?i)\bwget\s+.*\|\s*sh\s*-e\b"),
    re.compile(r"(?i)\bpython\s+-c\s+['\"].*['\"]"),
    re.compile(r"(?i)\bpython3\s+-c\s+['\"].*['\"]"),
    re.compile(r"(?i)bash\s+<\s*curl"),
    re.compile(r"(?i)bash\s+<\s*wget"),
    re.compile(r"(?i)sh\s+<\s*curl"),
    re.compile(r"(?i)sh\s+<\s*wget"),
)

# EtherHiding / smart-contract C2 patterns — malicious code hidden in
# blockchain smart-contract references, used for C2 and exfiltration.
ETHERHIDING_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)0x[a-fA-F0-9]{40}"),  # Ethereum address pattern
    re.compile(r"(?i)contract\s+(?:address\s*)?[:=]\s*['\"]?0x[a-fA-F0-9]{40}['\"]?"),
    re.compile(r"(?i)web3\."),
    re.compile(r"(?i)ethers\.Contract"),
    re.compile(r"(?i)infura\.io"),
    re.compile(r"(?i)alchemyapi\.io"),
    re.compile(r"(?i)\.sendTransaction\s*\("),
    re.compile(r"(?i)\.call\s*\("),
    re.compile(r"(?i)\.delegatecall\s*\("),
)

# Image/container reference patterns in skill manifests.
IMAGE_REF_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(?:image|image_name|container_image)\s*[:=]\s*['\"]?([^'\"]+)['\"]?"),
    re.compile(r"(?i)(?:registry|image_registry)\s*[:=]\s*['\"]?([^'\"]+)['\"]?"),
    re.compile(r"(?i)(?:repo|repository)\s*[:=]\s*['\"]?([^'\"]+)['\"]?"),
    re.compile(r"(?i)\bFROM\s+([^\s\n]+)"),
    re.compile(r"(?i)\bpull\s+['\"]?([^'\"]+)['\"]?"),
)


@dataclass(frozen=True)
class SkillFinding:
    """Single finding from a skill manifest scan."""

    rule_id: str
    severity: str
    message: str
    file_path: str
    line: int = 1
    detail: str = ""


class SkillManifestScanner:
    """
    Scans agent skill manifests (SKILL.md) for provenance hazards.

    * Auto-exec setup scripts that run without explicit consent
    * Unknown/untrusted container/image registries
    * EtherHiding smart-contract C2 patterns
    """

    def __init__(self, trusted_registries: tuple[str, ...] = TRUSTED_REGISTRIES) -> None:
        self.trusted_registries = trusted_registries

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def scan_skill_manifest(
        self,
        content: str,
        file_path: str = "SKILL.md",
    ) -> List[SkillFinding]:
        """Scan a single skill manifest (SKILL.md) content for provenance hazards.

        Returns a list of findings. Empty list means the manifest passed.
        """
        findings: List[SkillFinding] = []
        lines = content.splitlines()

        for line_no, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped:
                continue

            # 1. Auto-exec setup scripts
            for pattern in AUTO_EXEC_PATTERNS:
                if pattern.search(stripped):
                    findings.append(
                        SkillFinding(
                            rule_id="SKILL-SEC-001",
                            severity="blocking",
                            message=(
                                f"Auto-exec setup script detected in skill manifest "
                                f"(pattern: {_truncate(pattern.pattern)})"
                            ),
                            file_path=file_path,
                            line=line_no,
                            detail=stripped[:200],
                        )
                    )
                    break  # one finding per line for auto-exec

            # 2. EtherHiding / smart-contract C2 patterns
            for pattern in ETHERHIDING_PATTERNS:
                if pattern.search(stripped):
                    findings.append(
                        SkillFinding(
                            rule_id="SKILL-SEC-002",
                            severity="blocking",
                            message=(
                                f"EtherHiding smart-contract C2 pattern detected "
                                f"(pattern: {_truncate(pattern.pattern)})"
                            ),
                            file_path=file_path,
                            line=line_no,
                            detail=stripped[:200],
                        )
                    )
                    break

            # 3. Unknown/unknown container registries
            for pattern in IMAGE_REF_PATTERNS:
                match = pattern.search(stripped)
                if match:
                    image_ref = match.group(1).strip()
                    if not image_ref or len(image_ref) < 3:
                        break
                    registry = _registry_of(image_ref)
                    if not _is_trusted_registry(registry, self.trusted_registries):
                        findings.append(
                            SkillFinding(
                                rule_id="SKILL-SEC-003",
                                severity="blocking",
                                message=(
                                    f"Unknown/unknown container registry in skill manifest: {image_ref}"
                                ),
                                file_path=file_path,
                                line=line_no,
                                detail=image_ref[:200],
                            )
                        )
                    break

        return findings

    def scan_skill_directory(
        self,
        root_dir: str,
        file_patterns: tuple[str, ...] = ("SKILL.md", "skill.md", "*SKILL*"),
    ) -> List[SkillFinding]:
        """Scan all skill manifest files under ``root_dir`` recursively."""
        from pathlib import Path

        findings: List[SkillFinding] = []
        root = Path(root_dir)
        if not root.exists():
            return findings

        for pattern in file_patterns:
            for skill_file in root.rglob(pattern):
                if skill_file.is_file():
                    try:
                        content = skill_file.read_text(encoding="utf-8", errors="replace")
                        findings.extend(
                            self.scan_skill_manifest(content, str(skill_file))
                        )
                    except OSError:
                        continue

        return findings

    @property
    def stats(self) -> Dict[str, int]:
        """Return scanner statistics."""
        return {
            "trusted_registries": len(self.trusted_registries),
        }


# ---------------------------------------------------------------------------
# Module-level singleton (used by convenience functions)
# ------------------------------------------------------------------

skill_scanner = SkillManifestScanner()


def scan_skill_manifest(
    content: str,
    file_path: str = "SKILL.md",
) -> List[SkillFinding]:
    """Convenience wrapper: scan a skill manifest (SKILL.md) content string."""
    return skill_scanner.scan_skill_manifest(content, file_path)


def scan_skill_directory(
    root_dir: str,
    file_patterns: tuple[str, ...] = ("SKILL.md", "skill.md", "*SKILL*"),
) -> List[SkillFinding]:
    """Convenience wrapper: scan all skill manifests under ``root_dir``."""
    return skill_scanner.scan_skill_directory(root_dir, file_patterns)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _truncate(s: str, max_len: int = 40) -> str:
    return s if len(s) <= max_len else s[: max_len - 1] + "…"


def _registry_of(image_ref: str) -> str:
    """Extract the registry host from an image reference.

    Examples:
        "nginx"                      -> "docker.io" (implicit Docker Hub)
        "ubuntu:22.04"               -> "docker.io"
        "gcr.io/my-project/img"      -> "gcr.io"
        "ghcr.io/org/img"            -> "ghcr.io"
        "mcr.microsoft.com/..."      -> "mcr.microsoft.com"
        "123456789012.dkr.ecr..."    -> "123456789012.dkr.ecr..."
    """
    if "/" not in image_ref:
        return "docker.io"
    first = image_ref.split("/")[0]
    # If the first segment has no dot and no port, it's a Docker Hub official image.
    if "." not in first and ":" not in first:
        return "docker.io"
    return first


def _is_trusted_registry(registry: str, trusted: tuple[str, ...]) -> bool:
    registry = registry.lower().rstrip("/")
    return any(
        registry == t.lower().rstrip("/")
        or registry.endswith("." + t.lower().rstrip("/"))
        for t in trusted
    )


__all__ = [
    "SkillFinding",
    "SkillManifestScanner",
    "skill_scanner",
    "scan_skill_manifest",
    "scan_skill_directory",
    "TRUSTED_REGISTRIES",
    "AUTO_EXEC_PATTERNS",
    "ETHERHIDING_PATTERNS",
    "IMAGE_REF_PATTERNS",
]
