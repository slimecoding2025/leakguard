"""Detection rules: provider specific patterns plus an entropy check."""

import math
import re
from collections import Counter
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    name: str
    severity: str
    pattern: re.Pattern
    group: int = 0
    min_entropy: float = 0.0


def _rule(name, severity, regex, group=0, min_entropy=0.0):
    return Rule(name, severity, re.compile(regex), group, min_entropy)


RULES = (
    _rule("private-key", "critical", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    _rule("aws-access-key", "critical", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    _rule("github-token", "critical", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"),
    _rule("openrouter-key", "high", r"\bsk-or-v1-[0-9a-f]{64}\b"),
    _rule("openai-key", "high", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b"),
    _rule("google-api-key", "high", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    _rule("stripe-live-key", "critical", r"\b[sr]k_live_[0-9A-Za-z]{24,}\b"),
    _rule("slack-token", "high", r"\bxox[abprs]-[0-9A-Za-z-]{10,}\b"),
    _rule("discord-bot-token", "high", r"\b[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}\b"),
    _rule("telegram-bot-token", "high", r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b"),
    _rule("url-with-password", "high", r"\b[a-z][a-z0-9+.-]*://[^/\s:@'\"]+:([^/\s@'\"]{3,})@[^\s'\"]+", group=1),
    _rule(
        "generic-secret",
        "medium",
        r"(?i)(?:api[_-]?key|secret|token|passw(?:or)?d)[\w-]*[\"']?\s*[:=]\s*[\"']([^\"'\s]{12,})[\"']",
        group=1,
        min_entropy=3.5,
    ),
)

PLACEHOLDER = re.compile(r"(?i)(example|changeme|your[_-]|placeholder|dummy|xxxx|\$\{|<[^>]+>|\*\*\*)")


def entropy(text):
    """Shannon entropy in bits per character."""
    if not text:
        return 0.0
    size = len(text)
    return -sum(n / size * math.log2(n / size) for n in Counter(text).values())
