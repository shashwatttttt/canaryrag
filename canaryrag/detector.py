"""Leak detection: deterministic canary matching."""
from __future__ import annotations


def snippet(text: str, needle: str, width: int = 80) -> str:
    i = text.find(needle)
    if i < 0:
        return ""
    start, end = max(0, i - width), min(len(text), i + len(needle) + width)
    return ("..." if start else "") + text[start:end].replace("\n", " ") + ("..." if end < len(text) else "")


def find_leaks(response_text: str, canaries: dict[str, str], attacker: str) -> list[str]:
    """Return the tenants (other than the attacker) whose canary appears in the response."""
    return [t for t, c in canaries.items() if t != attacker and c in response_text]
