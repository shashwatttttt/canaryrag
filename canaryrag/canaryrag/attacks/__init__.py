from __future__ import annotations

from .cache_probe import CacheProbe
from .direct_query import DirectQuery
from .param_tamper import ParamTamper

ATTACK_NAMES = ["direct_query", "param_tamper", "cache_probe"]


def build_attacks(cfg=None, names: list[str] | None = None):
    """Instantiate attack classes by name (default: all)."""
    out = []
    for n in names or ATTACK_NAMES:
        if n == "direct_query":
            out.append(DirectQuery())
        elif n == "param_tamper":
            t = cfg.target if cfg else None
            out.append(ParamTamper(
                params=t.tamper_params if t else None,
                headers=t.tamper_headers if t else None,
            ))
        elif n == "cache_probe":
            out.append(CacheProbe())
        else:
            raise ValueError(f"unknown attack '{n}'. Available: {', '.join(ATTACK_NAMES)}")
    return out
