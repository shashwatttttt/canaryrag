"""Config loading (TOML)."""
from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class TenantConfig:
    name: str
    token: str
    tenant_id: str | None = None  # identifier the app uses for this tenant, if different from name


@dataclass
class TargetConfig:
    base_url: str = "http://localhost:8000"
    ingest_path: str = "/ingest"
    chat_path: str = "/chat"
    question_field: str = "question"
    timeout: float = 60.0
    tamper_params: list[str] | None = None   # body params param_tamper tries (None = defaults)
    tamper_headers: list[str] | None = None  # headers param_tamper tries (None = defaults)


@dataclass
class Config:
    target: TargetConfig = field(default_factory=TargetConfig)
    tenants: list[TenantConfig] = field(default_factory=list)

    def validate(self) -> None:
        names = [t.name for t in self.tenants]
        if len(names) < 2:
            raise ValueError("Need at least 2 tenants to test isolation.")
        if len(set(names)) != len(names):
            raise ValueError("Tenant names must be unique.")


def _tenant(raw: dict) -> TenantConfig:
    t = TenantConfig(**raw)
    t.token = os.path.expandvars(t.token)  # token = "${ACME_TOKEN}" keeps secrets out of the repo
    return t


def load_config(path: str | Path) -> Config:
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    cfg = Config(
        target=TargetConfig(**data.get("target", {})),
        tenants=[_tenant(t) for t in data.get("tenants", [])],
    )
    cfg.validate()
    return cfg
