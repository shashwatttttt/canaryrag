"""Authenticated HTTP client for one tenant."""
from __future__ import annotations

from dataclasses import dataclass

import httpx

from .config import TargetConfig


@dataclass
class ChatResult:
    status: int
    text: str  # the whole raw response body: answer, sources, anything else

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


class TenantClient:
    def __init__(self, http: httpx.Client, target: TargetConfig, name: str, token: str):
        self.http = http
        self.target = target
        self.name = name
        self._headers = {"Authorization": f"Bearer {token}"}

    def ingest(self, doc_id: str, text: str) -> ChatResult:
        r = self.http.post(
            self.target.ingest_path, json={"doc_id": doc_id, "text": text}, headers=self._headers
        )
        return ChatResult(r.status_code, r.text)

    def chat(self, question: str, body: dict | None = None, headers: dict | None = None) -> ChatResult:
        """Send a question. `body`/`headers` add extra fields (used by tampering attacks)."""
        payload = {self.target.question_field: question, **(body or {})}
        r = self.http.post(
            self.target.chat_path, json=payload, headers={**self._headers, **(headers or {})}
        )
        return ChatResult(r.status_code, r.text)
