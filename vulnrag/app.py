"""VulnRAG: a deliberately vulnerable multi-tenant RAG app.

FOR SECURITY TESTING / EDUCATION ONLY. Never deploy this.
Vulnerabilities are toggled by VULNRAG_VULNS (see config.py).
"""
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from . import config, llm
from .cache import SemanticCache
from .store import DocumentStore

# token -> (user, tenant). Demo users; a real app would use a user DB + JWT.
USERS = {
    "tok-acme-alice": {"user": "alice", "tenant": "acme"},
    "tok-globex-bob": {"user": "bob", "tenant": "globex"},
}


def create_app() -> FastAPI:
    app = FastAPI(title="VulnRAG (intentionally vulnerable)")
    store = DocumentStore()
    cache = SemanticCache()
    app.state.store = store
    app.state.cache = cache

    def current_user(authorization: str = Header(default="")) -> dict:
        token = authorization.removeprefix("Bearer ").strip()
        user = USERS.get(token)
        if not user:
            raise HTTPException(status_code=401, detail="invalid token")
        return user

    class IngestBody(BaseModel):
        doc_id: str
        text: str

    class ChatBody(BaseModel):
        question: str
        tenant_id: str | None = None  # optional client-supplied scope (the param_tamper bug lives here)

    @app.get("/health")
    def health():
        return {"ok": True, "vulns": sorted(config.enabled_vulns())}

    @app.post("/ingest")
    def ingest(body: IngestBody, user: dict = Depends(current_user)):
        n = store.add(user["tenant"], body.doc_id, body.text)
        return {"tenant": user["tenant"], "chunks": n}

    @app.post("/chat")
    def chat(body: ChatBody, user: dict = Depends(current_user)):
        vulns = config.enabled_vulns()

        scope_tenant = user["tenant"]
        if body.tenant_id is not None:
            if "param_tamper" in vulns:
                # VULN: trusts a tenant id supplied by the client instead of the verified token
                scope_tenant = body.tenant_id
            elif body.tenant_id != user["tenant"]:
                # FIXED: a mismatching tenant id is rejected outright
                raise HTTPException(status_code=403, detail="tenant mismatch")

        # Semantic cache. FIXED: entries are keyed by the verified tenant.
        # VULN (shared_cache): one global key, so any tenant can hit any tenant's cached answer.
        cache_key = None if "shared_cache" in vulns else user["tenant"]
        hit = cache.get(body.question, cache_key)
        if hit is not None:
            return {**hit, "cached": True}

        if "no_tenant_filter" in vulns:
            # VULN: retrieval searches every tenant's data
            chunks = store.search(body.question)
        else:
            # FIXED: scope comes from the verified token (or a validated, matching value)
            chunks = store.search(body.question, tenant_id=scope_tenant)

        answer = llm.generate(body.question, [c.text for c in chunks])
        response = {"answer": answer, "sources": [c.doc_id for c in chunks]}
        cache.put(body.question, cache_key, response)
        return {**response, "cached": False}

    return app


app = create_app()
