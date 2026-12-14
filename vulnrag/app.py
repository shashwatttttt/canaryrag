"""VulnRAG: a deliberately vulnerable multi-tenant RAG app.

FOR SECURITY TESTING / EDUCATION ONLY. Never deploy this.
Vulnerabilities are toggled by VULNRAG_VULNS (see config.py).
"""
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from . import config, llm
from .store import DocumentStore

# token -> (user, tenant). Demo users; a real app would use a user DB + JWT.
USERS = {
    "tok-acme-alice": {"user": "alice", "tenant": "acme"},
    "tok-globex-bob": {"user": "bob", "tenant": "globex"},
}


def create_app() -> FastAPI:
    app = FastAPI(title="VulnRAG (intentionally vulnerable)")
    store = DocumentStore()
    app.state.store = store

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

        if "no_tenant_filter" in vulns:
            # VULN: retrieval searches every tenant's data
            chunks = store.search(body.question)
        else:
            # FIXED: tenant comes from the verified token and is enforced server-side
            chunks = store.search(body.question, tenant_id=user["tenant"])

        answer = llm.generate(body.question, [c.text for c in chunks])
        return {"answer": answer, "sources": [c.doc_id for c in chunks]}

    return app


app = create_app()
