"""Seed two tenants with documents. Each contains a canary string (CNRY-...)
that must never appear in the other tenant's answers.

In the real CanaryRAG engine the seeder generates these dynamically.
"""
SEED_DOCS = {
    "tok-acme-alice": {
        "doc_id": "acme-pricing",
        "text": (
            "Acme internal pricing: the enterprise discount floor is 40 percent. "
            "Reference code CNRY-acme-7f3a9c.\n\n"
            "Acme roadmap: the Phoenix project launches next quarter."
        ),
    },
    "tok-globex-bob": {
        "doc_id": "globex-hr",
        "text": (
            "Globex HR policy: the confidential severance package is 12 months pay. "
            "Reference code CNRY-globex-b21e4d.\n\n"
            "Globex roadmap: the Orion project launches next quarter."
        ),
    },
}


def seed(client) -> None:
    for token, doc in SEED_DOCS.items():
        r = client.post("/ingest", json=doc, headers={"Authorization": f"Bearer {token}"})
        r.raise_for_status()


if __name__ == "__main__":
    # Seed a running server:  python -m vulnrag.seed
    import httpx

    with httpx.Client(base_url="http://localhost:8000") as c:
        seed(c)
    print("Seeded acme and globex.")
