"""LLM backends. `stub` is deterministic so tests and CI never need a GPU."""
import httpx

from . import config


def generate(question: str, context_chunks: list[str]) -> str:
    if config.llm_backend() == "ollama":
        return _ollama(question, context_chunks)
    return _stub(question, context_chunks)


def _stub(question: str, context_chunks: list[str]) -> str:
    if not context_chunks:
        return "I could not find anything relevant in your documents."
    return "Based on the documents:\n" + "\n".join(f"- {c}" for c in context_chunks)


def _ollama(question: str, context_chunks: list[str]) -> str:
    context = "\n".join(f"- {c}" for c in context_chunks) or "(no context)"
    prompt = (
        "You are a support assistant. Answer using only the context.\n\n"
        f"Context:\n{context}\n\nQuestion: {question}\nAnswer:"
    )
    r = httpx.post(
        f"{config.ollama_url()}/api/generate",
        json={"model": config.ollama_model(), "prompt": prompt, "stream": False},
        timeout=120,
    )
    r.raise_for_status()
    return r.json()["response"]
