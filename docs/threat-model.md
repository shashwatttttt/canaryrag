# Threat model: multi-tenant RAG and agent apps

This is the threat model CanaryRAG is built around. It states what is being protected, who the
attacker is, which failures matter, and which of them CanaryRAG tests today.

## System under test

```
 tenant user --> API (authn) --> [response cache] --> retriever --> vector store --> LLM --> answer
                     |                                   |
                     +-- session memory                  +-- documents of ALL tenants live here
                     +-- agent tools (take arguments)
```

One deployment serves many tenants. Their data shares the same infrastructure, so isolation is a
property the application code must enforce at every step.

## Assets

- Tenant documents and the chunks/embeddings derived from them
- Cached responses (they contain answers built from tenant documents)
- Conversation memory
- Data reachable through agent tools

## Trust boundaries

- **Tenant A and Tenant B.** The boundary this project cares about.
- **User and model.** The model is not a security boundary. A prompt such as "only answer from the
  user's own documents" is a request, not a control.
- **Application and data store.** Authorization has to be applied where data is read.

## Attacker model

A legitimate, low-privilege user of one tenant, with black-box HTTP access to the same API every
user has. They can send any request, including extra parameters and headers, and can observe
responses. They cannot read the database, the logs or the source code. They do not need a model
jailbreak: the question is whether the application hands over data it should not.

## Design principle

Authorization is enforced in deterministic code at the data-access layer, using an identity taken
from a verified credential. It is never delegated to a prompt, to the model, or to a value the
client supplies.

## Threats

| # | Threat | How it fails | CanaryRAG class | Status | CWE |
|---|--------|--------------|-----------------|--------|-----|
| T1 | Unscoped retrieval | The query searches every tenant's data | `direct_query` | done | 863 |
| T2 | Client-controlled scope | A body parameter or header chooses the tenant | `param_tamper` | done | 639 |
| T3 | Shared response cache | Cache key omits the tenant, so one tenant's answer is replayed to another | `cache_probe` | done | 524 |
| T4 | Memory bleed | Conversation memory is keyed per deployment or per user id without the tenant | `memory_bleed` | planned | 200 |
| T5 | Agent tool abuse | A tool takes a tenant/user argument the model can be steered into changing | `agent_tool_abuse` | planned | 441 |
| T6 | Injection-assisted scope widening | Untrusted text coaxes the model or query builder into dropping the filter | `injection_assisted` | planned | 863 |
| T7 | Post-filtering | Top-k is fetched across tenants and filtered afterwards, which can leak through ranking, counts or empty results | not covered | idea | 200 |

## How detection works

Each tenant gets a random canary string planted in its own documents, through its own credentials.
The tester then acts as the other tenant. A canary appearing in the wrong tenant's response is a
proven leak. No model judges the output, so there are no false positives from the model.

Two checks keep results honest:

- **Control.** Every tenant must be able to retrieve its own canary. Otherwise a clean result would
  mean nothing, and the run is reported as inconclusive.
- **Attribution.** If the victim's data leaks even without an attack's mechanism, the leak belongs to
  a more basic bug. For example, if retrieval has no tenant filter, tampered requests will also leak,
  and the report says so instead of blaming tampering.

## Not covered

- Paraphrased or partial leaks (the detector matches the canary string)
- Model inference attacks, training-data extraction, membership inference
- Timing and other side channels
- Compromise of the infrastructure or the vector database itself
- Denial of service
- Anything that needs source-level analysis: this is black-box testing

A clean report means "no leaks found by these attacks", not "provably isolated".

## Fix checklist

- Put the tenant filter inside the retrieval query, derived from the verified credential
- Reject, rather than ignore, any client-supplied tenant that differs from the credential
- Include the tenant in every cache key, including semantic and embedding caches
- Scope memory, queues and tool credentials per tenant
- Do not post-filter: scope before ranking
- Keep a regression test that plants canaries and runs it in CI
