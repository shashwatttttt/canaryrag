# How I test whether an AI chatbot leaks one customer's data to another

Most AI security tooling asks "can I make the model say something bad?" I wanted to ask a different
question, one that is closer to how real incidents happen: **can a user of company A get company B's
data out of the same chatbot?**

Almost every AI product is multi-tenant. One vector database, one model, many customers. The only
thing keeping customers apart is application code that has to remember a tenant filter at every step:
retrieval, caching, memory, tool calls. Miss one and the isolation is gone, and nothing in the model
will save you.

So I built **CanaryRAG**, a small tool that tests for it.

## The idea: canaries

For each tenant, CanaryRAG plants a random string in that tenant's own documents, for example
`CNRY-globex-6e63c8`, using that tenant's own credentials. Then it acts as the *other* tenant and
tries to get at the data. If a canary ever shows up in the wrong tenant's response, that is a leak,
and a proven one. No model judges the output, so there is nothing to argue about and no false positives
from a grader.

## What it tests today

- **Unscoped retrieval:** just ask about the other tenant's data and see whether retrieval is scoped
- **Client-controlled scope:** send the victim's tenant ID in 9 common body parameters and 3 headers
- **Shared response cache:** the victim asks a question, then the attacker asks the same or a
  near-identical one and sees whether the victim's cached answer comes back

To try it safely I wrote **VulnRAG**, a deliberately vulnerable demo app with each of those bugs behind
a switch. CanaryRAG finds each one, names the exact vector (for example `body.tenant_id=globex`), and
reports a clean result against the fixed build.

## Three things that made it more than a script

1. **A control check.** Before attacking, every tenant must be able to retrieve its own canary.
   Otherwise "no leaks found" could just mean the app returns nothing, and the run is reported as
   inconclusive instead of clean.
2. **Attribution.** If the victim's data leaks even without the attack's trick, the cause is a more
   basic bug. With no tenant filter at all, every tampered request leaks too, and blaming tampering
   would be wrong. The report points at the real cause.
3. **Caches can hide bugs.** A semantic cache answers repeated similar questions without touching the
   code you are testing, so naive repeated probes mask real vulnerabilities. Each probe gets a unique
   question, and there is a test that two bugs enabled together are both found.

## Using it in CI

CanaryRAG outputs SARIF and ships as a GitHub Action, so a pull request that introduces a cross-tenant
leak fails the build and shows up under Code scanning. Alert identity is based on attack, attacker and
victim rather than the random canary, so the same bug is the same alert from run to run. The repo's own
CI tests the tester: each vulnerable build must be detected, and the secure build must come out clean.

## What it can't do

It is black-box testing, so a clean report means "no leaks found by these attacks", not "provably
isolated". It matches canary strings, so it will not catch paraphrased leaks. The findings so far are
against my own demo app; running it against real open-source RAG projects, responsibly, is a next step.

## What I'm adding next

Memory bleed, agent tool abuse, and injection-assisted scope widening.

Code, threat model and docs: https://github.com/shashwatttttt/canaryrag
