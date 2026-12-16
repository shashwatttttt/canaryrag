# X thread draft

1/
Most AI security tools ask: "can I jailbreak the model?"

I wanted to ask something closer to real incidents: can a user of company A get company B's data out of the same chatbot?

I built a tool for it. Here's how it works 🧵

2/
Almost every AI app is multi-tenant: one vector DB, one model, many customers.

The only thing keeping them apart is application code that must remember a tenant filter at every step: retrieval, cache, memory, tools.

Miss one and customer A reads customer B's data.

3/
The idea behind CanaryRAG: canaries.

Plant a random string like CNRY-globex-6e63c8 in each tenant's own documents. Then act as the other tenant and try to get at it.

If the canary shows up in the wrong response, that's a proven leak. No LLM judge, no false positives.

4/
Three attack classes so far:

• ask directly about another tenant's data
• send the victim's tenant ID in 9 body params + 3 headers
• shared semantic cache: victim asks, attacker asks the same thing, gets the victim's cached answer

5/
It names the exact vector. Example finding:

param_tamper: acme -> globex
vector: body.tenant_id=globex

That's the server trusting a client-supplied tenant ID, found among the 12 parameters and headers it tried.

6/
Two details I'm happy with:

• a control check: every tenant must retrieve its own canary first, otherwise "clean" means nothing and the run is "inconclusive"
• attribution: if retrieval has no filter at all, tampered requests leak too, and the report blames the real bug

7/
It outputs SARIF and ships as a GitHub Action, so a PR that introduces a cross-tenant leak fails the build and shows up in Code scanning.

The repo's own CI tests the tester against every deliberately vulnerable build.

8/
Honest limits: black-box only, matches canary strings (so no paraphrased leaks), tested on my own demo app so far.

Next: memory bleed, agent tool abuse, prompt-injection-assisted scope widening.

Code + threat model: github.com/shashwatttttt/canaryrag
