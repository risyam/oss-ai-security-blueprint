# secure-lib

Reusable AI/LLM security components for the OSS AI Security Blueprint. The `Secured-Version` of each lab uses these components.

## Modules

| Module | Components | Used by |
|--------|------------|---------|
| `scanners` | Prompt injection, secret, system-prompt-leak and prompt-exposure detection | LLM01, LLM05, LLM06, LLM07, LLM08 |
| `retrieval` | RAG context sanitization and document provenance validation | LLM01, LLM08 |
| `guardrails` | Output validation, schema enforcement, high-risk advice gating | LLM01, LLM05, LLM08, LLM09 |
| `policy` | Instruction hierarchy, tool permission management, externalized authorization | LLM01, LLM05, LLM06, LLM07, LLM08 |
| `monitoring` | Rate limiting, token limits, cost budgets, concurrency limits, traffic anomaly and extraction-pattern detection | LLM01, LLM05, LLM06, LLM08, LLM10 |
| `privacy` | Tenant scoping, field-level access policy, PII redaction, data minimization | LLM02 |
| `supply_chain` | Artifact integrity, model provenance registry, dependency policy, LoRA adapter policy | LLM03 |
| `data_integrity` | Poisoning signal detection, backdoor trigger scanning, dataset lineage, model promotion gating | LLM04 |
| `verification` | Citation enforcement, claim consistency checking, package reputation checks | LLM09 |
| `testing` | Prompt canary monitoring | LLM07 |
| `secrets` | Runtime secret broker (keeps secrets out of the LLM context) | LLM07 |

## Install

From the repository root:

```bash
pip install -e secure-lib
```

Requires Python 3.10 or newer.

## Tests

```bash
cd secure-lib
pip install -e '.[dev]'
pytest tests -v
```
