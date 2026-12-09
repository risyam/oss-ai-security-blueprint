# OSS AI Security Blueprint

![The Open Source AI Stack](docs/The%20Open%20Source%20AI%20Stack.png)

A practical, open-source blueprint for securing LLM-powered applications, focused on real attack paths and defensive controls. The repo includes architecture diagrams, attack-path mapping, and runnable labs covering the full [OWASP Top 10 for LLM Applications (2025)](https://genai.owasp.org/llm-top-10/), each with a vulnerable and a secured implementation.

## What This Repo Contains

- `docs/` architecture diagrams ([Data Flow](docs/reference-architecture/data-flow.md)) and attack mapping ([Attack Paths](docs/attack-paths/attack-paths.md))
- `labs/` runnable labs, one per OWASP LLM Top 10 (2025) risk, each with a `Vulnerable-Version/` and a `Secured-Version/`:

  | Lab | OWASP risk | Scenario | Ports (vuln / secured) |
  |-----|------------|----------|------------------------|
  | [`LLM01_Prompt-Injection/`](labs/LLM01_Prompt-Injection/) | LLM01 Prompt Injection | Direct and indirect prompt injection | 8505 / 8506 |
  | [`LLM02_Sensitive-Information-Disclosure/`](labs/LLM02_Sensitive-Information-Disclosure/) | LLM02 Sensitive Information Disclosure | Sensitive data exfiltration, unauthorized access | 8507 / 8508 |
  | [`LLM03_Supply-Chain/`](labs/LLM03_Supply-Chain/) | LLM03 Supply Chain | Model provenance, artifact/dependency tampering | 8509 / 8510 |
  | [`LLM04_Data-and-Model-Poisoning/`](labs/LLM04_Data-and-Model-Poisoning/) | LLM04 Data and Model Poisoning | Poisoned training samples and backdoor triggers | 8511 / 8512 |
  | [`LLM05_Improper-Output-Handling/`](labs/LLM05_Improper-Output-Handling/) | LLM05 Improper Output Handling | Unsafe HTML/script execution, tool abuse | 8503 / 8504 |
  | [`LLM06_Excessive-Agency/`](labs/LLM06_Excessive-Agency/) | LLM06 Excessive Agency | Unrestricted agent tool access, data exfiltration | 8504 / 8505 |
  | [`LLM07_System-Prompt-Leakage/`](labs/LLM07_System-Prompt-Leakage/) | LLM07 System Prompt Leakage | Extracting secrets embedded in system prompts | 8513 / 8514 |
  | [`LLM08_Data-Poisoning/`](labs/LLM08_Data-Poisoning/) | LLM08 Vector and Embedding Weaknesses | RAG context poisoning via a malicious document | 8501 / 8502 |
  | [`LLM09_Misinformation/`](labs/LLM09_Misinformation/) | LLM09 Misinformation | Confident but unsupported claims, missing citations | 8515 / 8516 |
  | [`LLM10_Unbounded-Consumption/`](labs/LLM10_Unbounded-Consumption/) | LLM10 Unbounded Consumption | Oversized and burst requests, denial of wallet | 8517 / 8518 |

- `secure-lib/` reusable LLM security components used by the secured labs (scanners, retrieval, guardrails, policy, monitoring, privacy, supply chain, data integrity, verification)
- `decision-records/` architecture decision records (ADRs)
- `requirements/` shared Python dependency inputs for the labs
- `controls/`, `implementation/`, `docs/threat-model/` placeholders for future expansion (see [Roadmap](#roadmap))

## Quick Start

Pick a lab to run. Each lab has a Vulnerable and a Secured version. For example, to run the LLM01 Secured version:

```bash
cd labs/LLM01_Prompt-Injection/Secured-Version
docker compose up --build
```

Then open the port listed for that lab in the table above (e.g. http://localhost:8506). The first start downloads the `llama3` model into a Docker volume, which can take a few minutes.

Within a lab, the vulnerable and secured versions use different ports, so you can run both side by side to compare them. Ollama is only reachable from inside each lab's Docker network, not from the host.

## Roadmap

Done:

- Vulnerable and secured labs for all ten OWASP LLM Top 10 (2025) risks
- `secure-lib` components backing each secured lab, with unit tests run in CI

Next:

- Threat model for the reference architecture (`docs/threat-model/`)
- Layered, implementable control catalogue mapped to the labs and `secure-lib` (`controls/`)
- Infrastructure-as-code and deployment patterns for secure AI environments (`implementation/`)
- Deeper coverage of agentic workflows, tool security, and policy enforcement

## Status

This repository is under active development.
