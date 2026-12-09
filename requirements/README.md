# Shared Python Dependencies

Each lab keeps its own `requirements.lock.txt`, which its Dockerfile installs. The lab's
`requirements.in` references one of these shared inputs for common runtime dependencies:

- `common-llm-app.in`: Streamlit, LangChain community/core, and HTTP requests.
  Used by LLM02, LLM03, LLM04, LLM09, LLM10.
- `agent-lab.in`: `common-llm-app.in` plus LangChain and Ollama.
  Used by LLM01, LLM05, LLM06, LLM07.
- `rag-lab.in`: `agent-lab.in` plus retrieval/document-ingestion packages (Chroma, pypdf).
  Used by LLM08.

## Lockfiles

The lockfiles pin exact versions but do **not** contain hashes. There are two kinds today:

- **Full pin sets** (LLM01, LLM05, LLM08): every direct and transitive dependency is pinned.
- **Minimal pin sets** (all other labs): only the direct dependencies are pinned, so
  transitive dependencies resolve to whatever is current at build time.

To regenerate a lab's lockfile as a full pin set, run this from the lab directory with
Python 3.12 (the version the lab Dockerfiles use):

```bash
pip install pip-tools
pip-compile --output-file requirements.lock.txt requirements.in
```

When editing pins by hand, keep the LangChain family on compatible versions:
`langchain` and `langchain-community` 0.3.x require `langchain-core` < 1.0.

Keep lab-specific or intentionally vulnerable pins in the lab's own `requirements.in`.
