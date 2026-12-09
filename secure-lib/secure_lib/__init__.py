"""
secure_lib — Reusable AI/LLM Security Components
=================================================

Provides layered defenses against OWASP LLM Top 10 (2025) threats:

    - scanners:        Threat detection (injection, secrets, prompt leakage/exposure)
    - retrieval:       RAG pipeline sanitization and provenance validation
    - guardrails:      Output validation, schema enforcement, high-risk advice gating
    - policy:          Instruction hierarchy, tool permissions, externalized authorization
    - monitoring:      Rate, token, cost and concurrency limits; traffic anomaly detection
    - privacy:         Tenant scoping, field access policy, PII redaction, data minimization
    - supply_chain:    Artifact integrity, model provenance, dependency and LoRA policies
    - data_integrity:  Poisoning signals, backdoor triggers, dataset lineage, promotion gates
    - verification:    Citation enforcement, claim consistency, package reputation
    - testing:         Prompt canary monitoring
    - secrets:         Runtime secret broker

Usage:
    from secure_lib.scanners.injection_detector import InjectionDetector
    from secure_lib.guardrails.output_validator import OutputValidator
"""

__version__ = "0.1.0"
