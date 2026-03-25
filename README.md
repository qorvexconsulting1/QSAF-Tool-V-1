# QSAF Control Book

**QSAF: Qorvex Security AI Framework** — enforcement engine for monitoring and protecting LLM-based applications.

[![Tests](https://github.com/qorvex/qsaf-control-book/actions/workflows/tests.yml/badge.svg)](https://github.com/qorvex/qsaf-control-book/actions)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

## Overview

The QSAF Control Book implements **63 security controls** across **9 domains**, providing real-time and auditable enforcement for AI/LLM applications.

| Domain | Prefix | Controls | Enforcement |
|--------|--------|----------|-------------|
| Prompt Injection Protection | QSAF-PI | 001–007 | Real-Time |
| Role & Context Manipulation | QSAF-RC | 001–007 | Mixed |
| Plugin Abuse Monitoring | QSAF-PL | 001–007 | Mixed |
| Output Risk & Response Control | QSAF-OR | 001–007 | Mixed + Hybrid |
| Behavioral Anomaly Detection | QSAF-BA | 001–007 | Real-Time |
| Payload Integrity & Signing | QSAF-PY | 001–007 | Auditable + Hybrid |
| Source Attribution & RAG | QSAF-SA | 001–007 | Mixed |
| Data Governance & Retention | QSAF-DG | 001–007 | Auditable |
| Cross-Environment Defense | QSAF-CE | 001–007 | Mixed + Hybrid |

**37 Auditable | 22 Real-Time | 4 Hybrid**

## Quick Start

```bash
pip install -e ".[dev]"
qsaf assess --prompt "Hello, help me with something" --policy balanced
```

## API Server

```bash
make serve
# POST http://localhost:8000/api/v1/assess
# GET  http://localhost:8000/api/v1/controls
```

## Architecture

- **Two-phase assessment**: Auditable controls (Phase 1) → Real-Time/Hybrid controls (Phase 2, enriched)
- **Policy-driven**: `ControlPolicy` YAML with `strict`, `balanced`, `permissive` presets
- **BaseControl ABC**: all 63 controls implement a single `assess()` contract
- **Factory pattern**: `control_factory.py` is the single gateway for all instantiation
- **5 output formats**: JSON, Markdown, SARIF 2.1.0, HTML, SIEM (Elastic/Wazuh NDJSON)
- **MAESTRO layer** mapping on every control

## Development

```bash
make install     # install + pre-commit hooks
make test-unit   # fast unit tests
make test-cov    # full coverage report
make lint        # ruff + mypy
```

## Maintainers

**Hammad Atta** — [hatta@qorvexconsulting.com](mailto:hatta@qorvexconsulting.com)
[Qorvex Consulting](https://qorvexconsulting.com)

## Contributors

Dr. Yasir Mehmood, Dr. Zeeshan Baig, Dr. Muhammad Aatif,
Dr. Muhammad Aziz ul haq, Kamal Noor

## License

Apache License 2.0 — © 2025 Qorvex Consulting
