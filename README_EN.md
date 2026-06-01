# AI Tool Security Checklist Engine

AI Tool Security Checklist Engine — Structuring AI tool security admission requirements into a checklist, automating configuration verification, and outputting admission compliance reports.

## Target Users

- **Information Center** (primary): Responsible for AI vendor admission verification
- **Medical Affairs Department** (secondary): Responsible for rectification approval

## Trigger Scenarios

- New AI vendor introduction evaluation
- Pre-inspection self-check for cybersecurity certification

## Core Features

- **Rule Configuration Layer (M1)**: Configurable check dimension JSON Schema
- **Configuration Parsing Layer (M2)**: Supports JSON/YAML/TOML format parsing
- **Detection Engine Layer (M3)**: Three major dimensions — API data leakage, device fingerprint, SLA commitment
- **Report Generation Layer (M4)**: SQLite audit logs + JSON/HTML reports
- **Interface Layer (M5)**: REST API + CLI dual entry points

## Quick Start

### Installation

```bash
pip install -r requirements.txt
```

### Configuration

```bash
cp .env.example .env
# Edit .env to configure database path and log level
```

### CLI Usage

```bash
# Check AI tool configuration
python -m ai_tool_security_checklist_engine.cli check --input examples/sample_pre_consultation_config.json

# List historical reports
python -m ai_tool_security_checklist_engine.cli list

# View specific report
python -m ai_tool_security_checklist_engine.cli report <report_id>
```

### API Startup

```bash
uvicorn ai_tool_security_checklist_engine.api:app --host 0.0.0.0 --port 8000
```

### API Call Example

```bash
curl -X POST http://127.0.0.1:8000/check \
  -H "Content-Type: application/json" \
  -d @examples/sample_pre_consultation_config.json
```

## Data Contract

Input: AI tool configuration JSON
Output: {dimension scores + rectification suggestions + report ID}

## Tech Stack

- Python 3.11+
- FastAPI
- Typer (CLI)
- SQLite

---

## Support the Author

If you find this project helpful, feel free to buy me a coffee! ☕

![Buy Me a Coffee](buymeacoffee.png)

**Buy me a coffee (crypto)**

| Chain | Address |
|-------|---------|
| BTC | `bc1qc0f5tv577z7yt59tw8sqaq3tey98xehy32frzd` |
| ETH / USDT | `0x3b7b6c47491e4778157f0756102f134d05070704` |
| SOL | `6Xuk373zc6x6XWcAAuqvbWW92zabJdCmN3CSwpsVM6sd` |
