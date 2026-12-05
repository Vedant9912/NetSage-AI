# NetSage AI — Automated Network Diagnostic Hub

> **Hybrid Neuro-Symbolic Cisco Packet Tracer Troubleshooting Platform with Deterministic Validation & Human-in-the-Loop Governance**

[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.35%2B-FF4B4B?logo=streamlit&logoColor=white)](https://streamlit.io/)
[![Plotly](https://img.shields.io/badge/Plotly-5.18%2B-3F4F75?logo=plotly&logoColor=white)](https://plotly.com/)
[![Tests](https://img.shields.io/badge/Unit%20Tests-10%20Passing-16A34A)](#testing)

**NetSage AI** combines zero-latency deterministic Cisco IOS rule checking with structured semantic root-cause synthesis and an enforced **Human-in-the-Loop (HITL)** deployment gate. Built for enterprise networking workflows and Cisco Packet Tracer labs, it diagnoses multi-layer faults across **OSI Layers 2–7**, generates scoped non-destructive Cisco IOS remediation commands, and tracks every operator decision in an auditable trail.

---

## Architecture Overview

Telemetry flows through four sequential operational tiers:

```text
+=============================================================================+
|                                 NETSAGE AI                                  |
|                 4-Tier Hybrid Neuro-Symbolic Architecture                   |
+=============================================================================+

  [ TIER 1: Telemetry & Case Ingestion ]
    ├── Data/cases.csv             (30 curated multi-layer Cisco scenarios)
    └── Data/synthetic_cases.csv   (Dynamically generated test scenarios)
                               │
                               ▼
  [ TIER 2: Deterministic Rule Engine (src/checker.py) ]
    ├── Context-aware regex heuristics extracting interfaces, VLANs & pools
    ├── Detects: Admin Shutdown, Missing NAT Overload / nat inside,
    │            Missing 802.1Q Encapsulation, Err-Disabled Port Security,
    │            Disabled CDP, DHCP Pool Exhaustion / Missing Helper,
    │            OSPF Passive Link / Missing Subnets, Overly Permissive ACL,
    │            Trunk VLAN Pruning / DTP Dynamic Auto, DAI Trust,
    │            IPv6 Suppressed RA & Duplicate IP Conflicts
    ├── [Rule Flagged] ──► 96% Confidence + Exact Scoped IOS Fix
    └── [Rule Passed]  ──► Forward Telemetry to Tier 3 (88% Confidence)
                               │
                               ▼
  [ TIER 3: Semantic Diagnostic Orchestrator (src/engine.py) ]
    ├── Root-cause synthesis & OSI layer classification (Layers 2–7)
    ├── Valid Cisco IOS verification command mapping (show ...)
    ├── Non-destructive remediation synthesis (zero placeholders)
    └── Structured JSON diagnostic output (prompts/diagnose_prompt.md)
                               │
                               ▼
  [ TIER 4: Human-in-the-Loop Operations Gate (src/app.py) ]
    ├── Interactive Streamlit dashboard with Search, Technology & Severity filters
    ├── Editable Cisco IOS Staging Buffer + Dry-Run Security/Syntax Check
    ├── Operator Actions: [Approve & Queue] | [Save Override] | [Reject AI Fix]
    └── Case-aware SVG Topology View, Analytics Charts & CSV Audit Export
```

---

## Key Features

- **Context-Aware Deterministic Rules (`src/checker.py`):** Dynamically extracts actual interface names (`Gi0/0.20`, `Fa0/10`, `Gi0/1`), ACL numbers, VLAN IDs, and DHCP pool names from CLI output to produce accurate Cisco IOS fixes with 96% confidence.
- **Complete Hybrid Remediation Engine (`src/engine.py`):** Maps every technology tag to valid Cisco IOS verification commands (`show ip ospf neighbor`, `show interfaces trunk`, `show ip nat translations`, etc.) and generates targeted, non-destructive remediation scripts across all curated and synthetic scenarios.
- **Interactive Streamlit Hub (`src/app.py`):**
  - **Live Triage & Remediation Gate:** Side-by-side CLI telemetry, deterministic rule hits, semantic root cause, editable remediation buffer, and **Dry-Run Check** (with policy warnings for overly broad rules like `permit ip any any`).
  - **Case-Aware Network Topology & Ping Probe:** SVG topology diagram and simulated ICMP reachability probe reflecting the active case's interfaces, IPs, severity, and HITL approval state.
  - **Diagnostic Telemetry & Metrics:** Interactive Plotly charts covering technology breakdown, OSI layer distribution, severity breakdown, and MTTR comparison.
  - **Human-in-the-Loop Audit Log:** Filterable operator decision log (`APPROVED`, `OVERRIDDEN`, `REJECTED`) with CSV export.
  - **Custom Telemetry Sandbox:** 1-click fault presets or custom CLI input evaluated through the full hybrid pipeline in real time.
- **Consistent Synthetic Case Generator (`src/generate_cases.py`):** Generates internally aligned synthetic Packet Tracer cases (matching symptoms, CLI telemetry, and root causes) via CLI or directly from the dashboard sidebar.

---

## Repository Structure

```text
NetSage-AI/
├── Data/
│   ├── cases.csv                 # 30 curated multi-layer Cisco Packet Tracer cases
│   └── synthetic_cases.csv       # Dynamically generated synthetic test scenarios
├── docs/
│   └── model_audit_log.md        # Responsible AI governance & override documentation
├── prompts/
│   └── diagnose_prompt.md        # Structured JSON prompt contract for LLM reasoning
├── src/
│   ├── __init__.py               # Package marker
│   ├── app.py                    # Streamlit operational dashboard & HITL gate
│   ├── checker.py                # Deterministic regex rule engine
│   ├── engine.py                 # Core diagnostic orchestrator & CLI synthesizer
│   └── generate_cases.py         # Synthetic scenario generator utility
├── tests/
│   └── test_netsage.py           # Unit test suite (checker, engine, generator, syntax)
├── .gitignore
├── requirements.txt              # Python dependencies
└── README.md
```

---

## Getting Started

### Prerequisites

- **Python** 3.9 or higher (verified on Python 3.13)
- **Git**

### 1. Clone the Repository

```bash
git clone https://github.com/Vedant9912/NetSage-AI.git
cd NetSage-AI
```

### 2. Create & Activate a Virtual Environment

- **Windows (PowerShell):**
  ```powershell
  python -m venv venv
  .\venv\Scripts\Activate.ps1
  ```
- **Linux / macOS:**
  ```bash
  python3 -m venv venv
  source venv/bin/activate
  ```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

---

## Usage

### Launch the Streamlit Dashboard

```bash
streamlit run src/app.py
```

Open `http://localhost:8501` in your browser.

### Run the Diagnostic Engine via CLI

```bash
python src/engine.py
```

### Generate Synthetic Test Cases

```bash
# Append 5 new synthetic scenarios
python src/generate_cases.py 5

# Reset and generate 15 fresh scenarios
python src/generate_cases.py 15 --reset
```

---

## Testing

Run the automated `unittest` suite to verify deterministic rule extraction, all dataset diagnoses, synthetic case consistency, and app compilation:

```bash
python -m unittest discover -s tests -v
```

---

## Structured Diagnostic JSON Schema

`DiagnosticEngine.diagnose(case_id)` returns a machine-readable JSON payload aligned with `prompts/diagnose_prompt.md`:

```json
{
  "case_id": "NET-001",
  "root_cause": "Sub-interface administratively down",
  "osi_layer": "Layer 3",
  "concept_tag": "Inter-VLAN Routing",
  "severity": "High",
  "confidence": 0.96,
  "evidence": "GigabitEthernet0/0.10 is administratively down line protocol is down",
  "next_command": "show ip interface brief",
  "deterministic_rule_triggered": true,
  "deterministic_findings": [
    "Interface GigabitEthernet0/0.10 is in an administratively shutdown state."
  ],
  "deterministic_rule_ids": [
    "RULE_ADMIN_DOWN"
  ],
  "suggested_fix": [
    "configure terminal",
    "interface GigabitEthernet0/0.10",
    "no shutdown",
    "end",
    "write memory"
  ]
}
```

---

## Responsible AI & Safety Governance

- **Least Privilege Enforcement:** Overly permissive ACL proposals (e.g., `permit ip any any`) are flagged during both deterministic checks and Dry-Run validation, guiding operators toward scoped host/port rules.
- **Non-Destructive Remediation:** Generated IOS commands are limited to safe interface recovery, routing adjustments, and targeted policy updates without destructive configuration erasures.
- **Mandatory Human Oversight:** Operator approvals, overrides, and rejections are timestamped and recorded with operator identity for compliance and audit export.

---

## Contributors & Acknowledgments

- **Maintainer:** Vedant ([Vedant9912](https://github.com/Vedant9912))
- **Original Base Architecture:** Akash Verma ([NetStage_AI](https://github.com/Aakasshhhh/NetStage_AI))
