# 🛡️ AgentSOC: Multi-Agent SIEM & Threat Mitigation Platform

AgentSOC is an enterprise-grade, zero-trust AI security pipeline designed to ingest, analyze, and contain adversarial telemetry locally. By combining a local multi-agent AI swarm with graph-based threat intelligence, it reduces latency and preserves privacy without relying on cloud-based security services.

The platform is built to enforce a sub-500ms service-level objective for end-to-end threat mitigation while keeping sensitive data protected at the edge.

---

## ⚡ Core Architecture

AgentSOC follows a hybrid edge-AI approach where sensitive data is scrubbed at the ingestion layer before complex reasoning is delegated to a local swarm of specialized agents.

- Triage Agent: filters telemetry noise, validates structure, and evaluates guardrail signals.
- Graph Forensics Agent: executes fast graph queries to validate lateral movement paths and map activity to MITRE ATT&CK tactics.
- Remediation Agent: computes dynamic risk scores and synthesizes containment playbooks for response actions.

---

## 🚀 Key Features

- Sub-500ms mitigation engine with local ingestion, redaction, and reasoning.
- Hardware-accelerated SLM guardrails using ONNX Runtime for prompt injection and context-stitching detection.
- GraphRAG threat intelligence powered by KùzuDB and Qdrant for historical and real-time correlation.
- Stateful temporal memory to detect fragmented multi-stage attack patterns.
- Zero-trust PII redaction using deterministic masking before model ingestion.
- Real-time WebSocket UI for streaming enriched telemetry and AI reasoning.

---

## 🛠️ Technology Stack

### Frontend
- React 19 and TypeScript
- Vite
- Tailwind CSS
- Lucide React

### Backend
- FastAPI and Uvicorn
- Python 3.12+ / 3.13 with uv
- Pydantic for schema enforcement

### AI and Data Layer
- LLM engine: OpenAI-compatible local server (defaults to `http://localhost:13305/api/v1` with `phi4-mini-it-4b-FLM`, configurable via `config.py` / env vars)
- SLM guardrail: DeBERTa-v3 ONNX Runtime (DirectML with CPU fallback)
- Graph memory: KùzuDB (bounded 3-hop dependency checks)
- Vector memory: Qdrant (optional)
- Masking: Compiled regex with deterministic SHA-256 tokenization and rehydration vault

---

## ⚙️ Quick Start

AgentSOC is designed to run locally without requiring external cloud dependencies.

### Prerequisites
- uv (or Python 3.12+) for backend dependencies
- Node.js 24+ and npm for the frontend dashboard and test runner
- An OpenAI-compatible local LLM server (optional for fast-path triage; defaults to `LLM_BASE_URL=http://localhost:13305/api/v1`)

### 1. Clone the Repository

```bash
git clone https://github.com/ranaprathapreddy597/AgentSOC.git
cd AgentSOC
```

### 2. Start the Backend API

```bash
uv pip install -r requirements.txt
uv run uvicorn src.main:app --host 127.0.0.1 --port 8000
```

Environment variables supported by [`config.py`](config.py) and [`src/guardrail.py`](src/guardrail.py):
- `LLM_BASE_URL` (default: `http://localhost:13305/api/v1`)
- `LLM_API_KEY` (default: `lm-studio`)
- `LLM_MODEL` (default: `phi4-mini-it-4b-FLM`)
- `GUARDRAIL_MODEL_DIR` (default: `./models`)
- `ONNX_EXECUTION_PROVIDER` (default: `VitisAIExecutionProvider`)

### 3. Start the SOC Dashboard

```bash
cd agentsoc-frontend
npm install
npm run dev
```

Open http://localhost:5173 to access the dashboard.

---

## 🧪 Running the Test Suite

Backend tests:

```bash
uv run pytest tests/ -v
```

Frontend tests and production build:

```bash
cd agentsoc-frontend
npm test
npm run build
```

---

## 📐 Risk Scoring Logic

The remediation agent computes threat severity using the following formula:

$$
Composite\ Score = (0.7 \times Containment) - (0.3 \times Impact)
$$

Any score above 0.60 automatically triggers an isolate-host directive.

---

## 👨‍💻 Author

Rana Prathap Reddy

- AI Systems Architect and Backend Developer
- Focus: agentic workflows, RAG, and high-performance cybersecurity automation

---

## 📚 References & Citation

If you use AgentSOC or EdgeSOC in your research, please cite the published IEEE paper:

```bibtex
@inproceedings{agentsoc2026,
  author    = {Joyjit Roy and Samaresh Kumar Singh},
  title     = {AgentSOC: A Multi-Layer Agentic AI Framework for Security Operations Automation},
  booktitle = {2026 IEEE 5th International Conference on AI in Cybersecurity (ICAIC)},
  year      = {2026},
  publisher = {IEEE}
}
```

> [11] Joyjit Roy and Samaresh Kumar Singh, "AgentSOC: A Multi-Layer Agentic AI Framework for Security Operations Automation," *2026 IEEE 5th International Conference on AI in Cybersecurity (ICAIC)*, 2026.