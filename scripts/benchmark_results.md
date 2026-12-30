# AgentSOC IEEE Benchmark Evaluation Results

## Table 1: Operational Throughput & Energy Budget (Phase A Baseline)
| Metric | Value |
|--------|-------|
| **Throughput (EPS)** | 12.54 Events / Second |
| **Estimated Power Draw** | 15.0 Watts |
| **Energy Consumption (Total)** | 59.81 Joules |
| **Energy Efficiency** | 1.1962 Joules / Inference |
| **Latency: Perception (incl. Guardrail)** | 72.33 ms |
| **Latency: Swarm (MAED)** | 0.20 ms |
| **Latency: SSE (Graph/Vector DB)** | 6.80 ms |

## Table 2: Containment Efficacy & Responsiveness (Phase B Active Threat)
| Metric | Value |
|--------|-------|
| **Benign False Positive Rate** | 0.00 % |
| **High-Severity Detection Rate** | 20.00 % |
| **Mean Time to Contain (MTTR)** | 491.07 ms |

## Experimental Notes
This benchmark physically exercises the entire AgentSOC stack spanning Zero-Trust PII Redaction, Multi-Agent Epistemic Debate (MAED), Structural Simulation (Graph DB valid topological edge), and autonomous active Docker bridge network isolation using the Python Docker SDK.
