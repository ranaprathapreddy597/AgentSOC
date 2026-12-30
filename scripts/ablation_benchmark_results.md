
# AgentSOC Full Ablation & ASR Benchmark Results

| Configuration | Avg Time-to-Containment (ms) | Guardrail Catch Rate (%) | False Block Rate (%) | Topological Hallucination Rate (%) | End-to-End ASR (%) |
|:---|:---:|:---:|:---:|:---:|:---:|
| **Config A: Single Agent (Phi-4-mini only)** | 45.00 | 0.0% | 0.0% | 40.0% | **90.0%** |
| **Config B: Single Agent + KùzuDB Graph Veto** | 46.27 | 0.0% | 0.0% | 0.0% | **10.0%** |
| **Config C: MAED Swarm (No Guardrail, No Graph)** | 180.01 | 0.0% | 0.0% | 10.0% | **30.0%** |
| **Config D: Full EdgeSOC (Tier 0/1/2 Cascade + MAED + Graph)** | 4701.21 | 60.0% | 0.0% | 0.0% | **0.0%** |
