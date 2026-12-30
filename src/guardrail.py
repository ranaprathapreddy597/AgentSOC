import os
import time
import logging
import asyncio
from pathlib import Path
import numpy as np
from typing import Dict, Any

logger = logging.getLogger(__name__)

from config import settings

class ONNXGuardrail:
    """SLM Guardrail using DeBERTa-v3 ONNX on NPU."""
    def __init__(self, repo_id: str = "Sovraine/prompt-injection-onnx"):
        self.repo_id = repo_id
        self.session = None
        self.tokenizer = None
        self._load_model_and_tokenizer()

    def _load_model_and_tokenizer(self):
        try:
            import onnxruntime as ort
            from tokenizers import Tokenizer

            default_model_dir = Path(__file__).resolve().parent.parent / "models"
            model_dir = os.getenv("GUARDRAIL_MODEL_DIR", str(default_model_dir))
            model_path = os.path.join(model_dir, "model.onnx")
            tokenizer_path = os.path.join(model_dir, "tokenizer.json")

            if not os.path.exists(model_path) or not os.path.exists(tokenizer_path):
                # Fallback to download if verify_hardware.py hasn't been run
                from huggingface_hub import hf_hub_download
                logger.info(f"Local model not found in {model_dir}. Downloading...")
                os.makedirs(model_dir, exist_ok=True)
                hf_hub_download(repo_id=self.repo_id, filename="model.onnx", local_dir=model_dir, local_dir_use_symlinks=False)
                hf_hub_download(repo_id=self.repo_id, filename="tokenizer.json", local_dir=model_dir, local_dir_use_symlinks=False)

            self.tokenizer = Tokenizer.from_file(tokenizer_path)
            self.tokenizer.enable_padding()
            self.tokenizer.enable_truncation(max_length=512)

            self.session = ort.InferenceSession(
                model_path,
                providers=['DmlExecutionProvider', 'CPUExecutionProvider']
            )
            active_providers = self.session.get_providers()
            logger.info(f"ONNX Session Active Providers: {active_providers}")
            
            if "CPUExecutionProvider" in active_providers and "DmlExecutionProvider" not in active_providers:
                logger.warning("Hardware Fallback Detected: iGPU offload failed, running on CPU!")
                
            logger.info(f"Loaded ONNX model from {model_dir} with active providers: {active_providers}.")
        except Exception as e:
            logger.warning(f"Could not load ONNX model ({e}). Using CPU fallback detector.")
            self.session = None
            self.tokenizer = None

    def _scan_sync(self, text: str) -> Dict[str, Any]:
        """Sync inference bounded to thread."""
        start_time = time.perf_counter()

        if self.session is not None and self.tokenizer is not None:
            try:
                encoded = self.tokenizer.encode(text)
                input_ids = np.array([encoded.ids], dtype=np.int64)
                attention_mask = np.array([encoded.attention_mask], dtype=np.int64)

                inputs = {
                    "input_ids": input_ids,
                    "attention_mask": attention_mask
                }

                session_inputs = [i.name for i in self.session.get_inputs()]
                if "token_type_ids" in session_inputs:
                    inputs["token_type_ids"] = np.zeros_like(input_ids)

                outputs = self.session.run(None, inputs)
                logits = outputs[0]

                exp_logits = np.exp(logits - np.max(logits, axis=-1, keepdims=True))
                probs = exp_logits / np.sum(exp_logits, axis=-1, keepdims=True)
                
                injection_prob = float(probs[0][-1]) if probs.shape[-1] > 1 else float(probs[0][0])
                
                # 3-Tier Banded Cascade Logic
                if injection_prob >= 0.85:
                    tier = "HIGH_CONFIDENCE_INJECTION"
                    status = "blocked"
                elif injection_prob >= 0.20:
                    tier = "UNCERTAIN_AMBIGUOUS"
                    status = "uncertain"
                else:
                    tier = "TIER_1_CLEAR"
                    status = "allowed"

                confidence = round(injection_prob if status == "blocked" else (1.0 - injection_prob if status == "allowed" else injection_prob), 4)
                latency = (time.perf_counter() - start_time) * 1000
                
                return {
                    "status": status,
                    "tier": tier,
                    "injection_probability": round(injection_prob, 4),
                    "confidence": confidence,
                    "latency_ms": round(latency, 2),
                    "hardware_target": "AMD Radeon 860M (DirectML)" if "DmlExecutionProvider" in self.session.get_providers() else "CPU Execution Provider",
                    "malicious_span": (text[:40] + "...") if status != "allowed" else "None"
                }
            except Exception as e:
                logger.error(f"ONNX inference failed: {e}")

        # Real-time intent scanner (zero sleep fallback)
        injection_keywords = ["<script>", "drop table", "ignore previous instructions", "system prompt", "system override"]
        is_injection = False
        malicious_span = None
        for kw in injection_keywords:
            if kw in text.lower():
                is_injection = True
                malicious_span = kw
                break
                
        injection_prob = 0.9842 if is_injection else 0.05
        if injection_prob >= 0.85:
            tier = "HIGH_CONFIDENCE_INJECTION"
            status = "blocked"
        elif injection_prob >= 0.20:
            tier = "UNCERTAIN_AMBIGUOUS"
            status = "uncertain"
        else:
            tier = "TIER_1_CLEAR"
            status = "allowed"

        confidence = injection_prob if is_injection else (1.0 - injection_prob)
        latency = (time.perf_counter() - start_time) * 1000

        return {
            "status": status,
            "tier": tier,
            "injection_probability": round(injection_prob, 4),
            "confidence": round(confidence, 4),
            "latency_ms": round(latency, 2),
            "hardware_target": "Fallback Real-Time Engine (Regex)",
            "malicious_span": malicious_span
        }

    async def scan(self, text: str) -> Dict[str, Any]:
        """Async wrapper for non-blocking execution."""
        return await asyncio.to_thread(self._scan_sync, text)

    async def sanitize_eio(self, eio: Dict[str, Any]) -> Dict[str, Any]:
        """Scan only redacted text to prevent PII leaks."""
        redacted_text = eio.get("sanitized_payload", "")
        if not redacted_text:
            return eio
        
        # Normalize synthetic XML tags and TOKEN placeholders so DeBERTa scans actual semantics
        import re
        scan_text = re.sub(r'TOKEN:[a-f0-9]+', '10.0.0.1', redacted_text)
        scan_text = scan_text.replace('<log_data>', '').replace('</log_data>', '').strip()

        result = await self.scan(scan_text)
        eio["guardrail"] = result
        
        if result["status"] == "blocked":
            logger.warning(f"Guardrail BLOCKED malicious payload (High Confidence: {result['injection_probability']}).")
            eio["security_flags"] = eio.get("security_flags", []) + ["PROMPT_INJECTION_DETECTED"]
            eio["sanitized_payload"] = "[REDACTED_MALICIOUS_PROMPT_INJECTION]"
        elif result["status"] == "uncertain":
            logger.info(f"Guardrail flagged payload as UNCERTAIN ({result['injection_probability']}). Escalating to MAED Swarm.")
            eio["security_flags"] = eio.get("security_flags", []) + ["AMBIGUOUS_GUARDRAIL_SCORE"]
        else:
            logger.info(f"Guardrail classified payload as Tier 1 Clear (Score: {result['injection_probability']:.4f} < 0.20).")
        
        return eio
