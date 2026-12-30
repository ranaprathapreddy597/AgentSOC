import os
from typing import Optional

class Settings:
    def __init__(self):
        # LLM Settings
        self.llm_base_url: str = os.getenv("LLM_BASE_URL", "http://localhost:13305/api/v1")
        self.llm_api_key: str = os.getenv("LLM_API_KEY", "lm-studio")
        self.llm_model: str = os.getenv("LLM_MODEL", "phi4-mini-it-4b-FLM")
        
        # NPU/Hardware Routing
        self.use_npu: bool = os.getenv("USE_NPU", "True").lower() in ["true", "1", "yes"]
        self.onnx_execution_provider: str = os.getenv("ONNX_EXECUTION_PROVIDER", "VitisAIExecutionProvider")
        
        # Guardrail SLM Settings
        self.guardrail_model_path: str = os.getenv("GUARDRAIL_MODEL_PATH", "deberta-v3-base")

settings = Settings()
