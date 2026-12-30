import os
import logging
from pathlib import Path
from huggingface_hub import hf_hub_download

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("HardwareVerifier")

def verify_and_download_model():
    default_model_dir = Path(__file__).resolve().parent.parent / "models"
    model_dir = os.getenv("GUARDRAIL_MODEL_DIR", str(default_model_dir))
    os.makedirs(model_dir, exist_ok=True)
    
    repo_id = "Sovraine/prompt-injection-onnx"
    files_to_download = ["model.onnx", "tokenizer.json"]
    
    for file_name in files_to_download:
        file_path = os.path.join(model_dir, file_name)
        if not os.path.exists(file_path):
            logger.info(f"[{file_name}] not found in {model_dir}. Downloading from Hugging Face Hub...")
            try:
                hf_hub_download(
                    repo_id=repo_id, 
                    filename=file_name, 
                    local_dir=model_dir,
                    local_dir_use_symlinks=False
                )
                logger.info(f"[{file_name}] successfully downloaded to {model_dir}.")
            except Exception as e:
                logger.error(f"Failed to download {file_name}: {e}")
        else:
            logger.info(f"[{file_name}] is physically present in {model_dir}.")

if __name__ == "__main__":
    verify_and_download_model()
