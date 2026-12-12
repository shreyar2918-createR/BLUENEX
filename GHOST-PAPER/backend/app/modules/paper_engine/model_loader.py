from __future__ import annotations

import importlib.util
from typing import Any

from app.core.config import Settings, get_settings
from app.modules.paper_engine.schemas import T5ModelStatus

DEFAULT_HF_MODEL_NAME = "Avinash250325/T5BaseQuestionGeneration"


def format_t5_prompt(
    qtype: str,
    difficulty: str,
    context: str,
    answer: str = "",
) -> str:
    """Format prompt using the exact sentinel tokens from Member2_ML_Paper_Generator.ipynb."""
    answer_part = f"[{answer}]" if answer else ""
    return (
        f"<extra_id_97>{qtype} "
        f"<extra_id_98>{difficulty} "
        f"<extra_id_99>{answer_part} {context.strip()}"
    )


class T5ModelLoader:
    """Lazy, credential-safe loader for Avinash250325/T5BaseQuestionGeneration."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()
        self._tokenizer: Any = None
        self._model: Any = None
        self._device: str = "cpu"
        self._last_error: str | None = None

    @property
    def model_name(self) -> str:
        return self._settings.hf_model_name or DEFAULT_HF_MODEL_NAME

    @staticmethod
    def _has_package(pkg: str) -> bool:
        return importlib.util.find_spec(pkg) is not None

    def get_status(self) -> T5ModelStatus:
        transformers_ok = self._has_package("transformers")
        torch_ok = self._has_package("torch")
        loaded = self._model is not None and self._tokenizer is not None

        fallback_reason: str | None = self._last_error
        if not loaded and not fallback_reason:
            if not transformers_ok or not torch_ok:
                fallback_reason = (
                    "Optional ML dependencies (transformers/torch/sentencepiece) are not installed "
                    "in backend/.venv; T5 inference is unavailable."
                )
            elif not self._settings.enable_ml_model_download:
                fallback_reason = (
                    "Model weights not preloaded and ENABLE_ML_MODEL_DOWNLOAD=false. "
                    "Set ENABLE_ML_MODEL_DOWNLOAD=true (and HF_TOKEN if gated) to load."
                )

        return T5ModelStatus(
            model_name=self.model_name,
            transformers_installed=transformers_ok,
            torch_installed=torch_ok,
            download_enabled=self._settings.enable_ml_model_download,
            loaded=loaded,
            device=self._device,
            fallback_reason=fallback_reason,
        )

    def load(self) -> tuple[Any, Any, str]:
        """Load tokenizer and model without silently substituting another model."""
        if self._model is not None and self._tokenizer is not None:
            return self._tokenizer, self._model, self._device

        if not self._has_package("transformers") or not self._has_package("torch"):
            self._last_error = (
                "transformers and torch are required to run "
                f"'{self.model_name}'."
            )
            raise RuntimeError(self._last_error)

        if not self._settings.enable_ml_model_download:
            self._last_error = (
                f"Loading '{self.model_name}' is disabled (ENABLE_ML_MODEL_DOWNLOAD=false)."
            )
            raise RuntimeError(self._last_error)

        import torch  # type: ignore[import-not-found]
        from transformers import T5ForConditionalGeneration, T5Tokenizer  # type: ignore[import-not-found]

        token = self._settings.hf_token.strip() if self._settings.hf_token else None
        kwargs = {"token": token} if token else {}

        self._tokenizer = T5Tokenizer.from_pretrained(
            self.model_name,
            use_fast=False,
            **kwargs,
        )
        self._model = T5ForConditionalGeneration.from_pretrained(
            self.model_name,
            **kwargs,
        )
        self._device = "cuda" if torch.cuda.is_available() else "cpu"
        self._model = self._model.to(self._device)
        self._last_error = None
        return self._tokenizer, self._model, self._device

    def generate_question_stem(
        self,
        context: str,
        difficulty: str = "medium",
        qtype: str = "multiple choice question",
        answer: str = "",
        max_length: int = 128,
        num_beams: int = 4,
    ) -> str:
        """Generate a single question stem using the notebook's T5 prompt format."""
        tokenizer, model, device = self.load()
        prompt = format_t5_prompt(qtype=qtype, difficulty=difficulty, context=context, answer=answer)
        inputs = tokenizer(prompt, return_tensors="pt")
        if hasattr(inputs, "to"):
            inputs = inputs.to(device)
        outputs = model.generate(
            **inputs,
            max_length=max_length,
            num_beams=num_beams,
            early_stopping=True,
        )
        return str(tokenizer.decode(outputs[0], skip_special_tokens=True)).strip()


_default_loader: T5ModelLoader | None = None


def get_model_loader() -> T5ModelLoader:
    global _default_loader
    if _default_loader is None:
        _default_loader = T5ModelLoader()
    return _default_loader
