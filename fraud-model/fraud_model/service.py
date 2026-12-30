"""The scoring service (part 5): POST /score with the 11 signals -> {"score": 0..1, "modelVersion": "..."}.

    uvicorn fraud_model.service:app --host 0.0.0.0 --port 8000      (Docker: fraud-model/Dockerfile)

FastAPI validates the body against TransferSignals (wrong types, unknown fields or impossible values -> 422) before
the model sees it. The model file is loaded once at start-up. It is a joblib (pickle) file, and loading a pickle runs
code from it, so the service only ever loads the file baked into its own image (MODEL_PATH), never an uploaded one.
"""
import os
from contextlib import asynccontextmanager
from pathlib import Path

import joblib
from fastapi import FastAPI

from .features import TransferSignals

DEFAULT_MODEL = Path(__file__).resolve().parents[1] / "model" / "model.joblib"
_loaded: dict = {}


@asynccontextmanager
async def lifespan(_: FastAPI):
    _loaded.update(joblib.load(os.environ.get("MODEL_PATH", DEFAULT_MODEL)))
    yield
    _loaded.clear()


app = FastAPI(title="FortPay risk model", version="1", lifespan=lifespan, docs_url=None, redoc_url=None)


@app.post("/score")
def score(signals: TransferSignals) -> dict:
    probability = float(_loaded["model"].predict_proba([signals.as_row()])[0, 1])
    return {"score": round(probability, 4), "modelVersion": _loaded["version"]}


@app.get("/health")
def health() -> dict:
    return {"status": "up" if "model" in _loaded else "loading"}
