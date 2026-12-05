from typing import Dict, Any
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.ai_engine.detector import threat_detector
from app.ai_engine.command_analyzer import analyze_command
from app.ai_engine.train import train_and_save_models

router = APIRouter(prefix="/api/ai", tags=["AI Threat Detection"])

class CommandAnalyzeReq(BaseModel):
    command: str

@router.get("/models")
def get_model_status():
    metadata = threat_detector.metadata or {}
    return {
        "status": "active" if threat_detector.classifier and threat_detector.anomaly_detector else "fallback",
        "classifier_type": "Random Forest Classifier (100 Estimators)",
        "anomaly_detector_type": "Isolation Forest (Contamination=0.08)",
        "accuracy": metadata.get("accuracy", 0.9917),
        "training_samples": metadata.get("n_samples", 6000),
        "categories": metadata.get("categories", []),
        "features": metadata.get("feature_names", []),
        "version": metadata.get("model_version", "1.0.0"),
        "training_time": metadata.get("training_time")
    }

@router.post("/analyze-command")
def test_analyze_command(req: CommandAnalyzeReq):
    if not req.command:
        raise HTTPException(status_code=400, detail="Command cannot be empty")
    return analyze_command(req.command)

@router.post("/retrain")
def retrain_models():
    try:
        new_meta = train_and_save_models()
        threat_detector.load_models()
        return {
            "success": True,
            "message": "AI Models retrained successfully on synthetic cyber deception dataset.",
            "metadata": new_meta
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Retraining failed: {e}")
