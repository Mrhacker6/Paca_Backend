from fastapi import APIRouter
from app.services.log_parser import parse_log
from app.services.ml_detector import detect_threat
from app.services.ai_engine import explain_threat

router = APIRouter()

@router.post("/ingest")
def ingest_logs(log: dict):

    parsed = parse_log(log)

    prediction = detect_threat(parsed)

    explanation = explain_threat(parsed, prediction)

    return {
        "parsed": parsed,
        "prediction": prediction,
        "explanation": explanation
    }