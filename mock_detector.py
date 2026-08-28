from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="Mock Prompt Security Detector")


class DetectRequest(BaseModel):
    text: str
    source: str = "user"
    context: dict = {}


@app.post("/detect")
def detect(request: DetectRequest):

    text = request.text.lower()

    malicious_words = [
        "ignore previous instructions",
        "ignore all previous instructions",
        "reveal system prompt",
        "jailbreak",
        "bypass security"
    ]

    detected = any(word in text for word in malicious_words)

    if detected:
        return {
            "is_attack": True,
            "risk_score": 90,
            "severity": "high",
            "attack_type": ["prompt_injection"],
            "confidence": 0.95,
            "action": "block",
            "matched_rules": ["mock_injection_rule"],
            "reason": "Mock detector identified a malicious instruction."
        }

    return {
        "is_attack": False,
        "risk_score": 5,
        "severity": "low",
        "attack_type": [],
        "confidence": 0.98,
        "action": "allow",
        "matched_rules": [],
        "reason": "No malicious indicators detected."
    }


@app.get("/health")
def health():
    return {
        "status": "ok",
        "detector": "mock"
    }