from fastapi import APIRouter
from pydantic import BaseModel
from groq import Groq
import os
from dotenv import load_dotenv

load_dotenv()

router = APIRouter()

# Load API key
GROQ_API_KEY = os.getenv("GROQ_API_KEY")

client = Groq(api_key=GROQ_API_KEY)


# ---------- AI SUMMARY ----------

class SummaryRequest(BaseModel):
    threats: list


@router.post("/ai-summary")
def ai_summary(payload: SummaryRequest):

    threats = payload.threats

    if not threats:
        return {"summary": "No threats detected."}

    highest = max(
        [t.get("analysis", {}).get("severity_score", 0) for t in threats],
        default=0
    )

    summary = f"""
Total threats: {len(threats)}
Highest severity: {highest}
Recommendation: Investigate high severity alerts first.
"""

    return {"summary": summary}


# ---------- AI CHAT ----------

class ChatRequest(BaseModel):
    message: str


@router.post("/chat")
def chat(payload: ChatRequest):

    prompt = f"""
You are a cybersecurity SOC analyst AI.
Answer briefly and professionally.

User question:
{payload.message}
"""

    response = client.chat.completions.create(
        model="llama-3.1-8b-instant",
        messages=[
            {"role": "user", "content": prompt}
        ]
    )

    return {
        "reply": response.choices[0].message.content
    }