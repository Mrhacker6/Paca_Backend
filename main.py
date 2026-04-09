from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List
import asyncio
import os
from dotenv import load_dotenv

load_dotenv()

from app.services.log_parser import parse_log_line as parse_log
from app.services.ml_detector import detect_threat
from app.services.ai_engine import RiskAnalyzer

# routers
from app.api.routes_threats import router as threats_router
from app.api.routes_chat import router as chat_router


app = FastAPI(title="SecureSense", version="1.0.0")

# include routers
app.include_router(threats_router, prefix="/api")
app.include_router(chat_router, prefix="/api")

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory stores
threat_store: List[dict] = []
log_store: List[dict] = []

# AI analyzer
analyzer = RiskAnalyzer()


# ---------------- WebSocket Manager ----------------
class ConnectionManager:
    def __init__(self):
        self.active: List[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket):
        self.active.remove(ws)

    async def broadcast(self, data: dict):
        for ws in self.active:
            try:
                await ws.send_json(data)
            except:
                pass


manager = ConnectionManager()


# ---------------- Schemas ----------------
class LogIngestion(BaseModel):
    source: str
    raw_log: str


# ---------------- Real-time log monitor ----------------
async def monitor_system_logs():

    log_file = r"C:\Windows\System32\LogFiles\Firewall\pfirewall.log"

    if not os.path.exists(log_file):
        print("Firewall log not found, skipping real-time monitoring")
        return

    print("Real-time monitoring started...")

    with open(log_file, "r", errors="ignore") as f:
        f.seek(0, 2)

        while True:
            line = f.readline()

            if not line:
                await asyncio.sleep(1)
                continue

            parsed = parse_log(line.strip(), "firewall")
            log_store.append(parsed)

            prediction = detect_threat(parsed)

            if prediction:
                threat_obj = {
                    "type": prediction,
                    "severity": "medium",
                    "raw_log": parsed.get("raw", ""),
                    "metadata": parsed.get("metadata", {})
                }

                analysis = await analyzer.analyze(threat_obj)

                threat_data = {
                    "prediction": prediction,
                    "parsed": parsed,
                    "analysis": analysis
                }

                threat_store.append(threat_data)

                await manager.broadcast({
                    "type": "new_threat",
                    "data": threat_data
                })


# ---------------- Routes ----------------
@app.get("/health")
def health():
    return {"status": "ok", "threats_detected": len(threat_store)}


@app.post("/api/logs/ingest")
async def ingest_log(payload: LogIngestion):

    parsed = parse_log(payload.raw_log, payload.source)
    log_store.append(parsed)

    prediction = detect_threat(parsed)

    if prediction:
        threat_obj = {
            "type": prediction,
            "severity": "medium",
            "raw_log": parsed.get("raw", ""),
            "metadata": parsed.get("metadata", {})
        }

        analysis = await analyzer.analyze(threat_obj)

        threat_data = {
            "prediction": prediction,
            "parsed": parsed,
            "analysis": analysis
        }

        threat_store.append(threat_data)

        await manager.broadcast({
            "type": "new_threat",
            "data": threat_data
        })

        return {"status": "threat_detected", "threat": threat_data}

    return {"status": "clean", "log": parsed}


@app.get("/api/logs")
def get_logs(limit: int = 50):
    return {"logs": log_store[-limit:]}


@app.get("/api/threats")
def get_threats():
    return {"threats": threat_store}


@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)


# ---------------- Startup ----------------
@app.on_event("startup")
async def startup():
    asyncio.create_task(monitor_system_logs())
    print("SecureSense real-time monitoring started")