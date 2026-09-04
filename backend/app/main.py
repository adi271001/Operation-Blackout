import os
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from .database import Base, engine
from . import models  # noqa: F401 (registers models on Base)
from .ws import manager
from .routers import auth, incident, alerts, actions, injects, reports, scoreboard

# Create DB tables automatically on boot
Base.metadata.create_all(bind=engine)

app = FastAPI(title="Operation Blackout API")

# Allow origins dynamically from environment variable or default to wildcard
ALLOWED_ORIGINS = os.getenv("FRONTEND_URL", "*").split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(incident.router)
app.include_router(alerts.router)
app.include_router(actions.router)
app.include_router(injects.router)
app.include_router(reports.router)
app.include_router(scoreboard.router)


@app.get("/health")
def health():
    return {"ok": True}


@app.websocket("/ws")
async def ws_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            # Keep socket open
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        # Always drop the connection from the manager, even on abnormal
        # errors (not just a clean WebSocketDisconnect) so it isn't left
        # registered as active forever.
        manager.disconnect(websocket)