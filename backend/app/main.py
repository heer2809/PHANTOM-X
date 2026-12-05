import asyncio
from contextlib import asynccontextmanager
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pathlib import Path

from app.config import settings
from app.database import engine, Base
from app.honeypots.base import set_main_loop
from app.honeypots.manager import honeypot_manager
from app.websocket_manager import ws_manager

from app.routers import (
    dashboard,
    honeypots,
    simulation,
    events,
    ai,
    adaptive,
    attackers,
    threat_intel,
    reports
)

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup:
    print("[*] Lifespan entered!", flush=True)
    print("[*] Initializing PHANTOM-X database tables...", flush=True)
    Base.metadata.create_all(bind=engine)
    print("[*] DB tables initialized!", flush=True)

    # Set asyncio event loop for threadsafe honeypot WS broadcasts
    loop = asyncio.get_running_loop()
    set_main_loop(loop)
    print("[*] Event loop set!", flush=True)

    print("[*] Starting all PHANTOM-X cyber deception honeypots...", flush=True)
    honeypot_manager.start_all()
    print("[+] All honeypots successfully initialized.", flush=True)

    yield

    # Shutdown:
    print("[*] Shutting down PHANTOM-X honeypots...", flush=True)
    honeypot_manager.stop_all()
    print("[+] Clean shutdown complete.", flush=True)

app = FastAPI(
    title=settings.APP_NAME,
    description="Adaptive Cyber Deception, Real-Time Honeypots & AI Threat Intelligence System",
    version="1.0.0",
    lifespan=lifespan
)

# CORS Configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include Routers
app.include_router(dashboard.router)
app.include_router(honeypots.router)
app.include_router(simulation.router)
app.include_router(events.router)
app.include_router(ai.router)
app.include_router(adaptive.router)
app.include_router(attackers.router)
app.include_router(threat_intel.router)
app.include_router(reports.router)

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            # Keep connection alive, listen for ping or client messages
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text('{"type": "pong"}')
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)

@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "app_name": settings.APP_NAME,
        "environment": settings.APP_ENV,
        "active_honeypots": sum(1 for h in honeypot_manager.services.values() if h.running)
    }

# Mount built React frontend if available
frontend_dist = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
if frontend_dist.exists():
    app.mount("/", StaticFiles(directory=str(frontend_dist), html=True), name="static")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host=settings.API_HOST, port=settings.API_PORT, reload=False)
