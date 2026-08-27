from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from app.db import engine, Base
from app.main import router as main_router, sio
import socketio

def create_app() -> FastAPI:
    app = FastAPI(title="Threat Detector & Log Analyzer API", version="2.0")

    # Create database tables on startup if they don't exist
    Base.metadata.create_all(bind=engine)

    # Mount static files directory
    app.mount("/static", StaticFiles(directory="static"), name="static")

    # Register API routes / views from main.py
    app.include_router(main_router)

    # Wrap FastAPI with python-socketio ASGI app so WebSockets work seamlessly
    # The ASGI app combines FastAPI for standard HTTP/templates and Socket.IO for real-time events
    combined_app = socketio.ASGIApp(sio, app)

    return combined_app

# Expose the ASGI application for Uvicorn
app = create_app()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("server:app", host="0.0.0.0", port=8000, reload=True)