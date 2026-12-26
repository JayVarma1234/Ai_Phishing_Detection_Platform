from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from .config.database import Base, SessionLocal, engine
from .config.settings import get_settings
from .controllers.auth_controller import seed_admin
from .routes import admin, auth, dashboard, reports, scans

settings = get_settings()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings.validate_for_production()
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        seed_admin(db)
    yield


app = FastAPI(title="AI Phishing Detection Platform", version="1.0.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.cors_origins.split(",") if o.strip()],
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if not request.url.path.startswith(("/docs", "/redoc")):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'"
        )
    if request.url.path.startswith("/api"):
        response.headers["Cache-Control"] = "no-store"
    return response


for module in (auth, scans, dashboard, reports, admin):
    app.include_router(module.router)


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "virustotal": bool(settings.virustotal_api_key),
        "safe_browsing": bool(settings.safe_browsing_api_key),
    }


# In production the built React app is served by this same process.
static = Path(settings.static_dir).resolve()
if static.is_dir():
    @app.get("/{path:path}", include_in_schema=False)
    def frontend(path: str):
        if path == "api" or path.startswith("api/"):
            raise HTTPException(404, "Not found")
        file = (static / path).resolve()
        if path and file.is_file() and file.is_relative_to(static):
            return FileResponse(file)
        return FileResponse(static / "index.html")
