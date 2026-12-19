from fastapi import FastAPI, Depends, HTTPException
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from  app.database import get_db  # поправь путь под свой проект
from app.api import admin, auth, blocked, captures, stats, threats, upload
# from app.web import pages
from pathlib import Path

app = FastAPI(title="NetGuard Sentinel", version="1.0")

# статика (css, js) для Dashboard
BASE_DIR = Path(__file__).resolve().parent
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")

# подключаем группы эндпоинтов (роутеры)
app.include_router(auth.router,    prefix="/api/auth",    tags=["auth"])
app.include_router(upload.router,  prefix="/api",         tags=["upload"])
app.include_router(threats.router, prefix="/api",         tags=["threats"])
app.include_router(stats.router,   prefix="/api",         tags=["stats"])
app.include_router(blocked.router, prefix="/api",         tags=["blocked"])
app.include_router(admin.router,   prefix="/api",         tags=["admin"])
# app.include_router(pages.router, tags=["pages"])   # HTML-страницы (login, dashboard) — без /api

@app.get("/health")
def health():
    """Проверка, что сервер жив."""
    return {"status": "ok"}
    
@app.get("/health/db")
def health_db(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        raise HTTPException(status_code=503, detail="database unavailable")
    return {"status": "ok"}    
      