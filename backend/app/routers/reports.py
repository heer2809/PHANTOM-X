import os
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.reporting.pdf_generator import pdf_generator, REPORTS_DIR

router = APIRouter(prefix="/api/reports", tags=["Reports"])

@router.post("/generate-pdf")
def generate_pdf_report(db: Session = Depends(get_db)):
    try:
        filename = pdf_generator.generate_report(db)
        return {
            "success": True,
            "filename": filename,
            "download_url": f"/api/reports/download/{filename}"
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to generate PDF: {e}")

@router.get("/download/{filename}")
def download_pdf(filename: str):
    filepath = REPORTS_DIR / filename
    if not filepath.exists():
        raise HTTPException(status_code=404, detail="Report file not found")
    return FileResponse(
        path=str(filepath),
        filename=filename,
        media_type="application/pdf"
    )

@router.get("/list")
def list_reports():
    files = []
    for f in REPORTS_DIR.glob("*.pdf"):
        files.append({
            "filename": f.name,
            "size_bytes": f.stat().st_size,
            "created_at": f.stat().st_ctime,
            "download_url": f"/api/reports/download/{f.name}"
        })
    files.sort(key=lambda x: x["created_at"], reverse=True)
    return files
