"""
Пример 4: Загрузка файлов + простой калькулятор
Фичи: multipart/form-data, UploadFile, path-операции
"""

from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import uvicorn

app = FastAPI(title="Misc API", version="1.0.0")


# ── Калькулятор ──────────────────────────────────────────────

class CalcRequest(BaseModel):
    a: float
    b: float

@app.post("/calc/add")
def add(req: CalcRequest):
    return {"result": req.a + req.b}

@app.post("/calc/subtract")
def subtract(req: CalcRequest):
    return {"result": req.a - req.b}

@app.post("/calc/multiply")
def multiply(req: CalcRequest):
    return {"result": req.a * req.b}

@app.post("/calc/divide")
def divide(req: CalcRequest):
    if req.b == 0:
        raise HTTPException(status_code=400, detail="Деление на ноль невозможно")
    return {"result": req.a / req.b}


# ── Загрузка файлов ──────────────────────────────────────────

ALLOWED_TYPES = {"image/jpeg", "image/png", "text/plain", "application/pdf"}
MAX_SIZE_MB   = 5


@app.post("/upload")
async def upload_file(file: UploadFile = File(...)):
    """Загрузить файл (макс. 5 МБ, разрешённые типы: jpg/png/txt/pdf)"""
    if file.content_type not in ALLOWED_TYPES:
        raise HTTPException(
            status_code=415,
            detail=f"Тип файла '{file.content_type}' не поддерживается. "
                   f"Разрешены: {', '.join(ALLOWED_TYPES)}"
        )
    contents = await file.read()
    size_mb = len(contents) / (1024 * 1024)
    if size_mb > MAX_SIZE_MB:
        raise HTTPException(
            status_code=413,
            detail=f"Файл слишком большой: {size_mb:.2f} МБ (максимум {MAX_SIZE_MB} МБ)"
        )
    return {
        "filename":     file.filename,
        "content_type": file.content_type,
        "size_bytes":   len(contents),
        "size_mb":      round(size_mb, 3),
    }


@app.post("/upload/multiple")
async def upload_multiple(files: list[UploadFile] = File(...)):
    """Загрузить несколько файлов сразу"""
    results = []
    for f in files:
        data = await f.read()
        results.append({
            "filename":   f.filename,
            "size_bytes": len(data),
        })
    return {"uploaded": results, "total": len(results)}


# ── Health-check ─────────────────────────────────────────────

@app.get("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8004)
