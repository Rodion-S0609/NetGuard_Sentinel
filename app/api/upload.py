import os, tempfile
from fastapi import APIRouter, Depends, UploadFile, File, HTTPException
from sqlalchemy.orm import Session
from app.database import get_db
from app.api.auth import get_current_user
from app.models.users import User
from app.models.captures import Capture
from app.core.pcap_parser import parse_pcap_safe
from app.core.save_packets import save_packets
from app.core.detection import run_detection, save_threats
from app.core.blocking import auto_block_from_threats  # см. файл 06

router = APIRouter()

MAX_SIZE = 50 * 1024 * 1024   # 50 МБ
ALLOWED_EXT = (".pcap", ".pcapng")

@router.post("/upload")
async def upload_pcap(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    # 1. проверка расширения
    if not file.filename.lower().endswith(ALLOWED_EXT):
        raise HTTPException(400, "Разрешены только .pcap и .pcapng файлы")
    # 2. читаем файл во временный файл на диске
    content = await file.read()
    if len(content) > MAX_SIZE:
        raise HTTPException(400, "Файл слишком большой (максимум 50 МБ)")
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".pcap")
    tmp.write(content)
    tmp.close()
    # 3. создаём запись о загрузке
    capture = Capture(user_id=user.id, filename=file.filename, status="processing")
    db.add(capture)
    db.commit()
    db.refresh(capture)
    try:
        # 4. разбираем pcap
        packets = parse_pcap_safe(tmp.name)
        if not packets:
            capture.status = "error"
            db.commit()
            raise HTTPException(400, "В файле не найдено сетевых пакетов")
        # 5. сохраняем пакеты
        count = save_packets(db, capture.id, packets)
        # 6. запускаем детекцию
        threats = run_detection(packets)
        save_threats(db, capture.id, threats)
        # 7. (опционально) авто-блокировка high-угроз
        auto_block_from_threats(db, threats)
        # 8. обновляем запись
        capture.total_packets = count
        capture.status = "done"
        db.commit()
        return {
            "capture_id": capture.id,
            "total_packets": count,
            "threats_found": len(threats),
            "status": "done",
        }
    finally:
        os.unlink(tmp.name)   # удаляем временный файл

