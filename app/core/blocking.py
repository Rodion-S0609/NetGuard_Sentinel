from sqlalchemy.orm import Session
from app.models.blocked_ips import BlockedIP

def is_blocked(db: Session, ip: str) -> bool:
    """Проверяет, есть ли IP в блок-листе."""
    return db.query(BlockedIP).filter(BlockedIP.ip_address == ip).first() is not None

def block_ip(db: Session, ip: str, reason: str = "",
             user_id: int | None = None, is_auto: bool = False) -> BlockedIP | None:
    """
    Добавляет IP в блок-лист. Если уже заблокирован — ничего не делает.
    :return: созданная запись или None (если уже был)
    """
    if not ip:
        return None
    if is_blocked(db, ip):
        return None  # уже заблокирован — не дублируем
    record = BlockedIP(
        ip_address=ip,
        reason=reason,
        blocked_by=user_id,
        is_auto=is_auto,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    # Уровень 2 (опционально): применить к firewall
    # apply_firewall_block(ip)  # см. раздел 6

    return record

def unblock_ip(db: Session, block_id: int) -> bool:
    """Удаляет IP из блок-листа по id записи."""
    record = db.query(BlockedIP).get(block_id)
    if not record:
        return False

    # Уровень 2 (опционально): снять блок с firewall
    # remove_firewall_block(record.ip_address)

    db.delete(record)
    db.commit()
    return True

def auto_block_from_threats(db: Session, threats: list[dict]) -> int:
    """
    Автоматически блокирует источники высокоопасных угроз.
    Вызывается после детекции (см. эндпоинт upload).
    :return: сколько IP заблокировано
    """
    blocked_count = 0
    for t in threats:
        # авто-блок только для high и только если известен src_ip
        if t["severity"] == "high" and t.get("src_ip"):
            reason = f"Авто-блок: {t['threat_type']} — {t.get('description', '')[:150]}"
            result = block_ip(
                db, ip=t["src_ip"], reason=reason,
                user_id=None, is_auto=True,
            )
            if result:
                blocked_count += 1
    return blocked_count
