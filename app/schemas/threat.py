from pydantic import BaseModel, ConfigDict
from datetime import datetime

class ThreatOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)  # позволяет создавать из объекта SQLAlchemy
    id: int
    threat_type: str
    severity: str
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    description: str | None = None
    packet_count: int
    detected_at: datetime
    is_resolved: bool
