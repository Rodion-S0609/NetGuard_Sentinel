from datetime import datetime

from pydantic import BaseModel, ConfigDict


class CaptureOut(BaseModel):
    id: int
    filename: str
    status: str
    total_packets: int
    uploaded_at: datetime

    model_config = ConfigDict(from_attributes=True)
