from datetime import datetime, timezone
from enum import Enum
import math
import os
import re
from typing import Optional
from urllib.parse import urlparse
from uuid import uuid4

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

load_dotenv()

APP_ENV = os.getenv("APP_ENV", "development")
API_PREFIX = os.getenv("API_PREFIX", "/api/v1")

app = FastAPI(
    title="SentinelGuard API",
    description="API backend de ciberseguridad para auditoría de headers HTTP, evaluación de contraseñas y registro de eventos.",
    version="1.0.0",
)


class Severity(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class HeaderAuditRequest(BaseModel):
    target_url: Optional[str] = Field(default=None, max_length=500)
    headers: dict[str, str] = Field(default_factory=dict)


class HeaderAuditResponse(BaseModel):
    score: int
    grade: str
    missing_headers: list[str]
    present_headers: list[str]
    recommendations: list[str]


class PasswordAuditRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=256)


class PasswordAuditResponse(BaseModel):
    length: int
    entropy_bits: float
    strength: str
    findings: list[str]


class SecurityEventCreate(BaseModel):
    source_ip: str = Field(..., min_length=7, max_length=45)
    event_type: str = Field(..., min_length=3, max_length=80)
    severity: Severity = Severity.medium
    details: Optional[str] = Field(default=None, max_length=500)


class SecurityEvent(BaseModel):
    id: str
    source_ip: str
    event_type: str
    severity: Severity
    details: Optional[str]
    recorded_at: datetime


SECURITY_HEADERS = {
    "strict-transport-security": "Fuerza conexiones HTTPS (HSTS) y reduce ataques downgrade.",
    "content-security-policy": "Limita fuentes de scripts y recursos para mitigar XSS e inyección.",
    "x-content-type-options": "Evita MIME-sniffing (usar valor 'nosniff').",
    "x-frame-options": "Ayuda a prevenir ataques de clickjacking en iframes.",
    "referrer-policy": "Controla cuánta información de referencia se envía entre orígenes.",
}

COMMON_WEAK_PATTERNS = [
    r"(?i)password",
    r"(?i)admin",
    r"(?i)qwerty",
    r"(?i)123456",
    r"(?i)letmein",
    r"(?i)welcome",
]

EVENTS_STORE: list[SecurityEvent] = []


def _calculate_entropy(secret: str) -> float:
    if not secret:
        return 0.0
    charset_size = 0
    if re.search(r"[a-z]", secret):
        charset_size += 26
    if re.search(r"[A-Z]", secret):
        charset_size += 26
    if re.search(r"[0-9]", secret):
        charset_size += 10
    if re.search(r"[^a-zA-Z0-9]", secret):
        charset_size += 32
    if charset_size == 0:
        return 0.0
    return round(len(secret) * math.log2(charset_size), 2)


@app.get("/health", tags=["System"])
def health_check() -> dict[str, str]:
    """Verifica el estado operativo del servicio."""
    return {"status": "ok", "service": "SentinelGuard API", "environment": APP_ENV}


@app.post(f"{API_PREFIX}/audit/headers", response_model=HeaderAuditResponse, tags=["Auditing"])
def audit_headers(payload: HeaderAuditRequest) -> HeaderAuditResponse:
    """Evalúa cabeceras de seguridad HTTP y calcula una calificación de protección."""
    if payload.target_url:
        parsed = urlparse(payload.target_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid target_url. Provide a valid http or https URL.",
            )

    normalized_headers = {k.lower().strip(): v.strip() for k, v in payload.headers.items()}
    missing: list[str] = []
    present: list[str] = []
    recommendations: list[str] = []

    for header_name, guidance in SECURITY_HEADERS.items():
        if header_name in normalized_headers and normalized_headers[header_name]:
            present.append(header_name)
        else:
            missing.append(header_name)
            recommendations.append(f"Configurar '{header_name}': {guidance}")

    score = max(0, 100 - (len(missing) * 20))
    if score >= 80:
        grade = "A"
    elif score >= 60:
        grade = "B"
    elif score >= 40:
        grade = "C"
    else:
        grade = "D"

    return HeaderAuditResponse(
        score=score,
        grade=grade,
        missing_headers=missing,
        present_headers=present,
        recommendations=recommendations,
    )


@app.post(f"{API_PREFIX}/audit/password", response_model=PasswordAuditResponse, tags=["Auditing"])
def audit_password(payload: PasswordAuditRequest) -> PasswordAuditResponse:
    """Analiza la entropía y complejidad de una contraseña sin almacenarla."""
    pwd = payload.password
    entropy = _calculate_entropy(pwd)
    findings: list[str] = []

    if len(pwd) < 12:
        findings.append("Longitud menor a 12 caracteres; se recomienda 12+ o frases largas.")
    if not re.search(r"[A-Z]", pwd):
        findings.append("No contiene letras mayúsculas.")
    if not re.search(r"[a-z]", pwd):
        findings.append("No contiene letras minúsculas.")
    if not re.search(r"[0-9]", pwd):
        findings.append("No contiene números.")
    if not re.search(r"[^a-zA-Z0-9]", pwd):
        findings.append("No contiene caracteres especiales.")

    for pattern in COMMON_WEAK_PATTERNS:
        if re.search(pattern, pwd):
            findings.append("Coincide con patrones o palabras comunes frecuentes.")
            break

    if entropy >= 75 and len(pwd) >= 12 and not findings:
        strength = "strong"
    elif entropy >= 50 and len(pwd) >= 8:
        strength = "moderate"
    else:
        strength = "weak"

    return PasswordAuditResponse(
        length=len(pwd),
        entropy_bits=entropy,
        strength=strength,
        findings=findings,
    )


@app.post(
    f"{API_PREFIX}/events",
    response_model=SecurityEvent,
    status_code=status.HTTP_201_CREATED,
    tags=["Events"],
)
def create_security_event(payload: SecurityEventCreate, request: Request) -> SecurityEvent:
    """Registra un evento o alerta de seguridad validando el formato de IP."""
    ip_clean = payload.source_ip.strip()
    if not re.match(r"^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]+$", ip_clean):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid source_ip format.",
        )

    client_host = request.client.host if request.client else "unknown"
    detail_text = payload.details.strip() if payload.details else None
    merged_details = (
        f"{detail_text} (reported_by={client_host})"
        if detail_text
        else f"reported_by={client_host}"
    )

    event = SecurityEvent(
        id=str(uuid4()),
        source_ip=ip_clean,
        event_type=payload.event_type.strip(),
        severity=payload.severity,
        details=merged_details[:500],
        recorded_at=datetime.now(timezone.utc),
    )
    EVENTS_STORE.append(event)
    return event


@app.get(f"{API_PREFIX}/events", response_model=list[SecurityEvent], tags=["Events"])
def list_security_events(
    severity: Optional[Severity] = None,
    source_ip: Optional[str] = Query(default=None),
) -> list[SecurityEvent]:
    """Consulta eventos de seguridad registrados con filtros por severidad o IP."""
    items = EVENTS_STORE
    if severity is not None:
        items = [e for e in items if e.severity == severity]
    if source_ip is not None:
        items = [e for e in items if e.source_ip == source_ip.strip()]
    return items


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("sentinel_guard:app", host="127.0.0.1", port=8001, reload=True)