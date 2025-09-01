"""
Entidades de domínio para autenticação.
"""

from datetime import datetime, timezone, timedelta
from typing import Optional, Dict, Any, List
from uuid import UUID, uuid4
from pydantic import BaseModel, Field
from enum import Enum


class SessionStatus(str, Enum):
    """Status possíveis de uma sessão."""
    ACTIVE = "active"
    EXPIRED = "expired"
    REVOKED = "revoked"
    INVALID = "invalid"


class DeviceType(str, Enum):
    """Tipos de dispositivo."""
    BROWSER = "browser"
    MOBILE = "mobile"
    DESKTOP = "desktop"
    API = "api"
    UNKNOWN = "unknown"


class UserSession(BaseModel):
    """Entidade de domínio para sessão de usuário."""
    
    id: UUID = Field(default_factory=uuid4)
    user_id: UUID
    tenant_id: UUID
    
    # Session tokens
    session_token: str
    refresh_token: Optional[str] = None
    expires_at: datetime
    
    # Device and location tracking
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    device_id: Optional[str] = None
    device_type: DeviceType = DeviceType.UNKNOWN
    device_name: Optional[str] = None  # "Chrome on Windows", "iPhone", etc.
    
    # Geolocation (opcional)
    country_code: Optional[str] = None
    city: Optional[str] = None
    
    # Session state
    is_active: bool = True
    revoked_at: Optional[datetime] = None
    revoked_reason: Optional[str] = None
    last_activity_at: Optional[datetime] = None
    
    # Security flags
    is_remembered: bool = False  # "Remember me" flag
    requires_mfa: bool = False
    mfa_completed_at: Optional[datetime] = None
    
    # Metadata
    metadata: Dict[str, Any] = Field(default_factory=dict)
    
    # Timestamps
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: Optional[datetime] = None
    
    class Config:
        use_enum_values = True
    
    @property
    def status(self) -> SessionStatus:
        """Retorna o status atual da sessão."""
        if not self.is_active:
            return SessionStatus.REVOKED if self.revoked_at else SessionStatus.INVALID
        
        if self.is_expired:
            return SessionStatus.EXPIRED
            
        return SessionStatus.ACTIVE
    
    @property
    def is_expired(self) -> bool:
        """Verifica se a sessão está expirada."""
        now = datetime.now(timezone.utc)
        return self.expires_at <= now
    
    @property
    def is_valid(self) -> bool:
        """Verifica se a sessão ainda é válida."""
        return self.status == SessionStatus.ACTIVE
    
    @property
    def time_until_expiry(self) -> timedelta:
        """Tempo até a expiração."""
        now = datetime.now(timezone.utc)
        if self.expires_at <= now:
            return timedelta(0)
        return self.expires_at - now
    
    @property
    def session_duration(self) -> timedelta:
        """Duração total da sessão."""
        end_time = self.revoked_at or datetime.now(timezone.utc)
        return end_time - self.created_at
    
    @property
    def idle_time(self) -> Optional[timedelta]:
        """Tempo de inatividade desde a última atividade."""
        if not self.last_activity_at:
            return None
        
        now = datetime.now(timezone.utc)
        return now - self.last_activity_at
    
    def revoke(self, reason: str = "manual_revocation") -> None:
        """Revoga a sessão."""
        self.is_active = False
        self.revoked_at = datetime.now(timezone.utc)
        self.revoked_reason = reason
        self.updated_at = datetime.now(timezone.utc)
    
    def extend_expiry(self, hours: int = 24) -> None:
        """Estende o tempo de expiração da sessão."""
        if not self.is_valid:
            raise ValueError("Cannot extend expired or revoked session")
        
        self.expires_at = datetime.now(timezone.utc) + timedelta(hours=hours)
        self.updated_at = datetime.now(timezone.utc)
    
    def update_activity(
        self, 
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> None:
        """Atualiza informações de atividade da sessão."""
        self.last_activity_at = datetime.now(timezone.utc)
        
        if ip_address:
            self.ip_address = ip_address
        if user_agent:
            self.user_agent = user_agent
            
        self.updated_at = datetime.now(timezone.utc)
    
    def mark_mfa_completed(self) -> None:
        """Marca MFA como completado."""
        self.mfa_completed_at = datetime.now(timezone.utc)
        self.requires_mfa = False
        self.updated_at = datetime.now(timezone.utc)
    
    def is_same_device(self, device_id: str) -> bool:
        """Verifica se é o mesmo dispositivo."""
        return self.device_id == device_id
    
    def is_suspicious_location(self, ip_address: str, country_code: str) -> bool:
        """Verifica se a localização é suspeita."""
        # Lógica simples - em produção seria mais sofisticada
        return (
            self.country_code and 
            self.country_code != country_code and
            self.ip_address != ip_address
        )
    
    def to_dict(self) -> Dict[str, Any]:
        """Converte para dicionário para serialização."""
        return {
            "id": str(self.id),
            "user_id": str(self.user_id),
            "tenant_id": str(self.tenant_id),
            "status": self.status,
            "device_type": self.device_type,
            "device_name": self.device_name,
            "ip_address": self.ip_address,
            "country_code": self.country_code,
            "city": self.city,
            "is_remembered": self.is_remembered,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "last_activity_at": self.last_activity_at.isoformat() if self.last_activity_at else None,
            "created_at": self.created_at.isoformat(),
            "session_duration_minutes": int(self.session_duration.total_seconds() / 60)
        }


class AuthenticationAttempt(BaseModel):
    """Entidade para tentativas de autenticação."""
    
    id: UUID = Field(default_factory=uuid4)
    email: str
    tenant_id: Optional[UUID] = None
    
    # Attempt details
    success: bool
    failure_reason: Optional[str] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    
    # Security context
    country_code: Optional[str] = None
    is_suspicious: bool = False
    risk_score: float = 0.0  # 0.0 = low risk, 1.0 = high risk
    
    # Timing
    attempted_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    duration_ms: Optional[int] = None  # Tempo da tentativa em ms
    
    # Metadata
    metadata: Dict[str, Any] = Field(default_factory=dict)
    
    @property
    def is_recent(self, minutes: int = 15) -> bool:
        """Verifica se a tentativa foi recente."""
        now = datetime.now(timezone.utc)
        return (now - self.attempted_at).total_seconds() < (minutes * 60)
    
    def mark_as_suspicious(self, reason: str, risk_score: float = 0.8) -> None:
        """Marca tentativa como suspeita."""
        self.is_suspicious = True
        self.risk_score = min(risk_score, 1.0)
        self.failure_reason = f"Suspicious activity: {reason}"


class PasswordResetToken(BaseModel):
    """Entidade para tokens de reset de senha."""
    
    id: UUID = Field(default_factory=uuid4)
    user_id: UUID
    token: str
    
    # Expiration
    expires_at: datetime
    used_at: Optional[datetime] = None
    
    # Context
    requested_ip: Optional[str] = None
    requested_user_agent: Optional[str] = None
    used_ip: Optional[str] = None
    
    # Status
    is_active: bool = True
    
    # Timestamps
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    
    @property
    def is_expired(self) -> bool:
        """Verifica se o token está expirado."""
        return datetime.now(timezone.utc) > self.expires_at
    
    @property
    def is_used(self) -> bool:
        """Verifica se o token já foi usado."""
        return self.used_at is not None
    
    @property
    def is_valid(self) -> bool:
        """Verifica se o token é válido."""
        return self.is_active and not self.is_expired and not self.is_used
    
    def mark_as_used(self, ip_address: Optional[str] = None) -> None:
        """Marca token como usado."""
        if not self.is_valid:
            raise ValueError("Token is not valid for use")
        
        self.used_at = datetime.now(timezone.utc)
        self.used_ip = ip_address
        self.is_active = False