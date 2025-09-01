"""
Modelos SQLAlchemy para o módulo de autenticação.
"""

from sqlalchemy import (
    Column, String, Text, Boolean, DateTime, 
    ForeignKey, Index
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship
from modules.shared.infrastructure.database.base_model import BaseModel


class UserSessionModel(BaseModel):
    """Modelo para sessões de usuário."""
    
    __tablename__ = "user_sessions"
    __table_args__ = {"schema": "contas"}
    
    # Foreign keys para outros módulos
    user_id = Column(
        UUID(as_uuid=True),
        ForeignKey("contas.users.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )
    tenant_id = Column(
        UUID(as_uuid=True),
        ForeignKey("contas.tenants.id"),
        nullable=False,
        index=True
    )
    
    # Session data
    session_token = Column(String(500), nullable=False, unique=True, index=True)
    refresh_token = Column(String(500), nullable=True, unique=True, index=True)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)
    
    # Tracking information
    ip_address = Column(String(45), nullable=True)  # IPv6 compatible
    user_agent = Column(Text, nullable=True)
    device_id = Column(String(255), nullable=True, index=True)
    
    # Session status
    is_active = Column(Boolean, default=True, nullable=False, index=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    revoked_reason = Column(String(255), nullable=True)
    
    # Relationships - definimos apenas o forward reference
    # Os relacionamentos reais serão definidos após todos os modelos
    # user = relationship("UserModel", back_populates="sessions")
    # tenant = relationship("TenantModel")
    
    __table_args__ = (
        Index("ix_session_user_tenant", "user_id", "tenant_id"),
        Index("ix_session_active_expires", "is_active", "expires_at"),
        Index("ix_session_device", "user_id", "device_id"),
        {"schema": "contas"}
    )
    
    def __repr__(self) -> str:
        return f"<UserSession(id={self.id}, user_id={self.user_id}, active={self.is_active})>"
    
    @property
    def is_expired(self) -> bool:
        """Verifica se a sessão está expirada."""
        from datetime import datetime, timezone
        return self.expires_at < datetime.now(timezone.utc)
    
    @property
    def is_valid(self) -> bool:
        """Verifica se a sessão é válida."""
        return self.is_active and not self.is_expired and self.revoked_at is None