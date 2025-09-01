"""
Modelos SQLAlchemy para o módulo de usuários.
"""

from sqlalchemy import (
    Column, String, Text, Boolean, DateTime, 
    ForeignKey, Index, JSON
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship
from modules.shared.infrastructure.database.base_model import BaseModel


class UserModel(BaseModel):
    """Modelo para usuários - apenas dados de identidade."""
    
    __tablename__ = "users"
    __table_args__ = {"schema": "contas"}
    
    # Basic identity information
    email = Column(String(255), nullable=False, unique=True, index=True)
    name = Column(String(255), nullable=False, index=True)
    cpf = Column(String(11), nullable=True, unique=True, index=True)
    phone = Column(String(20), nullable=True)
    
    # Authentication fields (managed by auth module)
    hashed_password = Column(String(255), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False, index=True)
    is_verified = Column(Boolean, default=False, nullable=False, index=True)
    
    # Multi-tenant relationship
    primary_tenant_id = Column(
        UUID(as_uuid=True),
        ForeignKey("contas.tenants.id"),
        nullable=True,
        index=True
    )
    
    # Metadata and tracking
    metadata = Column(JSON, nullable=False, default={})
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    password_changed_at = Column(DateTime(timezone=True), nullable=True)
    
    # Email verification
    email_verified_at = Column(DateTime(timezone=True), nullable=True)
    verification_token = Column(String(255), nullable=True, unique=True)
    
    # Password reset
    password_reset_token = Column(String(255), nullable=True, unique=True)
    password_reset_expires = Column(DateTime(timezone=True), nullable=True)
    
    # Soft delete support
    deleted_at = Column(DateTime(timezone=True), nullable=True, index=True)
    deleted_by = Column(UUID(as_uuid=True), nullable=True)
    
    # Relationships - forward references
    # primary_tenant = relationship("TenantModel", foreign_keys=[primary_tenant_id])
    # sessions = relationship("UserSessionModel", back_populates="user", cascade="all, delete-orphan")
    # user_tenants = relationship("UserTenantModel", back_populates="user", cascade="all, delete-orphan")
    
    __table_args__ = (
        Index("ix_user_email_active", "email", "is_active"),
        Index("ix_user_name_active", "name", "is_active"),
        Index("ix_user_cpf_active", "cpf", "is_active"),
        Index("ix_user_verified", "is_verified"),
        Index("ix_user_deleted", "deleted_at"),
        {"schema": "contas"}
    )
    
    def __repr__(self) -> str:
        return f"<User(id={self.id}, email={self.email}, active={self.is_active})>"
    
    @property
    def is_deleted(self) -> bool:
        """Verifica se o usuário foi soft deleted."""
        return self.deleted_at is not None
    
    @property
    def full_name(self) -> str:
        """Retorna o nome completo do usuário."""
        return self.name.strip()
    
    @property
    def display_name(self) -> str:
        """Nome para exibição."""
        return self.full_name or self.email.split('@')[0]
    
    def soft_delete(self, deleted_by_user_id=None):
        """Marca o usuário como deletado."""
        from datetime import datetime, timezone
        self.deleted_at = datetime.now(timezone.utc)
        self.deleted_by = deleted_by_user_id
        self.is_active = False
    
    def restore(self):
        """Restaura usuário soft deleted."""
        self.deleted_at = None
        self.deleted_by = None
        self.is_active = True