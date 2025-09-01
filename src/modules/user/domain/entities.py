"""
Entidades de domínio para gerenciamento de usuários.
"""

from datetime import datetime, timezone
from typing import Optional, Dict, Any, List
from uuid import UUID, uuid4
from pydantic import BaseModel, Field, EmailStr, validator
from enum import Enum


class UserStatus(str, Enum):
    """Status possíveis de um usuário."""
    ACTIVE = "active"
    INACTIVE = "inactive"
    PENDING = "pending"
    SUSPENDED = "suspended"
    DELETED = "deleted"


class VerificationStatus(str, Enum):
    """Status de verificação."""
    UNVERIFIED = "unverified"
    VERIFIED = "verified"
    PENDING_VERIFICATION = "pending_verification"
    VERIFICATION_EXPIRED = "verification_expired"


class User(BaseModel):
    """Entidade de domínio para usuário."""
    
    id: UUID = Field(default_factory=uuid4)
    email: EmailStr
    name: str
    cpf: Optional[str] = None
    phone: Optional[str] = None
    
    # Status tracking
    status: UserStatus = UserStatus.PENDING
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    
    # Email verification
    email_verified_at: Optional[datetime] = None
    verification_token: Optional[str] = None
    verification_expires_at: Optional[datetime] = None
    
    # Multi-tenant relationship
    primary_tenant_id: Optional[UUID] = None
    
    # Metadata
    metadata: Dict[str, Any] = Field(default_factory=dict)
    last_login_at: Optional[datetime] = None
    password_changed_at: Optional[datetime] = None
    
    # Account timestamps
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: Optional[datetime] = None
    deleted_at: Optional[datetime] = None
    deleted_by: Optional[UUID] = None
    
    class Config:
        use_enum_values = True
    
    @validator('cpf')
    def validate_cpf(cls, v):
        """Valida formato do CPF."""
        if not v:
            return v
        
        # Remove caracteres não numéricos
        cpf_numbers = ''.join(filter(str.isdigit, v))
        
        if len(cpf_numbers) != 11:
            raise ValueError('CPF deve ter 11 dígitos')
        
        # Verifica se todos os dígitos são iguais
        if cpf_numbers == cpf_numbers[0] * 11:
            raise ValueError('CPF inválido')
        
        return cpf_numbers
    
    @property
    def casbin_subject(self) -> str:
        """Identifier for Casbin policies."""
        return f"user:{self.id}"
    
    @property
    def full_name(self) -> str:
        """Nome completo do usuário."""
        return self.name.strip()
    
    @property
    def display_name(self) -> str:
        """Nome para exibição."""
        return self.full_name or self.email.split('@')[0]
    
    @property
    def is_active(self) -> bool:
        """Verifica se usuário está ativo."""
        return self.status == UserStatus.ACTIVE
    
    @property
    def is_verified(self) -> bool:
        """Verifica se usuário está verificado."""
        return self.verification_status == VerificationStatus.VERIFIED
    
    @property
    def is_deleted(self) -> bool:
        """Verifica se usuário foi deletado."""
        return self.status == UserStatus.DELETED or self.deleted_at is not None
    
    @property
    def is_suspended(self) -> bool:
        """Verifica se usuário está suspenso."""
        return self.status == UserStatus.SUSPENDED
    
    @property
    def can_login(self) -> bool:
        """Verifica se usuário pode fazer login."""
        return self.is_active and self.is_verified and not self.is_suspended
    
    @property
    def formatted_cpf(self) -> Optional[str]:
        """CPF formatado para exibição."""
        if not self.cpf:
            return None
        
        cpf = self.cpf
        return f"{cpf[:3]}.{cpf[3:6]}.{cpf[6:9]}-{cpf[9:]}"
    
    @property
    def verification_expired(self) -> bool:
        """Verifica se token de verificação está expirado."""
        if not self.verification_expires_at:
            return False
        return datetime.now(timezone.utc) > self.verification_expires_at
    
    def activate(self) -> None:
        """Ativa o usuário."""
        self.status = UserStatus.ACTIVE
        self.updated_at = datetime.now(timezone.utc)
    
    def deactivate(self) -> None:
        """Desativa o usuário."""
        self.status = UserStatus.INACTIVE
        self.updated_at = datetime.now(timezone.utc)
    
    def suspend(self, reason: str = "manual_suspension") -> None:
        """Suspende o usuário."""
        self.status = UserStatus.SUSPENDED
        self.metadata["suspension_reason"] = reason
        self.metadata["suspended_at"] = datetime.now(timezone.utc).isoformat()
        self.updated_at = datetime.now(timezone.utc)
    
    def verify_email(self) -> None:
        """Marca o email como verificado."""
        self.verification_status = VerificationStatus.VERIFIED
        self.email_verified_at = datetime.now(timezone.utc)
        self.verification_token = None
        self.verification_expires_at = None
        
        # Ativa usuário automaticamente após verificação
        if self.status == UserStatus.PENDING:
            self.status = UserStatus.ACTIVE
        
        self.updated_at = datetime.now(timezone.utc)
    
    def request_email_verification(self, token: str, expires_hours: int = 24) -> None:
        """Solicita verificação de email."""
        from datetime import timedelta
        
        self.verification_token = token
        self.verification_expires_at = datetime.now(timezone.utc) + timedelta(hours=expires_hours)
        self.verification_status = VerificationStatus.PENDING_VERIFICATION
        self.updated_at = datetime.now(timezone.utc)
    
    def expire_verification(self) -> None:
        """Marca verificação como expirada."""
        self.verification_status = VerificationStatus.VERIFICATION_EXPIRED
        self.verification_token = None
        self.verification_expires_at = None
        self.updated_at = datetime.now(timezone.utc)
    
    def update_last_login(self) -> None:
        """Atualiza timestamp do último login."""
        self.last_login_at = datetime.now(timezone.utc)
        self.updated_at = datetime.now(timezone.utc)
    
    def update_profile(
        self,
        name: Optional[str] = None,
        phone: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None
    ) -> None:
        """Atualiza dados do perfil."""
        if name:
            self.name = name
        if phone is not None:  # Permite string vazia para limpar
            self.phone = phone
        if metadata:
            self.metadata.update(metadata)
        
        self.updated_at = datetime.now(timezone.utc)
    
    def soft_delete(self, deleted_by_user_id: Optional[UUID] = None) -> None:
        """Marca usuário como deletado (soft delete)."""
        self.status = UserStatus.DELETED
        self.deleted_at = datetime.now(timezone.utc)
        self.deleted_by = deleted_by_user_id
        self.updated_at = datetime.now(timezone.utc)
    
    def restore(self) -> None:
        """Restaura usuário soft deleted."""
        if self.status != UserStatus.DELETED:
            raise ValueError("User is not deleted")
        
        self.status = UserStatus.ACTIVE
        self.deleted_at = None
        self.deleted_by = None
        self.updated_at = datetime.now(timezone.utc)
    
    def to_dict(self) -> Dict[str, Any]:
        """Converte para dicionário para serialização."""
        return {
            "id": str(self.id),
            "email": self.email,
            "name": self.name,
            "cpf": self.formatted_cpf,
            "phone": self.phone,
            "status": self.status,
            "verification_status": self.verification_status,
            "is_active": self.is_active,
            "is_verified": self.is_verified,
            "primary_tenant_id": str(self.primary_tenant_id) if self.primary_tenant_id else None,
            "last_login_at": self.last_login_at.isoformat() if self.last_login_at else None,
            "created_at": self.created_at.isoformat(),
            "email_verified_at": self.email_verified_at.isoformat() if self.email_verified_at else None
        }


class UserProfile(BaseModel):
    """Entidade para perfil estendido do usuário."""
    
    id: UUID = Field(default_factory=uuid4)
    user_id: UUID
    
    # Extended profile information
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    middle_name: Optional[str] = None
    display_name: Optional[str] = None
    
    # Contact information
    alternative_email: Optional[EmailStr] = None
    mobile_phone: Optional[str] = None
    work_phone: Optional[str] = None
    
    # Personal information
    birth_date: Optional[datetime] = None
    gender: Optional[str] = None
    nationality: Optional[str] = None
    
    # Address
    address_line1: Optional[str] = None
    address_line2: Optional[str] = None
    city: Optional[str] = None
    state: Optional[str] = None
    postal_code: Optional[str] = None
    country_code: Optional[str] = None
    
    # Professional information
    job_title: Optional[str] = None
    department: Optional[str] = None
    company: Optional[str] = None
    bio: Optional[str] = None
    
    # Preferences
    language: str = "pt-BR"
    timezone: str = "America/Sao_Paulo"
    date_format: str = "DD/MM/YYYY"
    time_format: str = "24h"
    
    # Social and professional links
    website: Optional[str] = None
    linkedin_url: Optional[str] = None
    github_url: Optional[str] = None
    
    # Profile status
    is_public: bool = False
    profile_completed: bool = False
    
    # Avatar and media
    avatar_url: Optional[str] = None
    banner_url: Optional[str] = None
    
    # Metadata
    metadata: Dict[str, Any] = Field(default_factory=dict)
    
    # Timestamps
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: Optional[datetime] = None
    
    @property
    def full_name(self) -> str:
        """Nome completo baseado nos campos de nome."""
        parts = [self.first_name, self.middle_name, self.last_name]
        return " ".join(filter(None, parts))
    
    @property
    def completion_percentage(self) -> float:
        """Percentual de completude do perfil."""
        required_fields = [
            self.first_name, self.last_name, self.mobile_phone,
            self.birth_date, self.city, self.job_title
        ]
        
        completed_count = sum(1 for field in required_fields if field)
        return (completed_count / len(required_fields)) * 100
    
    def mark_as_completed(self) -> None:
        """Marca perfil como completado."""
        self.profile_completed = True
        self.updated_at = datetime.now(timezone.utc)
    
    def update_preferences(
        self,
        language: Optional[str] = None,
        timezone: Optional[str] = None,
        date_format: Optional[str] = None,
        time_format: Optional[str] = None
    ) -> None:
        """Atualiza preferências do usuário."""
        if language:
            self.language = language
        if timezone:
            self.timezone = timezone
        if date_format:
            self.date_format = date_format
        if time_format:
            self.time_format = time_format
        
        self.updated_at = datetime.now(timezone.utc)


class EmailVerificationRequest(BaseModel):
    """Entidade para solicitações de verificação de email."""
    
    id: UUID = Field(default_factory=uuid4)
    user_id: UUID
    email: EmailStr
    token: str
    
    # Request context
    requested_ip: Optional[str] = None
    user_agent: Optional[str] = None
    
    # Status
    is_used: bool = False
    used_at: Optional[datetime] = None
    expires_at: datetime
    
    # Timestamps
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    
    @property
    def is_expired(self) -> bool:
        """Verifica se o token está expirado."""
        return datetime.now(timezone.utc) > self.expires_at
    
    @property
    def is_valid(self) -> bool:
        """Verifica se o token é válido."""
        return not self.is_used and not self.is_expired
    
    def mark_as_used(self) -> None:
        """Marca token como usado."""
        if not self.is_valid:
            raise ValueError("Token is not valid for use")
        
        self.is_used = True
        self.used_at = datetime.now(timezone.utc)