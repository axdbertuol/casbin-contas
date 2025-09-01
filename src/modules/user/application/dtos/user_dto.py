"""
Data Transfer Objects para operações de usuário.
"""

from datetime import datetime
from typing import Dict, Optional, Any, List
from uuid import UUID
from pydantic import BaseModel, EmailStr, Field


class UserCreateDTO(BaseModel):
    """DTO para criação de usuário."""
    email: EmailStr
    name: str
    password: str = Field(min_length=8)
    cpf: Optional[str] = None
    phone: Optional[str] = None
    primary_tenant_id: Optional[UUID] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    send_welcome_email: bool = True


class UserUpdateDTO(BaseModel):
    """DTO para atualização de usuário."""
    name: Optional[str] = None
    phone: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None
    is_active: Optional[bool] = None
    primary_tenant_id: Optional[UUID] = None


class UserResponseDTO(BaseModel):
    """DTO para resposta com dados do usuário."""
    id: UUID
    email: EmailStr
    name: str
    cpf: Optional[str] = None
    phone: Optional[str] = None
    is_active: bool
    is_verified: bool
    primary_tenant_id: Optional[UUID] = None
    metadata: Dict[str, Any]
    last_login_at: Optional[datetime] = None
    password_changed_at: Optional[datetime] = None
    created_at: datetime
    updated_at: Optional[datetime] = None


class UserSearchDTO(BaseModel):
    """DTO para busca de usuários."""
    query: Optional[str] = None
    email: Optional[EmailStr] = None
    name: Optional[str] = None
    cpf: Optional[str] = None
    tenant_id: Optional[UUID] = None
    is_active: Optional[bool] = None
    is_verified: Optional[bool] = None
    created_after: Optional[datetime] = None
    created_before: Optional[datetime] = None
    limit: int = Field(default=50, ge=1, le=100)
    offset: int = Field(default=0, ge=0)
    sort_by: str = Field(default="created_at")
    sort_order: str = Field(default="desc", regex="^(asc|desc)$")


class UserListResponseDTO(BaseModel):
    """DTO para resposta de lista de usuários."""
    users: List[UserResponseDTO]
    total_count: int
    limit: int
    offset: int
    has_more: bool


class UserProfileDTO(BaseModel):
    """DTO para perfil do usuário."""
    id: UUID
    email: EmailStr
    name: str
    cpf: Optional[str] = None
    phone: Optional[str] = None
    primary_tenant_id: Optional[UUID] = None
    metadata: Dict[str, Any]
    last_login_at: Optional[datetime] = None
    created_at: datetime
    # Dados de tenant se aplicável
    tenant_name: Optional[str] = None
    tenant_slug: Optional[str] = None


class UserVerificationDTO(BaseModel):
    """DTO para verificação de usuário."""
    email: EmailStr
    verification_code: Optional[str] = None


class UserInviteDTO(BaseModel):
    """DTO para convite de usuário."""
    email: EmailStr
    name: str
    tenant_id: UUID
    role: str = "viewer"
    message: Optional[str] = None
    expires_in_hours: int = Field(default=72, ge=1, le=168)  # Max 7 dias


class UserBulkCreateDTO(BaseModel):
    """DTO para criação em lote de usuários."""
    users: List[UserCreateDTO] = Field(max_items=100)
    tenant_id: UUID
    default_role: str = "viewer"
    send_welcome_emails: bool = True


class UserBulkResponseDTO(BaseModel):
    """DTO para resposta de criação em lote."""
    created_users: List[UserResponseDTO]
    failed_users: List[Dict[str, str]]  # email -> error message
    total_attempted: int
    total_created: int
    total_failed: int


class UserStatisticsDTO(BaseModel):
    """DTO para estatísticas de usuários."""
    total_users: int
    active_users: int
    verified_users: int
    users_last_30_days: int
    users_by_tenant: Dict[str, int]  # tenant_id -> count
    users_by_month: Dict[str, int]  # YYYY-MM -> count