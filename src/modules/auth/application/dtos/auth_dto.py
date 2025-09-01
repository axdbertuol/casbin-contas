"""
Data Transfer Objects para operações de autenticação.
"""

from datetime import datetime
from typing import Dict, Optional, Any
from uuid import UUID
from pydantic import BaseModel, EmailStr


class LoginDTO(BaseModel):
    """DTO para login de usuário."""
    email: EmailStr
    password: str
    tenant_id: Optional[UUID] = None
    device_id: Optional[str] = None
    remember_me: bool = False


class LoginResponseDTO(BaseModel):
    """DTO para resposta de login."""
    access_token: str
    refresh_token: Optional[str] = None
    token_type: str = "bearer"
    expires_in: int
    user_id: UUID
    tenant_id: Optional[UUID] = None
    permissions: Dict[str, Any] = {}


class RefreshTokenDTO(BaseModel):
    """DTO para refresh de token."""
    refresh_token: str
    tenant_id: Optional[UUID] = None


class TokenValidationDTO(BaseModel):
    """DTO para validação de token."""
    token: str
    required_permissions: Optional[Dict[str, str]] = None


class LogoutDTO(BaseModel):
    """DTO para logout."""
    session_token: Optional[str] = None
    all_devices: bool = False


class UserSessionDTO(BaseModel):
    """DTO para informações de sessão."""
    id: UUID
    user_id: UUID
    tenant_id: UUID
    device_id: Optional[str] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    is_active: bool
    expires_at: datetime
    created_at: datetime
    last_activity: Optional[datetime] = None


class ChangePasswordDTO(BaseModel):
    """DTO para mudança de senha."""
    current_password: str
    new_password: str
    revoke_all_sessions: bool = True


class ResetPasswordDTO(BaseModel):
    """DTO para reset de senha."""
    email: EmailStr
    tenant_slug: Optional[str] = None


class ConfirmPasswordResetDTO(BaseModel):
    """DTO para confirmação de reset de senha."""
    reset_token: str
    new_password: str