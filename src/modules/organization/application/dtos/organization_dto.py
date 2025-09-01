"""
Data Transfer Objects para operações organizacionais.
"""

from datetime import datetime
from typing import Dict, Optional, Any, List
from uuid import UUID
from pydantic import BaseModel, Field


# === TENANT DTOs ===

class TenantCreateDTO(BaseModel):
    """DTO para criação de tenant."""
    name: str = Field(min_length=2, max_length=255)
    slug: str = Field(min_length=2, max_length=100, regex="^[a-z0-9-]+$")
    description: Optional[str] = None
    plan_type: str = Field(default="free")
    max_users: Optional[int] = Field(default=None, ge=1)
    max_storage_gb: Optional[int] = Field(default=None, ge=1)
    features: List[str] = Field(default_factory=list)
    settings: Dict[str, Any] = Field(default_factory=dict)


class TenantUpdateDTO(BaseModel):
    """DTO para atualização de tenant."""
    name: Optional[str] = Field(default=None, min_length=2, max_length=255)
    description: Optional[str] = None
    settings: Optional[Dict[str, Any]] = None
    features: Optional[List[str]] = None
    max_users: Optional[int] = Field(default=None, ge=0)
    max_storage_gb: Optional[int] = Field(default=None, ge=0)
    plan_type: Optional[str] = None


class TenantResponseDTO(BaseModel):
    """DTO para resposta com dados do tenant."""
    id: UUID
    name: str
    slug: str
    description: Optional[str] = None
    is_active: bool
    settings: Dict[str, Any]
    features: List[str]
    max_users: Optional[int] = None
    max_storage_gb: Optional[int] = None
    plan_type: str
    trial_ends_at: Optional[datetime] = None
    metadata: Dict[str, Any]
    created_at: datetime
    updated_at: Optional[datetime] = None
    
    # Dados agregados (podem ser preenchidos opcionalmente)
    user_count: Optional[int] = None
    storage_used_gb: Optional[float] = None
    is_trial_active: Optional[bool] = None


# === USER-TENANT DTOs ===

class UserTenantCreateDTO(BaseModel):
    """DTO para adicionar usuário ao tenant."""
    user_id: UUID
    tenant_id: UUID
    department: Optional[str] = None
    job_title: Optional[str] = None
    manager_id: Optional[UUID] = None
    cost_center: Optional[str] = None
    location: Optional[str] = None
    employment_type: Optional[str] = None
    invited_by: Optional[UUID] = None


class UserTenantUpdateDTO(BaseModel):
    """DTO para atualizar relação usuário-tenant."""
    department: Optional[str] = None
    job_title: Optional[str] = None
    manager_id: Optional[UUID] = None
    cost_center: Optional[str] = None
    location: Optional[str] = None
    employment_type: Optional[str] = None
    status: Optional[str] = Field(default=None, regex="^(active|suspended|removed)$")


class UserTenantResponseDTO(BaseModel):
    """DTO para resposta da relação usuário-tenant."""
    id: UUID
    user_id: UUID
    tenant_id: UUID
    status: str
    department: Optional[str] = None
    job_title: Optional[str] = None
    manager_id: Optional[UUID] = None
    cost_center: Optional[str] = None
    location: Optional[str] = None
    employment_type: Optional[str] = None
    joined_at: datetime
    invited_by: Optional[UUID] = None
    created_at: datetime
    updated_at: Optional[datetime] = None
    
    # Dados relacionados (podem ser preenchidos)
    user_name: Optional[str] = None
    user_email: Optional[str] = None
    tenant_name: Optional[str] = None
    manager_name: Optional[str] = None


# === DEPARTMENT DTOs ===

class DepartmentCreateDTO(BaseModel):
    """DTO para criação de departamento."""
    tenant_id: UUID
    name: str = Field(min_length=2, max_length=255)
    description: Optional[str] = None
    parent_department_id: Optional[UUID] = None
    manager_id: Optional[UUID] = None
    cost_center: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class DepartmentUpdateDTO(BaseModel):
    """DTO para atualização de departamento."""
    name: Optional[str] = Field(default=None, min_length=2, max_length=255)
    description: Optional[str] = None
    parent_department_id: Optional[UUID] = None
    manager_id: Optional[UUID] = None
    cost_center: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None


class DepartmentResponseDTO(BaseModel):
    """DTO para resposta de departamento."""
    id: UUID
    tenant_id: UUID
    name: str
    description: Optional[str] = None
    parent_department_id: Optional[UUID] = None
    manager_id: Optional[UUID] = None
    cost_center: Optional[str] = None
    metadata: Dict[str, Any]
    created_at: datetime
    updated_at: Optional[datetime] = None
    
    # Dados relacionados
    parent_department_name: Optional[str] = None
    manager_name: Optional[str] = None
    employee_count: Optional[int] = None
    subdepartments: Optional[List['DepartmentResponseDTO']] = None


class DepartmentHierarchyDTO(BaseModel):
    """DTO para hierarquia de departamentos."""
    id: UUID
    name: str
    manager_name: Optional[str] = None
    employee_count: int = 0
    children: List['DepartmentHierarchyDTO'] = Field(default_factory=list)


# === INVITATION DTOs ===

class TenantInviteDTO(BaseModel):
    """DTO para convite ao tenant."""
    email: str
    tenant_id: UUID
    invited_by: UUID
    role: str = "viewer"
    department: Optional[str] = None
    job_title: Optional[str] = None
    message: Optional[str] = None
    expires_in_hours: int = Field(default=72, ge=1, le=168)


class TenantInviteResponseDTO(BaseModel):
    """DTO para resposta de convite."""
    id: UUID
    email: str
    tenant_id: UUID
    invited_by: UUID
    role: str
    department: Optional[str] = None
    job_title: Optional[str] = None
    status: str
    expires_at: datetime
    created_at: datetime
    
    # Dados relacionados
    tenant_name: Optional[str] = None
    inviter_name: Optional[str] = None


# === SEARCH & LIST DTOs ===

class TenantSearchDTO(BaseModel):
    """DTO para busca de tenants."""
    query: Optional[str] = None
    plan_type: Optional[str] = None
    is_active: Optional[bool] = None
    created_after: Optional[datetime] = None
    created_before: Optional[datetime] = None
    limit: int = Field(default=50, ge=1, le=100)
    offset: int = Field(default=0, ge=0)
    sort_by: str = Field(default="created_at")
    sort_order: str = Field(default="desc", regex="^(asc|desc)$")


class UserTenantSearchDTO(BaseModel):
    """DTO para busca de relações usuário-tenant."""
    tenant_id: Optional[UUID] = None
    user_id: Optional[UUID] = None
    department: Optional[str] = None
    status: Optional[str] = None
    manager_id: Optional[UUID] = None
    employment_type: Optional[str] = None
    joined_after: Optional[datetime] = None
    joined_before: Optional[datetime] = None
    limit: int = Field(default=50, ge=1, le=100)
    offset: int = Field(default=0, ge=0)


# === STATISTICS DTOs ===

class TenantStatisticsDTO(BaseModel):
    """DTO para estatísticas do tenant."""
    tenant_id: UUID
    tenant_name: str
    user_count: int
    active_user_count: int
    department_count: int
    plan_type: str
    storage_used_gb: float
    storage_limit_gb: Optional[int] = None
    features_enabled: List[str]
    created_at: datetime
    
    # Estatísticas por período
    users_joined_last_30_days: int
    users_by_department: Dict[str, int]
    user_activity_stats: Dict[str, Any]


class OrganizationOverviewDTO(BaseModel):
    """DTO para visão geral organizacional."""
    tenant: TenantResponseDTO
    total_users: int
    active_users: int
    departments: List[DepartmentResponseDTO]
    recent_joiners: List[UserTenantResponseDTO]
    user_distribution: Dict[str, int]  # por departamento, cargo, etc.


# Enable forward references
DepartmentResponseDTO.model_rebuild()
DepartmentHierarchyDTO.model_rebuild()