"""
Entidades de domínio para gerenciamento organizacional.
"""

from datetime import datetime, timezone, timedelta
from typing import Optional, Dict, Any, List
from uuid import UUID, uuid4
from pydantic import BaseModel, Field, validator
from enum import Enum


class TenantStatus(str, Enum):
    """Status possíveis de um tenant."""
    ACTIVE = "active"
    INACTIVE = "inactive"
    SUSPENDED = "suspended"
    TRIAL = "trial"
    EXPIRED = "expired"
    DELETED = "deleted"


class PlanType(str, Enum):
    """Tipos de plano disponíveis."""
    FREE = "free"
    BASIC = "basic"
    PREMIUM = "premium"
    ENTERPRISE = "enterprise"


class UserTenantStatus(str, Enum):
    """Status de associação usuário-tenant."""
    ACTIVE = "active"
    INVITED = "invited"
    SUSPENDED = "suspended"
    REMOVED = "removed"
    PENDING_APPROVAL = "pending_approval"


class EmploymentType(str, Enum):
    """Tipos de emprego/contrato."""
    FULL_TIME = "full_time"
    PART_TIME = "part_time"
    CONTRACTOR = "contractor"
    INTERN = "intern"
    CONSULTANT = "consultant"
    FREELANCER = "freelancer"


class Tenant(BaseModel):
    """Entidade de domínio para tenant (organização)."""
    
    id: UUID = Field(default_factory=uuid4)
    name: str
    slug: str  # Identificador único para subdomínios
    description: Optional[str] = None
    
    # Status
    status: TenantStatus = TenantStatus.TRIAL
    
    # Configuration
    settings: Dict[str, Any] = Field(default_factory=dict)
    features: List[str] = Field(default_factory=list)  # Features habilitadas
    
    # Limits
    max_users: Optional[int] = None
    max_storage_gb: Optional[int] = None
    
    # Limits and usage tracking
    current_users: int = 0
    current_storage_gb: int = 0
    
    # Billing and plan information
    plan_type: PlanType = PlanType.FREE
    trial_ends_at: Optional[datetime] = None
    subscription_id: Optional[str] = None
    billing_email: Optional[str] = None
    
    # Contact and administrative info
    contact_email: Optional[str] = None
    contact_phone: Optional[str] = None
    website: Optional[str] = None
    logo_url: Optional[str] = None
    
    # Location and localization
    timezone: str = "UTC"
    country_code: Optional[str] = None  # ISO 3166-1 alpha-2
    language_code: str = "en-US"  # BCP 47
    
    # Metadata
    metadata: Dict[str, Any] = Field(default_factory=dict)
    
    # Timestamps
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: Optional[datetime] = None
    deleted_at: Optional[datetime] = None
    deleted_by: Optional[UUID] = None
    
    class Config:
        use_enum_values = True
    
    @validator('slug')
    def validate_slug(cls, v):
        """Valida formato do slug."""
        import re
        if not re.match(r'^[a-z0-9-]+$', v):
            raise ValueError('Slug deve conter apenas letras minúsculas, números e hifens')
        if len(v) < 3 or len(v) > 63:
            raise ValueError('Slug deve ter entre 3 e 63 caracteres')
        if v.startswith('-') or v.endswith('-'):
            raise ValueError('Slug não pode começar ou terminar com hifen')
        return v
    
    @property
    def casbin_tenant(self) -> str:
        """Identificador para contexto Casbin."""
        return str(self.id)
    
    @property
    def is_active(self) -> bool:
        """Verifica se tenant está ativo."""
        return self.status == TenantStatus.ACTIVE
    
    @property
    def is_deleted(self) -> bool:
        """Verifica se tenant foi deletado."""
        return self.status == TenantStatus.DELETED or self.deleted_at is not None
    
    @property
    def is_suspended(self) -> bool:
        """Verifica se tenant está suspenso."""
        return self.status == TenantStatus.SUSPENDED
    
    @property
    def is_trial_active(self) -> bool:
        """Verifica se trial ainda está ativo."""
        if not self.trial_ends_at:
            return False
        return datetime.now(timezone.utc) < self.trial_ends_at
    
    @property
    def is_premium_plan(self) -> bool:
        """Verifica se está em plano premium."""
        return self.plan_type in [PlanType.PREMIUM, PlanType.ENTERPRISE]
    
    @property
    def users_usage_percentage(self) -> float:
        """Percentual de uso de usuários."""
        if not self.max_users:
            return 0.0
        return (self.current_users / self.max_users) * 100
    
    @property
    def storage_usage_percentage(self) -> float:
        """Percentual de uso de storage."""
        if not self.max_storage_gb:
            return 0.0
        return (self.current_storage_gb / self.max_storage_gb) * 100
    
    @property
    def is_over_user_limit(self) -> bool:
        """Verifica se excedeu limite de usuários."""
        if not self.max_users:
            return False
        return self.current_users > self.max_users
    
    @property
    def is_over_storage_limit(self) -> bool:
        """Verifica se excedeu limite de storage."""
        if not self.max_storage_gb:
            return False
        return self.current_storage_gb > self.max_storage_gb
    
    def activate(self) -> None:
        """Ativa o tenant."""
        self.status = TenantStatus.ACTIVE
        self.updated_at = datetime.now(timezone.utc)
    
    def deactivate(self) -> None:
        """Desativa o tenant."""
        self.status = TenantStatus.INACTIVE
        self.updated_at = datetime.now(timezone.utc)
    
    def suspend(self, reason: str = "manual_suspension") -> None:
        """Suspende o tenant."""
        self.status = TenantStatus.SUSPENDED
        self.metadata["suspension_reason"] = reason
        self.metadata["suspended_at"] = datetime.now(timezone.utc).isoformat()
        self.updated_at = datetime.now(timezone.utc)
    
    def expire_trial(self) -> None:
        """Marca trial como expirado."""
        self.status = TenantStatus.EXPIRED
        self.updated_at = datetime.now(timezone.utc)
    
    def start_trial(self, trial_days: int = 30) -> None:
        """Inicia período de trial."""
        self.status = TenantStatus.TRIAL
        self.trial_ends_at = datetime.now(timezone.utc) + timedelta(days=trial_days)
        self.updated_at = datetime.now(timezone.utc)
    
    def update_plan(self, plan_type: PlanType) -> None:
        """Atualiza o plano."""
        old_plan = self.plan_type
        self.plan_type = plan_type
        
        # Ativa automaticamente quando sai do trial
        if self.status == TenantStatus.TRIAL and plan_type != PlanType.FREE:
            self.status = TenantStatus.ACTIVE
        
        self.metadata["previous_plan"] = old_plan
        self.updated_at = datetime.now(timezone.utc)
    
    def update_limits(self, max_users: Optional[int] = None, max_storage_gb: Optional[int] = None) -> None:
        """Atualiza limites."""
        if max_users is not None:
            self.max_users = max_users
        if max_storage_gb is not None:
            self.max_storage_gb = max_storage_gb
        self.updated_at = datetime.now(timezone.utc)
    
    def increment_user_count(self, count: int = 1) -> None:
        """Incrementa contador de usuários."""
        self.current_users += count
        self.updated_at = datetime.now(timezone.utc)
    
    def decrement_user_count(self, count: int = 1) -> None:
        """Decrementa contador de usuários."""
        self.current_users = max(0, self.current_users - count)
        self.updated_at = datetime.now(timezone.utc)
    
    def update_storage_usage(self, storage_gb: int) -> None:
        """Atualiza uso de storage."""
        self.current_storage_gb = storage_gb
        self.updated_at = datetime.now(timezone.utc)
    
    def add_feature(self, feature: str) -> None:
        """Adiciona feature."""
        if feature not in self.features:
            self.features.append(feature)
            self.updated_at = datetime.now(timezone.utc)
    
    def remove_feature(self, feature: str) -> None:
        """Remove feature."""
        if feature in self.features:
            self.features.remove(feature)
            self.updated_at = datetime.now(timezone.utc)
    
    def has_feature(self, feature: str) -> bool:
        """Verifica se tem feature habilitada."""
        return feature in self.features
    
    def soft_delete(self, deleted_by_user_id: Optional[UUID] = None) -> None:
        """Marca tenant como deletado (soft delete)."""
        self.status = TenantStatus.DELETED
        self.deleted_at = datetime.now(timezone.utc)
        self.deleted_by = deleted_by_user_id
        self.updated_at = datetime.now(timezone.utc)
    
    def restore(self) -> None:
        """Restaura tenant soft deleted."""
        if self.status != TenantStatus.DELETED:
            raise ValueError("Tenant is not deleted")
        
        self.status = TenantStatus.ACTIVE
        self.deleted_at = None
        self.deleted_by = None
        self.updated_at = datetime.now(timezone.utc)
    
    def to_dict(self) -> Dict[str, Any]:
        """Converte para dicionário para serialização."""
        return {
            "id": str(self.id),
            "name": self.name,
            "slug": self.slug,
            "description": self.description,
            "status": self.status,
            "plan_type": self.plan_type,
            "is_active": self.is_active,
            "is_trial_active": self.is_trial_active,
            "is_premium_plan": self.is_premium_plan,
            "current_users": self.current_users,
            "max_users": self.max_users,
            "users_usage_percentage": round(self.users_usage_percentage, 2),
            "current_storage_gb": self.current_storage_gb,
            "max_storage_gb": self.max_storage_gb,
            "storage_usage_percentage": round(self.storage_usage_percentage, 2),
            "features": self.features,
            "timezone": self.timezone,
            "country_code": self.country_code,
            "language_code": self.language_code,
            "trial_ends_at": self.trial_ends_at.isoformat() if self.trial_ends_at else None,
            "created_at": self.created_at.isoformat()
        }


class UserTenant(BaseModel):
    """Entidade para relacionamento usuário-tenant."""
    
    id: UUID = Field(default_factory=uuid4)
    user_id: UUID
    tenant_id: UUID
    
    # Status da associação
    status: UserTenantStatus = UserTenantStatus.ACTIVE
    
    # Hierarchy/Organization
    department: Optional[str] = None
    job_title: Optional[str] = None
    manager_id: Optional[UUID] = None  # ID do manager dentro do mesmo tenant
    
    # Employment details
    employee_id: Optional[str] = None  # Internal company ID
    cost_center: Optional[str] = None
    location: Optional[str] = None
    employment_type: Optional[EmploymentType] = None
    start_date: Optional[datetime] = None
    end_date: Optional[datetime] = None
    
    # Invitation and onboarding
    invited_by: Optional[UUID] = None
    invited_at: Optional[datetime] = None
    invitation_accepted_at: Optional[datetime] = None
    
    # Removal tracking
    removed_at: Optional[datetime] = None
    removed_by: Optional[UUID] = None
    removal_reason: Optional[str] = None
    
    # Metadata
    metadata: Dict[str, Any] = Field(default_factory=dict)
    
    # Timestamps
    joined_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: Optional[datetime] = None
    
    class Config:
        use_enum_values = True
    
    @property
    def is_active(self) -> bool:
        """Verifica se associação está ativa."""
        return self.status == UserTenantStatus.ACTIVE
    
    @property
    def is_pending_invitation(self) -> bool:
        """Verifica se convite está pendente."""
        return self.status == UserTenantStatus.INVITED and self.invitation_accepted_at is None
    
    @property
    def is_suspended(self) -> bool:
        """Verifica se está suspenso."""
        return self.status == UserTenantStatus.SUSPENDED
    
    @property
    def is_removed(self) -> bool:
        """Verifica se foi removido."""
        return self.status == UserTenantStatus.REMOVED
    
    @property
    def has_manager(self) -> bool:
        """Verifica se tem manager_id definido (é subordinado)."""
        return self.manager_id is not None
    
    @property
    def employment_duration_days(self) -> int:
        """Duração do emprego em dias."""
        if not self.start_date:
            return 0
        
        end = self.end_date or datetime.now(timezone.utc)
        return (end.date() - self.start_date.date()).days
    
    def activate(self) -> None:
        """Ativa a associação."""
        self.status = UserTenantStatus.ACTIVE
        self.updated_at = datetime.now(timezone.utc)
    
    def invite(self, invited_by_user_id: UUID) -> None:
        """Convida usuário para o tenant."""
        self.status = UserTenantStatus.INVITED
        self.invited_by = invited_by_user_id
        self.invited_at = datetime.now(timezone.utc)
        self.updated_at = datetime.now(timezone.utc)
    
    def accept_invitation(self) -> None:
        """Aceita convite para o tenant."""
        if self.status != UserTenantStatus.INVITED:
            raise ValueError("Cannot accept invitation - user not invited")
        
        self.status = UserTenantStatus.ACTIVE
        self.invitation_accepted_at = datetime.now(timezone.utc)
        self.joined_at = datetime.now(timezone.utc)
        self.updated_at = datetime.now(timezone.utc)
    
    def suspend(self, suspended_by: UUID, reason: Optional[str] = None) -> None:
        """Suspende a associação."""
        self.status = UserTenantStatus.SUSPENDED
        self.removed_by = suspended_by
        self.removal_reason = reason
        self.metadata["suspension_reason"] = reason
        self.metadata["suspended_at"] = datetime.now(timezone.utc).isoformat()
        self.updated_at = datetime.now(timezone.utc)
    
    def remove(self, removed_by: UUID, reason: Optional[str] = None) -> None:
        """Remove a associação."""
        self.status = UserTenantStatus.REMOVED
        self.removed_at = datetime.now(timezone.utc)
        self.removed_by = removed_by
        self.removal_reason = reason
        self.updated_at = datetime.now(timezone.utc)
    
    def update_org_info(
        self,
        department: Optional[str] = None,
        job_title: Optional[str] = None,
        manager_id: Optional[UUID] = None,
        cost_center: Optional[str] = None,
        location: Optional[str] = None,
        employment_type: Optional[EmploymentType] = None,
        employee_id: Optional[str] = None
    ) -> None:
        """Atualiza informações organizacionais."""
        if department is not None:
            self.department = department
        if job_title is not None:
            self.job_title = job_title
        if manager_id is not None:
            self.manager_id = manager_id
        if cost_center is not None:
            self.cost_center = cost_center
        if location is not None:
            self.location = location
        if employment_type is not None:
            self.employment_type = employment_type
        if employee_id is not None:
            self.employee_id = employee_id
        
        self.updated_at = datetime.now(timezone.utc)
    
    def set_employment_period(
        self,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None
    ) -> None:
        """Define período de emprego."""
        if start_date is not None:
            self.start_date = start_date
        if end_date is not None:
            self.end_date = end_date
        
        self.updated_at = datetime.now(timezone.utc)
    
    def to_dict(self) -> Dict[str, Any]:
        """Converte para dicionário para serialização."""
        return {
            "id": str(self.id),
            "user_id": str(self.user_id),
            "tenant_id": str(self.tenant_id),
            "status": self.status,
            "department": self.department,
            "job_title": self.job_title,
            "manager_id": str(self.manager_id) if self.manager_id else None,
            "employee_id": self.employee_id,
            "cost_center": self.cost_center,
            "location": self.location,
            "employment_type": self.employment_type,
            "is_active": self.is_active,
            "is_pending_invitation": self.is_pending_invitation,
            "has_manager": self.has_manager,
            "employment_duration_days": self.employment_duration_days,
            "joined_at": self.joined_at.isoformat(),
            "start_date": self.start_date.isoformat() if self.start_date else None,
            "end_date": self.end_date.isoformat() if self.end_date else None,
            "invited_at": self.invited_at.isoformat() if self.invited_at else None,
            "invitation_accepted_at": self.invitation_accepted_at.isoformat() if self.invitation_accepted_at else None,
            "created_at": self.created_at.isoformat()
        }


class Department(BaseModel):
    """Entidade para departamento organizacional."""
    
    id: UUID = Field(default_factory=uuid4)
    tenant_id: UUID
    name: str
    description: Optional[str] = None
    
    # Hierarchy
    parent_department_id: Optional[UUID] = None  # Para hierarquia de departamentos
    
    # Management
    manager_id: Optional[UUID] = None  # Gerente do departamento
    
    # Financial
    cost_center: Optional[str] = None
    budget: Optional[int] = None  # In cents
    
    # Status
    is_active: bool = True
    
    # Metadata
    metadata: Dict[str, Any] = Field(default_factory=dict)
    
    # Timestamps
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: Optional[datetime] = None
    
    @property
    def is_root_department(self) -> bool:
        """Verifica se é departamento raiz."""
        return self.parent_department_id is None
    
    @property
    def has_manager(self) -> bool:
        """Verifica se tem manager definido."""
        return self.manager_id is not None
    
    @property
    def budget_in_currency(self) -> float:
        """Orçamento em valor monetário."""
        if not self.budget:
            return 0.0
        return self.budget / 100
    
    def activate(self) -> None:
        """Ativa o departamento."""
        self.is_active = True
        self.updated_at = datetime.now(timezone.utc)
    
    def deactivate(self) -> None:
        """Desativa o departamento."""
        self.is_active = False
        self.updated_at = datetime.now(timezone.utc)
    
    def update_manager(self, manager_id: Optional[UUID]) -> None:
        """Atualiza gerente do departamento."""
        self.manager_id = manager_id
        self.updated_at = datetime.now(timezone.utc)
    
    def update_budget(self, budget_cents: Optional[int]) -> None:
        """Atualiza orçamento do departamento."""
        self.budget = budget_cents
        self.updated_at = datetime.now(timezone.utc)
    
    def move_to_parent(self, parent_department_id: Optional[UUID]) -> None:
        """Move departamento para outro pai na hierarquia."""
        self.parent_department_id = parent_department_id
        self.updated_at = datetime.now(timezone.utc)
    
    def to_dict(self) -> Dict[str, Any]:
        """Converte para dicionário para serialização."""
        return {
            "id": str(self.id),
            "tenant_id": str(self.tenant_id),
            "name": self.name,
            "description": self.description,
            "parent_department_id": str(self.parent_department_id) if self.parent_department_id else None,
            "manager_id": str(self.manager_id) if self.manager_id else None,
            "cost_center": self.cost_center,
            "budget_cents": self.budget,
            "budget_currency": self.budget_in_currency,
            "is_active": self.is_active,
            "is_root_department": self.is_root_department,
            "has_manager": self.has_manager,
            "created_at": self.created_at.isoformat()
        }


class TenantInvitation(BaseModel):
    """Entidade para convites de tenant."""
    
    id: UUID = Field(default_factory=uuid4)
    tenant_id: UUID
    inviter_id: UUID
    email: str
    
    # Invitation details
    token: str
    role_suggestions: List[str] = Field(default_factory=list)  # Suggested roles/departments
    message: Optional[str] = None
    
    # Status
    is_accepted: bool = False
    is_expired: bool = False
    accepted_by_user_id: Optional[UUID] = None
    accepted_at: Optional[datetime] = None
    expires_at: datetime
    
    # Context
    invited_ip: Optional[str] = None
    accepted_ip: Optional[str] = None
    
    # Metadata
    metadata: Dict[str, Any] = Field(default_factory=dict)
    
    # Timestamps
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    
    @property
    def is_expired_by_time(self) -> bool:
        """Verifica se convite expirou por tempo."""
        return datetime.now(timezone.utc) > self.expires_at
    
    @property
    def is_valid(self) -> bool:
        """Verifica se convite é válido."""
        return not self.is_accepted and not self.is_expired and not self.is_expired_by_time
    
    @property
    def status(self) -> str:
        """Status do convite."""
        if self.is_accepted:
            return "accepted"
        elif self.is_expired or self.is_expired_by_time:
            return "expired"
        else:
            return "pending"
    
    def accept(self, user_id: UUID, accepted_ip: Optional[str] = None) -> None:
        """Aceita o convite."""
        if not self.is_valid:
            raise ValueError("Invitation is not valid")
        
        self.is_accepted = True
        self.accepted_by_user_id = user_id
        self.accepted_at = datetime.now(timezone.utc)
        self.accepted_ip = accepted_ip
    
    def expire(self) -> None:
        """Marca convite como expirado."""
        self.is_expired = True
    
    def to_dict(self) -> Dict[str, Any]:
        """Converte para dicionário para serialização."""
        return {
            "id": str(self.id),
            "tenant_id": str(self.tenant_id),
            "inviter_id": str(self.inviter_id),
            "email": self.email,
            "status": self.status,
            "is_valid": self.is_valid,
            "role_suggestions": self.role_suggestions,
            "message": self.message,
            "expires_at": self.expires_at.isoformat(),
            "accepted_at": self.accepted_at.isoformat() if self.accepted_at else None,
            "created_at": self.created_at.isoformat()
        }