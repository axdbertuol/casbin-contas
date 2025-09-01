"""
Modelos SQLAlchemy para o módulo organizacional.
"""

from sqlalchemy import (
    Column, String, Text, Boolean, DateTime, 
    ForeignKey, Index, UniqueConstraint, JSON, Integer
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship
from modules.shared.infrastructure.database.base_model import BaseModel


class TenantModel(BaseModel):
    """Modelo para tenant (organização/empresa)."""
    
    __tablename__ = "tenants"
    __table_args__ = {"schema": "contas"}
    
    # Basic information
    name = Column(String(255), nullable=False, index=True)
    slug = Column(String(100), nullable=False, unique=True, index=True)
    description = Column(Text, nullable=True)
    
    # Status
    is_active = Column(Boolean, default=True, nullable=False, index=True)
    
    # Configuration
    settings = Column(JSON, nullable=False, default={})
    features = Column(JSON, nullable=False, default=[])  # Lista de features habilitadas
    
    # Limits and quotas
    max_users = Column(Integer, nullable=True)
    max_storage_gb = Column(Integer, nullable=True)
    current_users = Column(Integer, default=0, nullable=False)
    current_storage_gb = Column(Integer, default=0, nullable=False)
    
    # Billing and plan information
    plan_type = Column(String(50), default="free", nullable=False, index=True)
    trial_ends_at = Column(DateTime(timezone=True), nullable=True)
    subscription_id = Column(String(255), nullable=True)  # External billing system ID
    billing_email = Column(String(255), nullable=True)
    
    # Contact and administrative info
    contact_email = Column(String(255), nullable=True)
    contact_phone = Column(String(20), nullable=True)
    website = Column(String(255), nullable=True)
    logo_url = Column(String(500), nullable=True)
    
    # Location
    timezone = Column(String(50), nullable=True, default="UTC")
    country_code = Column(String(2), nullable=True)  # ISO 3166-1 alpha-2
    language_code = Column(String(5), nullable=True, default="en-US")  # BCP 47
    
    # Metadata
    metadata = Column(JSON, nullable=False, default={})
    
    # Soft delete
    deleted_at = Column(DateTime(timezone=True), nullable=True, index=True)
    deleted_by = Column(UUID(as_uuid=True), nullable=True)
    
    # Relationships - forward references
    # user_tenants = relationship("UserTenantModel", back_populates="tenant", cascade="all, delete-orphan")
    # departments = relationship("DepartmentModel", back_populates="tenant", cascade="all, delete-orphan")
    # primary_users = relationship("UserModel", back_populates="primary_tenant")
    
    __table_args__ = (
        Index("ix_tenant_active_plan", "is_active", "plan_type"),
        Index("ix_tenant_trial", "trial_ends_at"),
        Index("ix_tenant_deleted", "deleted_at"),
        {"schema": "contas"}
    )
    
    def __repr__(self) -> str:
        return f"<Tenant(id={self.id}, name={self.name}, slug={self.slug})>"
    
    @property
    def is_trial_active(self) -> bool:
        """Verifica se o trial ainda está ativo."""
        if not self.trial_ends_at:
            return False
        from datetime import datetime, timezone
        return datetime.now(timezone.utc) < self.trial_ends_at
    
    @property
    def is_premium_plan(self) -> bool:
        """Verifica se está em plano premium."""
        return self.plan_type in ["premium", "enterprise"]
    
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


class UserTenantModel(BaseModel):
    """Modelo para relacionamento usuário-tenant."""
    
    __tablename__ = "user_tenants"
    __table_args__ = {"schema": "contas"}
    
    # Relationships
    user_id = Column(
        UUID(as_uuid=True),
        ForeignKey("contas.users.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )
    tenant_id = Column(
        UUID(as_uuid=True),
        ForeignKey("contas.tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )
    
    # Status da associação
    status = Column(
        String(20),
        default="active",
        nullable=False,
        index=True
    )  # active, invited, suspended, removed
    
    # Organizational hierarchy
    department = Column(String(100), nullable=True, index=True)
    job_title = Column(String(100), nullable=True)
    manager_id = Column(
        UUID(as_uuid=True), 
        ForeignKey("contas.users.id"),
        nullable=True,
        index=True
    )
    
    # Employment details
    employee_id = Column(String(50), nullable=True, unique=True)  # Internal company ID
    cost_center = Column(String(50), nullable=True, index=True)
    location = Column(String(100), nullable=True)
    employment_type = Column(String(20), nullable=True)  # full-time, part-time, contractor, etc.
    start_date = Column(DateTime(timezone=True), nullable=True)
    end_date = Column(DateTime(timezone=True), nullable=True)
    
    # Invitation and onboarding
    joined_at = Column(DateTime(timezone=True), server_default="now()")
    invited_by = Column(UUID(as_uuid=True), ForeignKey("contas.users.id"), nullable=True)
    invited_at = Column(DateTime(timezone=True), nullable=True)
    invitation_accepted_at = Column(DateTime(timezone=True), nullable=True)
    
    # Removal tracking
    removed_at = Column(DateTime(timezone=True), nullable=True)
    removed_by = Column(UUID(as_uuid=True), ForeignKey("contas.users.id"), nullable=True)
    removal_reason = Column(String(255), nullable=True)
    
    # Metadata
    metadata = Column(JSON, nullable=False, default={})
    
    # Relationships - forward references
    # user = relationship("UserModel", foreign_keys=[user_id], back_populates="user_tenants")
    # tenant = relationship("TenantModel", back_populates="user_tenants")
    # manager = relationship("UserModel", foreign_keys=[manager_id])
    # inviter = relationship("UserModel", foreign_keys=[invited_by])
    # remover = relationship("UserModel", foreign_keys=[removed_by])
    
    __table_args__ = (
        UniqueConstraint("user_id", "tenant_id", name="uq_user_tenant"),
        Index("ix_user_tenant_status", "status"),
        Index("ix_user_tenant_department", "department"),
        Index("ix_user_tenant_manager", "manager_id"),
        Index("ix_user_tenant_cost_center", "cost_center"),
        Index("ix_user_tenant_employment", "employment_type"),
        Index("ix_user_tenant_dates", "start_date", "end_date"),
        {"schema": "contas"}
    )
    
    def __repr__(self) -> str:
        return f"<UserTenant(user_id={self.user_id}, tenant_id={self.tenant_id}, status={self.status})>"
    
    @property
    def is_active(self) -> bool:
        """Verifica se a associação está ativa."""
        return self.status == "active"
    
    @property
    def is_pending_invitation(self) -> bool:
        """Verifica se convite está pendente."""
        return self.status == "invited" and self.invitation_accepted_at is None
    
    @property
    def employment_duration_days(self) -> int:
        """Duração do emprego em dias."""
        if not self.start_date:
            return 0
        
        from datetime import datetime, timezone
        end = self.end_date or datetime.now(timezone.utc)
        return (end.date() - self.start_date.date()).days


class DepartmentModel(BaseModel):
    """Modelo para departamentos organizacionais."""
    
    __tablename__ = "departments"
    __table_args__ = {"schema": "contas"}
    
    # Basic information
    tenant_id = Column(
        UUID(as_uuid=True),
        ForeignKey("contas.tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )
    name = Column(String(255), nullable=False, index=True)
    description = Column(Text, nullable=True)
    
    # Hierarchy
    parent_department_id = Column(
        UUID(as_uuid=True),
        ForeignKey("contas.departments.id"),
        nullable=True,
        index=True
    )
    
    # Management
    manager_id = Column(
        UUID(as_uuid=True),
        ForeignKey("contas.users.id"),
        nullable=True,
        index=True
    )
    
    # Financial
    cost_center = Column(String(50), nullable=True)
    budget = Column(Integer, nullable=True)  # In cents
    
    # Status
    is_active = Column(Boolean, default=True, nullable=False, index=True)
    
    # Metadata
    metadata = Column(JSON, nullable=False, default={})
    
    # Relationships - forward references
    # tenant = relationship("TenantModel", back_populates="departments")
    # parent_department = relationship("DepartmentModel", remote_side=[id])
    # child_departments = relationship("DepartmentModel")
    # manager = relationship("UserModel")
    
    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_tenant_department_name"),
        Index("ix_department_active", "is_active"),
        Index("ix_department_parent", "parent_department_id"),
        {"schema": "contas"}
    )
    
    def __repr__(self) -> str:
        return f"<Department(id={self.id}, name={self.name}, tenant_id={self.tenant_id})>"
    
    @property
    def full_path(self) -> str:
        """Path completo do departamento na hierarquia."""
        # Esta propriedade precisaria de uma query para construir o path completo
        # Por simplicidade, retorno apenas o nome
        return self.name
    
    @property
    def is_root_department(self) -> bool:
        """Verifica se é departamento raiz."""
        return self.parent_department_id is None