"""
Entidades de domínio para autorização e controle de acesso.
"""

from datetime import datetime, timezone, timedelta
from typing import Optional, Dict, Any, List
from uuid import UUID, uuid4
from pydantic import BaseModel, Field, validator
from enum import Enum


class PolicyType(str, Enum):
    """Tipos de política Casbin."""
    POLICY = "p"  # Política de acesso
    GROUPING = "g"  # Atribuição de papéis
    RESOURCE_HIERARCHY = "g2"  # Hierarquia de recursos


class Effect(str, Enum):
    """Efeitos de política."""
    ALLOW = "allow"
    DENY = "deny"


class OperationType(str, Enum):
    """Tipos de operação para auditoria."""
    ADD = "add"
    REMOVE = "remove"
    UPDATE = "update"
    CHECK = "check"


class ResourceType(str, Enum):
    """Tipos de recursos do sistema."""
    API = "api"
    FOLDER = "folder"
    FILE = "file"
    DASHBOARD = "dashboard"
    REPORT = "report"
    SETTING = "setting"
    USER = "user"
    TENANT = "tenant"


class Action(str, Enum):
    """Ações possíveis nos recursos."""
    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    ADMIN = "admin"
    CREATE = "create"
    UPDATE = "update"
    VIEW = "view"
    MANAGE = "manage"
    EXECUTE = "execute"


class CasbinRule(BaseModel):
    """Entidade de domínio para regras Casbin."""
    
    id: UUID = Field(default_factory=uuid4)
    
    # Tipo de política (p = policy, g = grouping policy, g2 = resource grouping)
    ptype: PolicyType
    
    # Campos de política Casbin (v0-v5)
    v0: Optional[str] = None  # subject (user:id, role:name)
    v1: Optional[str] = None  # object/resource (folder:id, api:endpoint, etc)
    v2: Optional[str] = None  # action (read, write, admin, etc)
    v3: Optional[str] = None  # tenant_id (domain)
    v4: Optional[str] = None  # effect (allow, deny)
    v5: Optional[str] = None  # conditions/extra data
    
    # Metadados adicionais para auditoria
    description: Optional[str] = None  # Descrição da política
    created_by: Optional[UUID] = None  # Quem criou
    expires_at: Optional[datetime] = None  # Expiração opcional
    
    # Status da política
    is_active: bool = True
    
    # Metadados JSON para casos especiais
    metadata: Dict[str, Any] = Field(default_factory=dict)
    
    # Timestamps
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: Optional[datetime] = None
    
    class Config:
        use_enum_values = True
    
    @property
    def is_policy(self) -> bool:
        """Verifica se é uma política (não grouping)."""
        return self.ptype == PolicyType.POLICY
    
    @property
    def is_role_assignment(self) -> bool:
        """Verifica se é uma atribuição de papel."""
        return self.ptype == PolicyType.GROUPING
    
    @property
    def is_resource_hierarchy(self) -> bool:
        """Verifica se é uma hierarquia de recursos."""
        return self.ptype == PolicyType.RESOURCE_HIERARCHY
    
    @property
    def subject(self) -> str:
        """Retorna o subject da política."""
        return self.v0 or ""
    
    @property
    def object(self) -> str:
        """Retorna o object/resource da política."""
        return self.v1 or ""
    
    @property
    def action(self) -> str:
        """Retorna a action da política."""
        return self.v2 or ""
    
    @property
    def tenant_id(self) -> str:
        """Retorna o tenant_id (domain) da política."""
        return self.v3 or ""
    
    @property
    def effect(self) -> str:
        """Retorna o effect da política."""
        return self.v4 or "allow"
    
    @property
    def is_expired(self) -> bool:
        """Verifica se a política está expirada."""
        if not self.expires_at:
            return False
        return self.expires_at < datetime.now(timezone.utc)
    
    @property
    def is_valid(self) -> bool:
        """Verifica se a política é válida."""
        return self.is_active and not self.is_expired
    
    @property
    def is_user_policy(self) -> bool:
        """Verifica se é política para usuário."""
        return self.subject.startswith("user:")
    
    @property
    def is_role_policy(self) -> bool:
        """Verifica se é política para papel."""
        return self.subject.startswith("role:")
    
    def expire(self) -> None:
        """Marca política como expirada."""
        self.expires_at = datetime.now(timezone.utc)
        self.updated_at = datetime.now(timezone.utc)
    
    def activate(self) -> None:
        """Ativa a política."""
        self.is_active = True
        self.updated_at = datetime.now(timezone.utc)
    
    def deactivate(self) -> None:
        """Desativa a política."""
        self.is_active = False
        self.updated_at = datetime.now(timezone.utc)
    
    def extend_expiry(self, days: int = 30) -> None:
        """Estende data de expiração."""
        if not self.expires_at:
            self.expires_at = datetime.now(timezone.utc) + timedelta(days=days)
        else:
            self.expires_at += timedelta(days=days)
        self.updated_at = datetime.now(timezone.utc)
    
    def to_casbin_rule(self) -> List[str]:
        """Converte para formato de regra Casbin."""
        rule = [self.ptype.value]
        for field in [self.v0, self.v1, self.v2, self.v3, self.v4, self.v5]:
            if field is not None:
                rule.append(field)
        return rule
    
    @classmethod
    def from_casbin_rule(cls, rule: List[str], **kwargs):
        """Cria instância a partir de regra Casbin."""
        if not rule:
            raise ValueError("Rule cannot be empty")
        
        instance = cls(ptype=PolicyType(rule[0]), **kwargs)
        
        # Preenche os campos v0-v5 baseado na regra
        for i, value in enumerate(rule[1:7], start=0):
            setattr(instance, f'v{i}', value)
        
        return instance
    
    def matches_pattern(self, ptype: Optional[PolicyType] = None, **field_values) -> bool:
        """Verifica se a regra corresponde a um padrão."""
        if ptype and self.ptype != ptype:
            return False
        
        field_map = {
            'v0': self.v0, 'v1': self.v1, 'v2': self.v2,
            'v3': self.v3, 'v4': self.v4, 'v5': self.v5
        }
        
        for field, expected_value in field_values.items():
            if field in field_map and field_map[field] != expected_value:
                return False
        
        return True
    
    def to_dict(self) -> Dict[str, Any]:
        """Converte para dicionário para serialização."""
        return {
            "id": str(self.id),
            "ptype": self.ptype,
            "subject": self.subject,
            "object": self.object,
            "action": self.action,
            "tenant_id": self.tenant_id,
            "effect": self.effect,
            "is_policy": self.is_policy,
            "is_role_assignment": self.is_role_assignment,
            "is_user_policy": self.is_user_policy,
            "is_role_policy": self.is_role_policy,
            "is_active": self.is_active,
            "is_valid": self.is_valid,
            "is_expired": self.is_expired,
            "description": self.description,
            "created_by": str(self.created_by) if self.created_by else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "created_at": self.created_at.isoformat()
        }


class Role(BaseModel):
    """Entidade para papéis/roles do sistema."""
    
    id: UUID = Field(default_factory=uuid4)
    tenant_id: UUID
    name: str
    display_name: Optional[str] = None
    description: Optional[str] = None
    
    # Hierarquia de papéis
    parent_role_id: Optional[UUID] = None
    
    # Sistema vs customizado
    is_system_role: bool = False  # Papéis do sistema não podem ser deletados
    is_default: bool = False  # Papel padrão para novos usuários
    
    # Status
    is_active: bool = True
    
    # Permissões associadas (cache para performance)
    permissions: List[str] = Field(default_factory=list)
    
    # Metadata
    metadata: Dict[str, Any] = Field(default_factory=dict)
    
    # Timestamps
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: Optional[datetime] = None
    
    @validator('name')
    def validate_name(cls, v):
        """Valida nome do papel."""
        if not v or len(v.strip()) < 2:
            raise ValueError('Nome do papel deve ter pelo menos 2 caracteres')
        
        # Remove espaços e converte para lowercase
        return v.strip().lower().replace(' ', '_')
    
    @property
    def casbin_role(self) -> str:
        """Identificador para Casbin."""
        return f"role:{self.name}"
    
    @property
    def is_root_role(self) -> bool:
        """Verifica se é papel raiz."""
        return self.parent_role_id is None
    
    @property
    def can_be_deleted(self) -> bool:
        """Verifica se pode ser deletado."""
        return not self.is_system_role
    
    def activate(self) -> None:
        """Ativa o papel."""
        self.is_active = True
        self.updated_at = datetime.now(timezone.utc)
    
    def deactivate(self) -> None:
        """Desativa o papel."""
        self.is_active = False
        self.updated_at = datetime.now(timezone.utc)
    
    def add_permission(self, permission: str) -> None:
        """Adiciona permissão ao cache."""
        if permission not in self.permissions:
            self.permissions.append(permission)
            self.updated_at = datetime.now(timezone.utc)
    
    def remove_permission(self, permission: str) -> None:
        """Remove permissão do cache."""
        if permission in self.permissions:
            self.permissions.remove(permission)
            self.updated_at = datetime.now(timezone.utc)
    
    def has_permission(self, permission: str) -> bool:
        """Verifica se tem permissão (cache)."""
        return permission in self.permissions
    
    def to_dict(self) -> Dict[str, Any]:
        """Converte para dicionário para serialização."""
        return {
            "id": str(self.id),
            "tenant_id": str(self.tenant_id),
            "name": self.name,
            "display_name": self.display_name or self.name.replace('_', ' ').title(),
            "description": self.description,
            "casbin_role": self.casbin_role,
            "is_system_role": self.is_system_role,
            "is_default": self.is_default,
            "is_active": self.is_active,
            "is_root_role": self.is_root_role,
            "can_be_deleted": self.can_be_deleted,
            "parent_role_id": str(self.parent_role_id) if self.parent_role_id else None,
            "permissions_count": len(self.permissions),
            "permissions": self.permissions,
            "created_at": self.created_at.isoformat()
        }


class Permission(BaseModel):
    """Entidade para permissões específicas."""
    
    id: UUID = Field(default_factory=uuid4)
    tenant_id: UUID
    
    # Identificação da permissão
    resource_type: ResourceType
    resource_id: Optional[str] = None  # ID específico do recurso (opcional)
    action: Action
    
    # Descrição
    name: str  # Nome legível da permissão
    description: Optional[str] = None
    
    # Contexto adicional
    conditions: Dict[str, Any] = Field(default_factory=dict)  # Condições específicas
    
    # Status
    is_active: bool = True
    
    # Metadata
    metadata: Dict[str, Any] = Field(default_factory=dict)
    
    # Timestamps
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: Optional[datetime] = None
    
    class Config:
        use_enum_values = True
    
    @property
    def permission_string(self) -> str:
        """String da permissão para uso no Casbin."""
        if self.resource_id:
            return f"{self.resource_type}:{self.resource_id}:{self.action}"
        return f"{self.resource_type}:{self.action}"
    
    @property
    def is_resource_specific(self) -> bool:
        """Verifica se é permissão para recurso específico."""
        return self.resource_id is not None
    
    def activate(self) -> None:
        """Ativa a permissão."""
        self.is_active = True
        self.updated_at = datetime.now(timezone.utc)
    
    def deactivate(self) -> None:
        """Desativa a permissão."""
        self.is_active = False
        self.updated_at = datetime.now(timezone.utc)
    
    def add_condition(self, key: str, value: Any) -> None:
        """Adiciona condição."""
        self.conditions[key] = value
        self.updated_at = datetime.now(timezone.utc)
    
    def remove_condition(self, key: str) -> None:
        """Remove condição."""
        if key in self.conditions:
            del self.conditions[key]
            self.updated_at = datetime.now(timezone.utc)
    
    def to_dict(self) -> Dict[str, Any]:
        """Converte para dicionário para serialização."""
        return {
            "id": str(self.id),
            "tenant_id": str(self.tenant_id),
            "name": self.name,
            "description": self.description,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "action": self.action,
            "permission_string": self.permission_string,
            "is_resource_specific": self.is_resource_specific,
            "is_active": self.is_active,
            "conditions": self.conditions,
            "created_at": self.created_at.isoformat()
        }


class PolicyAuditLog(BaseModel):
    """Entidade para auditoria de mudanças em políticas."""
    
    id: UUID = Field(default_factory=uuid4)
    
    # Identificação da operação
    operation: OperationType
    policy_type: PolicyType
    
    # Dados da política afetada
    subject: Optional[str] = None
    object: Optional[str] = None
    action: Optional[str] = None
    tenant_id: str
    effect: Optional[str] = None
    
    # Contexto da operação
    performed_by: Optional[UUID] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    
    # Dados antes/depois (para updates)
    old_values: Optional[Dict[str, Any]] = None
    new_values: Optional[Dict[str, Any]] = None
    
    # Resultado da operação
    success: bool
    error_message: Optional[str] = None
    
    # Metadados adicionais
    reason: Optional[str] = None  # Motivo da mudança
    metadata: Dict[str, Any] = Field(default_factory=dict)
    
    # Timestamps
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    
    class Config:
        use_enum_values = True
    
    @property
    def is_policy_change(self) -> bool:
        """Verifica se é uma mudança de política."""
        return self.policy_type == PolicyType.POLICY
    
    @property
    def is_role_change(self) -> bool:
        """Verifica se é uma mudança de papel."""
        return self.policy_type == PolicyType.GROUPING
    
    @property
    def is_successful(self) -> bool:
        """Verifica se operação foi bem sucedida."""
        return self.success
    
    @property
    def operation_summary(self) -> str:
        """Resumo da operação."""
        parts = [self.operation.value, self.policy_type.value]
        
        if self.subject:
            parts.append(f"subject:{self.subject}")
        if self.object:
            parts.append(f"object:{self.object}")
        if self.action:
            parts.append(f"action:{self.action}")
        
        return " ".join(parts)
    
    def to_dict(self) -> Dict[str, Any]:
        """Converte para dicionário para serialização."""
        return {
            "id": str(self.id),
            "operation": self.operation,
            "policy_type": self.policy_type,
            "subject": self.subject,
            "object": self.object,
            "action": self.action,
            "tenant_id": self.tenant_id,
            "effect": self.effect,
            "operation_summary": self.operation_summary,
            "performed_by": str(self.performed_by) if self.performed_by else None,
            "ip_address": self.ip_address,
            "success": self.success,
            "error_message": self.error_message,
            "reason": self.reason,
            "is_policy_change": self.is_policy_change,
            "is_role_change": self.is_role_change,
            "old_values": self.old_values,
            "new_values": self.new_values,
            "created_at": self.created_at.isoformat()
        }


class AccessRequest(BaseModel):
    """Entidade para solicitações de acesso."""
    
    id: UUID = Field(default_factory=uuid4)
    tenant_id: UUID
    
    # Solicitante
    requester_id: UUID
    requester_message: Optional[str] = None
    
    # Acesso solicitado
    resource_type: ResourceType
    resource_id: Optional[str] = None
    action: Action
    requested_role: Optional[str] = None  # Papel solicitado (alternativo)
    
    # Status da solicitação
    status: str = "pending"  # pending, approved, denied, expired
    
    # Aprovação
    approved_by: Optional[UUID] = None
    approved_at: Optional[datetime] = None
    approval_message: Optional[str] = None
    
    # Negação
    denied_by: Optional[UUID] = None
    denied_at: Optional[datetime] = None
    denial_reason: Optional[str] = None
    
    # Expiração
    expires_at: Optional[datetime] = None
    
    # Metadata
    metadata: Dict[str, Any] = Field(default_factory=dict)
    
    # Timestamps
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: Optional[datetime] = None
    
    class Config:
        use_enum_values = True
    
    @property
    def is_pending(self) -> bool:
        """Verifica se está pendente."""
        return self.status == "pending"
    
    @property
    def is_approved(self) -> bool:
        """Verifica se foi aprovado."""
        return self.status == "approved"
    
    @property
    def is_denied(self) -> bool:
        """Verifica se foi negado."""
        return self.status == "denied"
    
    @property
    def is_expired(self) -> bool:
        """Verifica se expirou."""
        if not self.expires_at:
            return False
        return datetime.now(timezone.utc) > self.expires_at
    
    @property
    def requested_permission(self) -> str:
        """String da permissão solicitada."""
        if self.resource_id:
            return f"{self.resource_type}:{self.resource_id}:{self.action}"
        return f"{self.resource_type}:{self.action}"
    
    def approve(self, approved_by_user_id: UUID, message: Optional[str] = None) -> None:
        """Aprova a solicitação."""
        if self.status != "pending":
            raise ValueError("Cannot approve non-pending request")
        
        self.status = "approved"
        self.approved_by = approved_by_user_id
        self.approved_at = datetime.now(timezone.utc)
        self.approval_message = message
        self.updated_at = datetime.now(timezone.utc)
    
    def deny(self, denied_by_user_id: UUID, reason: Optional[str] = None) -> None:
        """Nega a solicitação."""
        if self.status != "pending":
            raise ValueError("Cannot deny non-pending request")
        
        self.status = "denied"
        self.denied_by = denied_by_user_id
        self.denied_at = datetime.now(timezone.utc)
        self.denial_reason = reason
        self.updated_at = datetime.now(timezone.utc)
    
    def expire(self) -> None:
        """Marca como expirado."""
        self.status = "expired"
        self.updated_at = datetime.now(timezone.utc)
    
    def to_dict(self) -> Dict[str, Any]:
        """Converte para dicionário para serialização."""
        return {
            "id": str(self.id),
            "tenant_id": str(self.tenant_id),
            "requester_id": str(self.requester_id),
            "requester_message": self.requester_message,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "action": self.action,
            "requested_role": self.requested_role,
            "requested_permission": self.requested_permission,
            "status": self.status,
            "is_pending": self.is_pending,
            "is_approved": self.is_approved,
            "is_denied": self.is_denied,
            "is_expired": self.is_expired,
            "approved_by": str(self.approved_by) if self.approved_by else None,
            "approved_at": self.approved_at.isoformat() if self.approved_at else None,
            "approval_message": self.approval_message,
            "denied_by": str(self.denied_by) if self.denied_by else None,
            "denied_at": self.denied_at.isoformat() if self.denied_at else None,
            "denial_reason": self.denial_reason,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "created_at": self.created_at.isoformat()
        }