"""
Interface do repositório para autorização e políticas Casbin.
"""

from abc import ABC, abstractmethod
from typing import List, Optional, Dict, Any
from uuid import UUID
from datetime import datetime

from ...domain.entities import (
    CasbinRule, Role, Permission, PolicyAuditLog, AccessRequest,
    PolicyType, Effect, OperationType, ResourceType, Action
)


class AuthorizationRepository(ABC):
    """Interface para repositório de autorização."""
    
    # ======================================================================
    # CASBIN RULES
    # ======================================================================
    
    @abstractmethod
    async def save_casbin_rule(self, rule: CasbinRule) -> CasbinRule:
        """Salva regra Casbin."""
        pass
    
    @abstractmethod
    async def get_casbin_rules(
        self,
        tenant_id: Optional[str] = None,
        ptype: Optional[PolicyType] = None,
        subject: Optional[str] = None,
        object: Optional[str] = None
    ) -> List[CasbinRule]:
        """Busca regras Casbin."""
        pass
    
    @abstractmethod
    async def delete_casbin_rule(self, rule_id: UUID) -> bool:
        """Remove regra Casbin."""
        pass
    
    @abstractmethod
    async def get_rules_for_casbin_adapter(self) -> List[List[str]]:
        """Retorna regras no formato do Casbin adapter."""
        pass
    
    @abstractmethod
    async def bulk_save_casbin_rules(self, rules: List[CasbinRule]) -> List[CasbinRule]:
        """Salva múltiplas regras."""
        pass
    
    @abstractmethod
    async def cleanup_expired_rules(self) -> int:
        """Remove regras expiradas."""
        pass
    
    # ======================================================================
    # ROLES
    # ======================================================================
    
    @abstractmethod
    async def save_role(self, role: Role) -> Role:
        """Salva papel."""
        pass
    
    @abstractmethod
    async def get_role_by_id(self, role_id: UUID) -> Optional[Role]:
        """Busca papel por ID."""
        pass
    
    @abstractmethod
    async def get_role_by_name(self, name: str, tenant_id: UUID) -> Optional[Role]:
        """Busca papel por nome."""
        pass
    
    @abstractmethod
    async def get_roles_by_tenant(self, tenant_id: UUID) -> List[Role]:
        """Lista papéis do tenant."""
        pass
    
    @abstractmethod
    async def delete_role(self, role_id: UUID) -> bool:
        """Remove papel."""
        pass
    
    # ======================================================================
    # PERMISSIONS
    # ======================================================================
    
    @abstractmethod
    async def save_permission(self, permission: Permission) -> Permission:
        """Salva permissão."""
        pass
    
    @abstractmethod
    async def get_permissions_by_tenant(self, tenant_id: UUID) -> List[Permission]:
        """Lista permissões do tenant."""
        pass
    
    @abstractmethod
    async def get_permissions_by_resource(
        self, 
        resource_type: ResourceType, 
        tenant_id: UUID
    ) -> List[Permission]:
        """Busca permissões por tipo de recurso."""
        pass
    
    # ======================================================================
    # AUDIT LOG
    # ======================================================================
    
    @abstractmethod
    async def save_audit_log(self, audit_log: PolicyAuditLog) -> PolicyAuditLog:
        """Salva log de auditoria."""
        pass
    
    @abstractmethod
    async def get_audit_logs(
        self,
        tenant_id: str,
        limit: int = 100,
        offset: int = 0
    ) -> tuple[List[PolicyAuditLog], int]:
        """Busca logs de auditoria."""
        pass
    
    # ======================================================================
    # ACCESS REQUESTS
    # ======================================================================
    
    @abstractmethod
    async def save_access_request(self, request: AccessRequest) -> AccessRequest:
        """Salva solicitação de acesso."""
        pass
    
    @abstractmethod
    async def get_access_request_by_id(self, request_id: UUID) -> Optional[AccessRequest]:
        """Busca solicitação por ID."""
        pass
    
    @abstractmethod
    async def get_pending_access_requests(
        self, 
        tenant_id: UUID
    ) -> List[AccessRequest]:
        """Lista solicitações pendentes."""
        pass
    
    # ======================================================================
    # POLICY MANAGEMENT
    # ======================================================================
    
    @abstractmethod
    async def assign_role_to_user(
        self, 
        user_id: UUID, 
        role_name: str, 
        tenant_id: UUID,
        created_by: Optional[UUID] = None
    ) -> CasbinRule:
        """Atribui papel a usuário."""
        pass
    
    @abstractmethod
    async def remove_role_from_user(
        self, 
        user_id: UUID, 
        role_name: str, 
        tenant_id: UUID,
        removed_by: Optional[UUID] = None
    ) -> bool:
        """Remove papel de usuário."""
        pass
    
    @abstractmethod
    async def get_user_roles(self, user_id: UUID, tenant_id: UUID) -> List[str]:
        """Lista papéis do usuário."""
        pass
    
    @abstractmethod
    async def has_permission(
        self, 
        user_id: UUID, 
        resource: str, 
        action: Action, 
        tenant_id: UUID
    ) -> bool:
        """Verifica se usuário tem permissão."""
        pass