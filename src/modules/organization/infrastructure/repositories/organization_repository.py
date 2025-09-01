"""
Repositórios para gerenciamento organizacional.
"""

from abc import ABC, abstractmethod
from typing import List, Optional, Dict, Any, Tuple
from uuid import UUID
from datetime import datetime

from ...domain.entities import Tenant, UserTenant, Department
from ...application.dtos.organization_dto import (
    TenantSearchDTO,
    UserTenantSearchDTO
)


class TenantRepository(ABC):
    """Interface para repositório de tenants."""
    
    @abstractmethod
    async def save(self, tenant: Tenant) -> Tenant:
        """Salva um tenant."""
        pass
    
    @abstractmethod
    async def get_by_id(self, tenant_id: UUID) -> Optional[Tenant]:
        """Busca tenant por ID."""
        pass
    
    @abstractmethod
    async def get_by_slug(self, slug: str) -> Optional[Tenant]:
        """Busca tenant por slug."""
        pass
    
    @abstractmethod
    async def search(self, search_dto: TenantSearchDTO) -> Tuple[List[Tenant], int]:
        """
        Busca tenants com filtros.
        Retorna (tenants, total_count).
        """
        pass
    
    @abstractmethod
    async def get_user_tenants(self, user_id: UUID) -> List[Tenant]:
        """Lista tenants de um usuário."""
        pass
    
    @abstractmethod
    async def slug_exists(self, slug: str, exclude_tenant_id: Optional[UUID] = None) -> bool:
        """Verifica se slug já existe."""
        pass
    
    @abstractmethod
    async def delete(self, tenant_id: UUID) -> bool:
        """Remove tenant."""
        pass
    
    @abstractmethod
    async def get_tenant_statistics(
        self,
        tenant_id: UUID,
        include_user_stats: bool = True
    ) -> Dict[str, Any]:
        """Estatísticas do tenant."""
        pass
    
    @abstractmethod
    async def get_tenants_by_plan(self, plan_type: str) -> List[Tenant]:
        """Lista tenants por tipo de plano."""
        pass
    
    @abstractmethod
    async def get_trial_expiring_soon(self, days: int = 7) -> List[Tenant]:
        """Lista tenants com trial expirando em X dias."""
        pass


class UserTenantRepository(ABC):
    """Interface para repositório de relações user-tenant."""
    
    @abstractmethod
    async def save(self, user_tenant: UserTenant) -> UserTenant:
        """Salva relação user-tenant."""
        pass
    
    @abstractmethod
    async def get_by_id(self, user_tenant_id: UUID) -> Optional[UserTenant]:
        """Busca relação por ID."""
        pass
    
    @abstractmethod
    async def get_by_user_and_tenant(
        self,
        user_id: UUID,
        tenant_id: UUID
    ) -> Optional[UserTenant]:
        """Busca relação específica user-tenant."""
        pass
    
    @abstractmethod
    async def search(
        self,
        search_dto: UserTenantSearchDTO
    ) -> Tuple[List[UserTenant], int]:
        """Busca relações com filtros."""
        pass
    
    @abstractmethod
    async def get_user_tenants(
        self,
        user_id: UUID,
        status: Optional[str] = None
    ) -> List[UserTenant]:
        """Lista relações de um usuário."""
        pass
    
    @abstractmethod
    async def get_tenant_users(
        self,
        tenant_id: UUID,
        status: Optional[str] = None,
        department: Optional[str] = None
    ) -> List[UserTenant]:
        """Lista relações de um tenant."""
        pass
    
    @abstractmethod
    async def get_user_subordinates(self, manager_id: UUID, tenant_id: UUID) -> List[UserTenant]:
        """Lista subordinados de um manager."""
        pass
    
    @abstractmethod
    async def get_department_users(
        self,
        tenant_id: UUID,
        department: str
    ) -> List[UserTenant]:
        """Lista usuários de um departamento."""
        pass
    
    @abstractmethod
    async def remove_user_from_tenant(
        self,
        user_id: UUID,
        tenant_id: UUID,
        removed_by: UUID
    ) -> bool:
        """Remove usuário do tenant."""
        pass
    
    @abstractmethod
    async def bulk_update_department(
        self,
        user_ids: List[UUID],
        tenant_id: UUID,
        new_department: str,
        updated_by: UUID
    ) -> int:
        """Atualiza departamento de múltiplos usuários."""
        pass
    
    @abstractmethod
    async def get_org_chart_data(self, tenant_id: UUID) -> List[Dict[str, Any]]:
        """Dados para organograma."""
        pass


class DepartmentRepository(ABC):
    """Interface para repositório de departamentos."""
    
    @abstractmethod
    async def save(self, department: Department) -> Department:
        """Salva um departamento."""
        pass
    
    @abstractmethod
    async def get_by_id(self, department_id: UUID) -> Optional[Department]:
        """Busca departamento por ID."""
        pass
    
    @abstractmethod
    async def get_by_tenant(self, tenant_id: UUID) -> List[Department]:
        """Lista departamentos de um tenant."""
        pass
    
    @abstractmethod
    async def get_by_name(
        self,
        tenant_id: UUID,
        name: str
    ) -> Optional[Department]:
        """Busca departamento por nome no tenant."""
        pass
    
    @abstractmethod
    async def get_root_departments(self, tenant_id: UUID) -> List[Department]:
        """Lista departamentos raiz (sem pai)."""
        pass
    
    @abstractmethod
    async def get_subdepartments(
        self,
        parent_department_id: UUID
    ) -> List[Department]:
        """Lista subdepartamentos."""
        pass
    
    @abstractmethod
    async def get_department_hierarchy(
        self,
        tenant_id: UUID
    ) -> List[Dict[str, Any]]:
        """Hierarquia completa de departamentos."""
        pass
    
    @abstractmethod
    async def delete(self, department_id: UUID) -> bool:
        """Remove departamento."""
        pass
    
    @abstractmethod
    async def name_exists(
        self,
        tenant_id: UUID,
        name: str,
        exclude_department_id: Optional[UUID] = None
    ) -> bool:
        """Verifica se nome já existe no tenant."""
        pass
    
    @abstractmethod
    async def get_department_statistics(
        self,
        department_id: UUID
    ) -> Dict[str, Any]:
        """Estatísticas do departamento."""
        pass