"""
Use case para gerenciamento organizacional.
"""

from datetime import datetime, timezone, timedelta
from typing import List, Optional, Dict, Any, Tuple
from uuid import UUID

from core.logger import get_logger
from ...domain.entities import Tenant, UserTenant, Department
from ...infrastructure.repositories.organization_repository import (
    TenantRepository,
    UserTenantRepository,
    DepartmentRepository
)
from ...application.dtos.organization_dto import (
    TenantCreateDTO,
    TenantUpdateDTO,
    TenantResponseDTO,
    TenantSearchDTO,
    UserTenantCreateDTO,
    UserTenantUpdateDTO,
    UserTenantResponseDTO,
    UserTenantSearchDTO,
    DepartmentCreateDTO,
    DepartmentUpdateDTO,
    DepartmentResponseDTO,
    DepartmentHierarchyDTO,
    TenantStatisticsDTO,
    OrganizationOverviewDTO
)

logger = get_logger("organization.management_use_case")


class OrganizationManagementUseCase:
    """Use case para operações organizacionais."""
    
    def __init__(
        self,
        tenant_repository: TenantRepository,
        user_tenant_repository: UserTenantRepository,
        department_repository: DepartmentRepository
    ):
        self.tenant_repo = tenant_repository
        self.user_tenant_repo = user_tenant_repository
        self.department_repo = department_repository
    
    # === TENANT MANAGEMENT ===
    
    async def create_tenant(
        self,
        dto: TenantCreateDTO,
        created_by: UUID
    ) -> TenantResponseDTO:
        """Cria novo tenant."""
        logger.info(f"Creating tenant {dto.name}")
        
        # Valida slug único
        if await self.tenant_repo.slug_exists(dto.slug):
            raise ValueError(f"Slug '{dto.slug}' already exists")
        
        # Cria tenant
        tenant = Tenant(
            name=dto.name.strip(),
            slug=dto.slug.lower().strip(),
            description=dto.description.strip() if dto.description else None,
            plan_type=dto.plan_type,
            max_users=dto.max_users,
            max_storage_gb=dto.max_storage_gb,
            features=dto.features,
            settings=dto.settings
        )
        
        # Configura trial se plano free
        if tenant.plan_type == "free":
            tenant.trial_ends_at = datetime.now(timezone.utc) + timedelta(days=30)
        
        saved_tenant = await self.tenant_repo.save(tenant)
        
        logger.info(f"Tenant {saved_tenant.id} created successfully")
        return self._tenant_to_response_dto(saved_tenant)
    
    async def update_tenant(
        self,
        tenant_id: UUID,
        dto: TenantUpdateDTO,
        updated_by: UUID
    ) -> TenantResponseDTO:
        """Atualiza tenant."""
        logger.info(f"Updating tenant {tenant_id}")
        
        tenant = await self.tenant_repo.get_by_id(tenant_id)
        if not tenant:
            raise ValueError(f"Tenant {tenant_id} not found")
        
        # Atualiza campos
        if dto.name:
            tenant.name = dto.name.strip()
        if dto.description is not None:
            tenant.description = dto.description.strip() if dto.description else None
        if dto.settings:
            tenant.settings.update(dto.settings)
        if dto.features is not None:
            tenant.features = dto.features
        if dto.max_users is not None:
            tenant.max_users = dto.max_users
        if dto.max_storage_gb is not None:
            tenant.max_storage_gb = dto.max_storage_gb
        if dto.plan_type:
            tenant.update_plan(dto.plan_type)
        
        tenant.updated_at = datetime.now(timezone.utc)
        
        saved_tenant = await self.tenant_repo.save(tenant)
        
        logger.info(f"Tenant {tenant_id} updated successfully")
        return self._tenant_to_response_dto(saved_tenant)
    
    async def get_tenant(self, tenant_id: UUID) -> TenantResponseDTO:
        """Busca tenant por ID."""
        tenant = await self.tenant_repo.get_by_id(tenant_id)
        if not tenant:
            raise ValueError(f"Tenant {tenant_id} not found")
        
        response = self._tenant_to_response_dto(tenant)
        
        # Adiciona estatísticas básicas
        stats = await self.tenant_repo.get_tenant_statistics(tenant_id, False)
        response.user_count = stats.get("user_count", 0)
        response.storage_used_gb = stats.get("storage_used_gb", 0.0)
        response.is_trial_active = tenant.is_trial_active
        
        return response
    
    async def get_tenant_by_slug(self, slug: str) -> TenantResponseDTO:
        """Busca tenant por slug."""
        tenant = await self.tenant_repo.get_by_slug(slug)
        if not tenant:
            raise ValueError(f"Tenant with slug '{slug}' not found")
        
        return self._tenant_to_response_dto(tenant)
    
    async def search_tenants(self, search_dto: TenantSearchDTO) -> Tuple[List[TenantResponseDTO], int]:
        """Busca tenants com filtros."""
        tenants, total_count = await self.tenant_repo.search(search_dto)
        
        tenant_dtos = [self._tenant_to_response_dto(tenant) for tenant in tenants]
        
        return tenant_dtos, total_count
    
    async def deactivate_tenant(
        self,
        tenant_id: UUID,
        deactivated_by: UUID
    ) -> bool:
        """Desativa tenant."""
        logger.info(f"Deactivating tenant {tenant_id}")
        
        tenant = await self.tenant_repo.get_by_id(tenant_id)
        if not tenant:
            raise ValueError(f"Tenant {tenant_id} not found")
        
        tenant.deactivate()
        await self.tenant_repo.save(tenant)
        
        logger.info(f"Tenant {tenant_id} deactivated")
        return True
    
    # === USER-TENANT MANAGEMENT ===
    
    async def add_user_to_tenant(
        self,
        dto: UserTenantCreateDTO,
        role: str = "viewer"  # Para integração com authorization module
    ) -> UserTenantResponseDTO:
        """Adiciona usuário ao tenant."""
        logger.info(f"Adding user {dto.user_id} to tenant {dto.tenant_id}")
        
        # Verifica se relação já existe
        existing = await self.user_tenant_repo.get_by_user_and_tenant(
            dto.user_id, dto.tenant_id
        )
        if existing and existing.is_active:
            raise ValueError("User already belongs to this tenant")
        
        # Verifica limites do tenant
        tenant = await self.tenant_repo.get_by_id(dto.tenant_id)
        if tenant and tenant.max_users:
            current_users = await self.user_tenant_repo.get_tenant_users(dto.tenant_id, "active")
            if len(current_users) >= tenant.max_users:
                raise ValueError("Tenant user limit reached")
        
        # Cria ou reativa relação
        if existing:
            existing.activate()
            existing.update_org_info(
                department=dto.department,
                job_title=dto.job_title,
                manager_id=dto.manager_id,
                cost_center=dto.cost_center,
                location=dto.location
            )
            existing.employment_type = dto.employment_type
            user_tenant = existing
        else:
            user_tenant = UserTenant(
                user_id=dto.user_id,
                tenant_id=dto.tenant_id,
                department=dto.department,
                job_title=dto.job_title,
                manager_id=dto.manager_id,
                cost_center=dto.cost_center,
                location=dto.location,
                employment_type=dto.employment_type,
                invited_by=dto.invited_by
            )
        
        saved_relation = await self.user_tenant_repo.save(user_tenant)
        
        logger.info(f"User {dto.user_id} added to tenant {dto.tenant_id}")
        return await self._user_tenant_to_response_dto(saved_relation)
    
    async def update_user_tenant(
        self,
        user_id: UUID,
        tenant_id: UUID,
        dto: UserTenantUpdateDTO,
        updated_by: UUID
    ) -> UserTenantResponseDTO:
        """Atualiza relação user-tenant."""
        logger.info(f"Updating user {user_id} in tenant {tenant_id}")
        
        user_tenant = await self.user_tenant_repo.get_by_user_and_tenant(user_id, tenant_id)
        if not user_tenant:
            raise ValueError("User-tenant relationship not found")
        
        # Atualiza campos organizacionais
        user_tenant.update_org_info(
            department=dto.department,
            job_title=dto.job_title,
            manager_id=dto.manager_id,
            cost_center=dto.cost_center,
            location=dto.location
        )
        
        if dto.employment_type:
            user_tenant.employment_type = dto.employment_type
        
        if dto.status:
            if dto.status == "suspended":
                user_tenant.suspend(updated_by)
            elif dto.status == "active":
                user_tenant.activate()
            elif dto.status == "removed":
                user_tenant.remove(updated_by)
        
        saved_relation = await self.user_tenant_repo.save(user_tenant)
        
        logger.info(f"User-tenant relationship updated")
        return await self._user_tenant_to_response_dto(saved_relation)
    
    async def remove_user_from_tenant(
        self,
        user_id: UUID,
        tenant_id: UUID,
        removed_by: UUID
    ) -> bool:
        """Remove usuário do tenant."""
        logger.info(f"Removing user {user_id} from tenant {tenant_id}")
        
        success = await self.user_tenant_repo.remove_user_from_tenant(
            user_id, tenant_id, removed_by
        )
        
        if success:
            logger.info(f"User {user_id} removed from tenant {tenant_id}")
        
        return success
    
    async def get_tenant_users(
        self,
        tenant_id: UUID,
        status: Optional[str] = None,
        department: Optional[str] = None
    ) -> List[UserTenantResponseDTO]:
        """Lista usuários do tenant."""
        user_tenants = await self.user_tenant_repo.get_tenant_users(
            tenant_id, status, department
        )
        
        return [
            await self._user_tenant_to_response_dto(ut) 
            for ut in user_tenants
        ]
    
    async def get_user_tenants(
        self,
        user_id: UUID,
        status: Optional[str] = None
    ) -> List[UserTenantResponseDTO]:
        """Lista tenants do usuário."""
        user_tenants = await self.user_tenant_repo.get_user_tenants(user_id, status)
        
        return [
            await self._user_tenant_to_response_dto(ut)
            for ut in user_tenants
        ]
    
    # === DEPARTMENT MANAGEMENT ===
    
    async def create_department(
        self,
        dto: DepartmentCreateDTO,
        created_by: UUID
    ) -> DepartmentResponseDTO:
        """Cria departamento."""
        logger.info(f"Creating department {dto.name} in tenant {dto.tenant_id}")
        
        # Verifica nome único no tenant
        if await self.department_repo.name_exists(dto.tenant_id, dto.name):
            raise ValueError(f"Department '{dto.name}' already exists in tenant")
        
        department = Department(
            tenant_id=dto.tenant_id,
            name=dto.name.strip(),
            description=dto.description.strip() if dto.description else None,
            parent_department_id=dto.parent_department_id,
            manager_id=dto.manager_id,
            cost_center=dto.cost_center,
            metadata=dto.metadata
        )
        
        saved_department = await self.department_repo.save(department)
        
        logger.info(f"Department {saved_department.id} created")
        return await self._department_to_response_dto(saved_department)
    
    async def get_tenant_departments(
        self,
        tenant_id: UUID,
        include_hierarchy: bool = False
    ) -> List[DepartmentResponseDTO]:
        """Lista departamentos do tenant."""
        departments = await self.department_repo.get_by_tenant(tenant_id)
        
        department_dtos = []
        for dept in departments:
            dto = await self._department_to_response_dto(dept)
            if include_hierarchy:
                subdepts = await self.department_repo.get_subdepartments(dept.id)
                dto.subdepartments = [
                    await self._department_to_response_dto(sub) 
                    for sub in subdepts
                ]
            department_dtos.append(dto)
        
        return department_dtos
    
    async def get_department_hierarchy(
        self,
        tenant_id: UUID
    ) -> List[DepartmentHierarchyDTO]:
        """Hierarquia de departamentos."""
        hierarchy_data = await self.department_repo.get_department_hierarchy(tenant_id)
        
        # Converte dados para DTOs hierárquicos
        # TODO: Implementar lógica de construção da árvore
        return []
    
    # === STATISTICS & OVERVIEW ===
    
    async def get_tenant_statistics(self, tenant_id: UUID) -> TenantStatisticsDTO:
        """Estatísticas completas do tenant."""
        tenant = await self.tenant_repo.get_by_id(tenant_id)
        if not tenant:
            raise ValueError(f"Tenant {tenant_id} not found")
        
        stats = await self.tenant_repo.get_tenant_statistics(tenant_id, True)
        
        return TenantStatisticsDTO(
            tenant_id=tenant_id,
            tenant_name=tenant.name,
            user_count=stats.get("user_count", 0),
            active_user_count=stats.get("active_user_count", 0),
            department_count=stats.get("department_count", 0),
            plan_type=tenant.plan_type,
            storage_used_gb=stats.get("storage_used_gb", 0.0),
            storage_limit_gb=tenant.max_storage_gb,
            features_enabled=tenant.features,
            created_at=tenant.created_at,
            users_joined_last_30_days=stats.get("users_joined_last_30_days", 0),
            users_by_department=stats.get("users_by_department", {}),
            user_activity_stats=stats.get("user_activity_stats", {})
        )
    
    async def get_organization_overview(self, tenant_id: UUID) -> OrganizationOverviewDTO:
        """Visão geral organizacional."""
        tenant = await self.get_tenant(tenant_id)
        departments = await self.get_tenant_departments(tenant_id)
        user_tenants = await self.get_tenant_users(tenant_id, "active")
        
        # Estatísticas
        total_users = len(user_tenants)
        active_users = len([ut for ut in user_tenants if ut.status == "active"])
        
        # Últimos que entraram (últimos 30 dias)
        thirty_days_ago = datetime.now(timezone.utc) - timedelta(days=30)
        recent_joiners = [
            ut for ut in user_tenants 
            if ut.joined_at >= thirty_days_ago
        ][:10]  # Top 10
        
        # Distribuição por departamento
        user_distribution = {}
        for ut in user_tenants:
            dept = ut.department or "No Department"
            user_distribution[dept] = user_distribution.get(dept, 0) + 1
        
        return OrganizationOverviewDTO(
            tenant=tenant,
            total_users=total_users,
            active_users=active_users,
            departments=departments,
            recent_joiners=recent_joiners,
            user_distribution=user_distribution
        )
    
    # === HELPER METHODS ===
    
    def _tenant_to_response_dto(self, tenant: Tenant) -> TenantResponseDTO:
        """Converte Tenant para DTO de resposta."""
        return TenantResponseDTO(
            id=tenant.id,
            name=tenant.name,
            slug=tenant.slug,
            description=tenant.description,
            is_active=tenant.is_active,
            settings=tenant.settings,
            features=tenant.features,
            max_users=tenant.max_users,
            max_storage_gb=tenant.max_storage_gb,
            plan_type=tenant.plan_type,
            trial_ends_at=tenant.trial_ends_at,
            metadata=tenant.metadata,
            created_at=tenant.created_at,
            updated_at=tenant.updated_at
        )
    
    async def _user_tenant_to_response_dto(self, user_tenant: UserTenant) -> UserTenantResponseDTO:
        """Converte UserTenant para DTO de resposta."""
        # TODO: Buscar dados relacionados (user_name, tenant_name, etc.)
        return UserTenantResponseDTO(
            id=user_tenant.id,
            user_id=user_tenant.user_id,
            tenant_id=user_tenant.tenant_id,
            status=user_tenant.status,
            department=user_tenant.department,
            job_title=user_tenant.job_title,
            manager_id=user_tenant.manager_id,
            cost_center=user_tenant.cost_center,
            location=user_tenant.location,
            employment_type=user_tenant.employment_type,
            joined_at=user_tenant.joined_at,
            invited_by=user_tenant.invited_by,
            created_at=user_tenant.created_at,
            updated_at=user_tenant.updated_at
        )
    
    async def _department_to_response_dto(self, department: Department) -> DepartmentResponseDTO:
        """Converte Department para DTO de resposta."""
        # TODO: Buscar dados relacionados (parent_name, manager_name, employee_count)
        return DepartmentResponseDTO(
            id=department.id,
            tenant_id=department.tenant_id,
            name=department.name,
            description=department.description,
            parent_department_id=department.parent_department_id,
            manager_id=department.manager_id,
            cost_center=department.cost_center,
            metadata=department.metadata,
            created_at=department.created_at,
            updated_at=department.updated_at
        )