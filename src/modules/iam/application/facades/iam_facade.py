"""
Facade IAM para orquestração de operações complexas entre módulos.
"""

from datetime import datetime, timezone, timedelta
from typing import List, Optional, Dict, Any, Tuple
from uuid import UUID

from core.logger import get_logger

# Import dos use cases dos outros módulos
# from modules.auth.application.use_cases.authentication_use_case import AuthenticationUseCase
# from modules.user.application.use_cases.user_management_use_case import UserManagementUseCase
# from modules.organization.application.use_cases.organization_management_use_case import OrganizationManagementUseCase
# from modules.authorization.application.use_cases.authorization_use_case import AuthorizationUseCase

logger = get_logger("iam.facade")


class IAMFacade:
    """
    Facade unificado para operações de Identity and Access Management.
    Orquestra interações complexas entre auth, user, organization e authorization.
    """
    
    def __init__(
        self,
        auth_use_case,  # AuthenticationUseCase
        user_use_case,  # UserManagementUseCase
        org_use_case,   # OrganizationManagementUseCase
        authz_use_case, # AuthorizationUseCase
    ):
        self.auth_uc = auth_use_case
        self.user_uc = user_use_case
        self.org_uc = org_use_case
        self.authz_uc = authz_use_case
    
    # ==========================================
    # COMPLETE USER ONBOARDING
    # ==========================================
    
    async def onboard_user_to_tenant(
        self,
        email: str,
        name: str,
        password: str,
        tenant_id: UUID,
        role: str = "viewer",
        department: Optional[str] = None,
        job_title: Optional[str] = None,
        invited_by: Optional[UUID] = None,
        send_welcome: bool = True
    ) -> Dict[str, Any]:
        """
        Processo completo de onboarding de usuário:
        1. Cria usuário
        2. Adiciona ao tenant
        3. Atribui papel
        4. Configura permissões padrão
        """
        logger.info(f"Starting user onboarding: {email} to tenant {tenant_id}")
        
        try:
            # 1. Criar usuário
            from modules.user.application.dtos.user_dto import UserCreateDTO
            user_dto = UserCreateDTO(
                email=email,
                name=name,
                password=password,
                primary_tenant_id=tenant_id
            )
            user = await self.user_uc.create_user(user_dto, invited_by)
            
            # 2. Adicionar ao tenant
            from modules.organization.application.dtos.organization_dto import UserTenantCreateDTO
            user_tenant_dto = UserTenantCreateDTO(
                user_id=user.id,
                tenant_id=tenant_id,
                department=department,
                job_title=job_title,
                invited_by=invited_by
            )
            user_tenant = await self.org_uc.add_user_to_tenant(user_tenant_dto, role)
            
            # 3. Atribuir papel
            success = await self.authz_uc.assign_role_to_user(
                user.id, role, tenant_id
            )
            
            if not success:
                logger.warning(f"Failed to assign role {role} to user {user.id}")
            
            # 4. Log do onboarding
            logger.info(f"User onboarding completed: {user.id} as {role} in {tenant_id}")
            
            return {
                "user": user,
                "user_tenant": user_tenant,
                "role_assigned": success,
                "onboarding_completed": True
            }
            
        except Exception as e:
            logger.error(f"User onboarding failed for {email}: {str(e)}")
            # TODO: Implementar rollback se necessário
            raise
    
    async def offboard_user_from_tenant(
        self,
        user_id: UUID,
        tenant_id: UUID,
        removed_by: UUID,
        revoke_sessions: bool = True,
        transfer_resources: bool = False,
        new_owner_id: Optional[UUID] = None
    ) -> Dict[str, Any]:
        """
        Processo completo de offboarding de usuário:
        1. Revoga sessões
        2. Remove permissões
        3. Remove do tenant
        4. Transfere recursos (opcional)
        """
        logger.info(f"Starting user offboarding: {user_id} from tenant {tenant_id}")
        
        try:
            results = {}
            
            # 1. Revogar sessões se solicitado
            if revoke_sessions:
                from modules.auth.application.dtos.auth_dto import LogoutDTO
                logout_dto = LogoutDTO(all_devices=True)
                results["sessions_revoked"] = await self.auth_uc.logout(logout_dto, user_id)
            
            # 2. Remover todas permissões do tenant
            results["permissions_removed"] = await self.authz_uc.remove_user_from_tenant(
                user_id, tenant_id
            )
            
            # 3. Remover do tenant
            results["tenant_removed"] = await self.org_uc.remove_user_from_tenant(
                user_id, tenant_id, removed_by
            )
            
            # 4. Transferir recursos se solicitado
            if transfer_resources and new_owner_id:
                # TODO: Implementar transferência de recursos
                results["resources_transferred"] = await self._transfer_user_resources(
                    user_id, new_owner_id, tenant_id
                )
            
            logger.info(f"User offboarding completed: {user_id}")
            
            return results
            
        except Exception as e:
            logger.error(f"User offboarding failed for {user_id}: {str(e)}")
            raise
    
    # ==========================================
    # COMPLETE AUTHENTICATION & AUTHORIZATION
    # ==========================================
    
    async def authenticate_and_authorize(
        self,
        email: str,
        password: str,
        tenant_id: Optional[UUID] = None,
        required_permissions: Optional[Dict[str, str]] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Processo completo de autenticação e autorização:
        1. Valida credenciais
        2. Busca dados do usuário
        3. Verifica permissões
        4. Cria sessão
        5. Retorna token com permissões
        """
        logger.info(f"Starting authentication for {email}")
        
        try:
            # 1. Buscar usuário por email
            user = await self.user_uc.get_user_by_email(email)
            
            # 2. Buscar hash da senha
            password_hash = await self.user_uc.get_user_password_hash(user.id)
            if not password_hash:
                raise ValueError("Invalid credentials")
            
            # 3. Buscar permissões se tenant especificado
            permissions = {}
            if tenant_id:
                permissions = await self.authz_uc.get_user_permissions(
                    user.id, tenant_id
                )
                # Converter sets para lists para JSON
                permissions = {k: list(v) for k, v in permissions.items()}
            
            # 4. Verificar permissões necessárias se fornecidas
            if required_permissions and tenant_id:
                for resource, action in required_permissions.items():
                    if not await self.authz_uc.check_permission(
                        user.id, resource, action, tenant_id
                    ):
                        raise ValueError(f"Insufficient permissions: {action} on {resource}")
            
            # 5. Fazer login
            from modules.auth.application.dtos.auth_dto import LoginDTO
            login_dto = LoginDTO(
                email=email,
                password=password,
                tenant_id=tenant_id
            )
            
            user_data = {
                "id": user.id,
                "email": user.email,
                "name": user.name,
                "is_active": user.is_active,
                "hashed_password": password_hash
            }
            
            auth_response = await self.auth_uc.login(
                login_dto, user_data, permissions, ip_address, user_agent
            )
            
            # 6. Atualizar last_login no usuário
            await self.user_uc.update_user(
                user.id,
                # Assumindo que temos um método para atualizar last_login
            )
            
            logger.info(f"Authentication successful for user {user.id}")
            
            return {
                "auth": auth_response,
                "user": user,
                "permissions": permissions,
                "tenant_id": tenant_id
            }
            
        except Exception as e:
            logger.error(f"Authentication failed for {email}: {str(e)}")
            raise
    
    # ==========================================
    # TENANT SETUP WITH DEFAULT ROLES
    # ==========================================
    
    async def setup_new_tenant_with_owner(
        self,
        tenant_name: str,
        tenant_slug: str,
        owner_email: str,
        owner_name: str,
        owner_password: str,
        plan_type: str = "free"
    ) -> Dict[str, Any]:
        """
        Configuração completa de novo tenant:
        1. Cria tenant
        2. Configura papéis padrão
        3. Cria usuário owner
        4. Atribui como super_admin
        """
        logger.info(f"Setting up new tenant: {tenant_name}")
        
        try:
            # 1. Criar tenant
            from modules.organization.application.dtos.organization_dto import TenantCreateDTO
            tenant_dto = TenantCreateDTO(
                name=tenant_name,
                slug=tenant_slug,
                plan_type=plan_type
            )
            
            # Criar usuário temporário para ser owner
            from modules.user.application.dtos.user_dto import UserCreateDTO
            owner_dto = UserCreateDTO(
                email=owner_email,
                name=owner_name,
                password=owner_password
            )
            owner_user = await self.user_uc.create_user(owner_dto)
            
            # Criar tenant com owner
            tenant = await self.org_uc.create_tenant(tenant_dto, owner_user.id)
            
            # 2. Configurar papéis padrão via Casbin
            await self.authz_uc.setup_default_roles(tenant.id)
            
            # 3. Atribuir owner como super_admin
            await self.authz_uc.assign_role_to_user(
                owner_user.id, "super_admin", tenant.id
            )
            
            # 4. Adicionar owner ao tenant
            from modules.organization.application.dtos.organization_dto import UserTenantCreateDTO
            user_tenant_dto = UserTenantCreateDTO(
                user_id=owner_user.id,
                tenant_id=tenant.id,
                job_title="Owner"
            )
            user_tenant = await self.org_uc.add_user_to_tenant(user_tenant_dto)
            
            logger.info(f"Tenant setup completed: {tenant.id}")
            
            return {
                "tenant": tenant,
                "owner": owner_user,
                "user_tenant": user_tenant,
                "roles_configured": True
            }
            
        except Exception as e:
            logger.error(f"Tenant setup failed: {str(e)}")
            # TODO: Implementar rollback completo
            raise
    
    # ==========================================
    # PERMISSION MANAGEMENT WITH CONTEXT
    # ==========================================
    
    async def grant_resource_access_with_context(
        self,
        user_id: UUID,
        resource_type: str,
        resource_id: UUID,
        access_level: str,
        tenant_id: UUID,
        granted_by: UUID,
        context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Concede acesso a recurso com contexto completo:
        1. Valida permissões do concedente
        2. Configura hierarquia se necessário
        3. Concede permissões granulares
        4. Registra auditoria
        """
        logger.info(f"Granting {access_level} access to {resource_type}:{resource_id} for user {user_id}")
        
        try:
            # 1. Verificar se quem está concedendo tem permissão
            can_grant = await self.authz_uc.check_permission(
                granted_by, f"{resource_type}:{resource_id}", "admin", tenant_id
            )
            
            if not can_grant:
                raise ValueError("Insufficient permissions to grant access")
            
            # 2. Conceder acesso baseado no tipo de recurso
            if resource_type == "folder":
                success = await self.authz_uc.grant_folder_access(
                    user_id, resource_id, access_level, tenant_id
                )
            else:
                # Mapear níveis de acesso para ações
                actions = self._map_access_level_to_actions(access_level)
                success = True
                
                for action in actions:
                    result = await self.authz_uc.grant_permission_to_user(
                        user_id, f"{resource_type}:{resource_id}", action, tenant_id
                    )
                    success = success and result
            
            # 3. Registrar contexto se fornecido
            if context and success:
                # TODO: Implementar logging de contexto para auditoria
                pass
            
            return {
                "success": success,
                "user_id": user_id,
                "resource": f"{resource_type}:{resource_id}",
                "access_level": access_level,
                "granted_by": granted_by,
                "context": context
            }
            
        except Exception as e:
            logger.error(f"Failed to grant access: {str(e)}")
            raise
    
    # ==========================================
    # BULK OPERATIONS
    # ==========================================
    
    async def bulk_user_role_assignment(
        self,
        user_ids: List[UUID],
        role_name: str,
        tenant_id: UUID,
        assigned_by: UUID
    ) -> Dict[str, Any]:
        """
        Atribui papel a múltiplos usuários em lote.
        """
        logger.info(f"Bulk assigning role {role_name} to {len(user_ids)} users")
        
        successful = []
        failed = []
        
        for user_id in user_ids:
            try:
                success = await self.authz_uc.assign_role_to_user(
                    user_id, role_name, tenant_id
                )
                if success:
                    successful.append(user_id)
                else:
                    failed.append({"user_id": user_id, "error": "Assignment failed"})
            except Exception as e:
                failed.append({"user_id": user_id, "error": str(e)})
        
        return {
            "total_requested": len(user_ids),
            "successful": len(successful),
            "failed": len(failed),
            "successful_users": successful,
            "failed_users": failed
        }
    
    # ==========================================
    # UTILITY METHODS
    # ==========================================
    
    def _map_access_level_to_actions(self, access_level: str) -> List[str]:
        """Mapeia níveis de acesso para ações específicas."""
        mapping = {
            "read": ["read"],
            "write": ["read", "write"],
            "admin": ["read", "write", "admin", "delete"]
        }
        return mapping.get(access_level, ["read"])
    
    async def _transfer_user_resources(
        self,
        from_user_id: UUID,
        to_user_id: UUID,
        tenant_id: UUID
    ) -> bool:
        """Transfere recursos de um usuário para outro."""
        # TODO: Implementar lógica de transferência
        # 1. Buscar todos recursos owned pelo from_user
        # 2. Transferir ownership
        # 3. Atualizar permissões
        logger.info(f"Transferring resources from {from_user_id} to {to_user_id}")
        return True
    
    # ==========================================
    # ADMIN OPERATIONS
    # ==========================================
    
    async def get_tenant_iam_overview(self, tenant_id: UUID) -> Dict[str, Any]:
        """Visão geral completa de IAM do tenant."""
        try:
            # Buscar dados de todos os módulos
            tenant_stats = await self.authz_uc.get_tenant_statistics(tenant_id)
            org_overview = await self.org_uc.get_organization_overview(tenant_id)
            user_stats = await self.user_uc.get_user_statistics(tenant_id)
            
            return {
                "tenant_id": tenant_id,
                "authorization": tenant_stats,
                "organization": org_overview,
                "users": user_stats,
                "generated_at": datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to get IAM overview for tenant {tenant_id}: {str(e)}")
            raise