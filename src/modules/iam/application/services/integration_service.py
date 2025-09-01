"""
Serviço de integração entre módulos IAM.
Gerencia comunicação e sincronização entre auth, user, organization e authorization.
"""

from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from uuid import UUID

from core.logger import get_logger

logger = get_logger("iam.integration")


class IAMIntegrationService:
    """
    Serviço para integração e sincronização entre módulos IAM.
    Gerencia eventos, cache compartilhado e consistency checks.
    """
    
    def __init__(
        self,
        auth_use_case,
        user_use_case,
        org_use_case,
        authz_use_case,
        event_bus=None,  # Sistema de eventos opcional
        cache_service=None  # Cache compartilhado opcional
    ):
        self.auth_uc = auth_use_case
        self.user_uc = user_use_case
        self.org_uc = org_use_case
        self.authz_uc = authz_use_case
        self.event_bus = event_bus
        self.cache = cache_service
    
    # ==========================================
    # USER LIFECYCLE EVENTS
    # ==========================================
    
    async def handle_user_created(self, user_id: UUID, tenant_id: Optional[UUID] = None):
        """Processa criação de usuário em todos os módulos."""
        logger.info(f"Processing user created event: {user_id}")
        
        try:
            # 1. Configurar políticas de autorização básicas
            if tenant_id:
                # Atribuir papel padrão se não foi especificado
                user_roles = await self.authz_uc.get_user_roles(user_id, tenant_id)
                if not user_roles:
                    await self.authz_uc.assign_role_to_user(user_id, "viewer", tenant_id)
            
            # 2. Limpar caches relacionados
            if self.cache:
                await self._invalidate_user_cache(user_id)
            
            # 3. Enviar evento se bus disponível
            if self.event_bus:
                await self.event_bus.publish("user.created", {
                    "user_id": str(user_id),
                    "tenant_id": str(tenant_id) if tenant_id else None,
                    "timestamp": datetime.now(timezone.utc).isoformat()
                })
            
            logger.info(f"User created event processed successfully: {user_id}")
            
        except Exception as e:
            logger.error(f"Failed to process user created event: {str(e)}")
            # Não relançar exceção para não quebrar fluxo principal
    
    async def handle_user_deactivated(self, user_id: UUID):
        """Processa desativação de usuário."""
        logger.info(f"Processing user deactivated event: {user_id}")
        
        try:
            # 1. Revogar todas as sessões ativas
            from modules.auth.application.dtos.auth_dto import LogoutDTO
            logout_dto = LogoutDTO(all_devices=True)
            await self.auth_uc.logout(logout_dto, user_id)
            
            # 2. Limpar permissões cache
            if self.cache:
                await self._invalidate_user_cache(user_id)
            
            # 3. Opcional: Suspender em todos os tenants
            # (dependendo da política da aplicação)
            
            logger.info(f"User deactivated event processed: {user_id}")
            
        except Exception as e:
            logger.error(f"Failed to process user deactivated event: {str(e)}")
    
    # ==========================================
    # TENANT LIFECYCLE EVENTS
    # ==========================================
    
    async def handle_tenant_created(self, tenant_id: UUID, created_by: UUID):
        """Processa criação de tenant."""
        logger.info(f"Processing tenant created event: {tenant_id}")
        
        try:
            # 1. Configurar papéis padrão
            await self.authz_uc.setup_default_roles(tenant_id)
            
            # 2. Configurar políticas básicas
            # TODO: Adicionar políticas padrão específicas da aplicação
            
            # 3. Limpar cache de tenants
            if self.cache:
                await self.cache.invalidate_pattern(f"tenant:*")
            
            logger.info(f"Tenant created event processed: {tenant_id}")
            
        except Exception as e:
            logger.error(f"Failed to process tenant created event: {str(e)}")
    
    async def handle_tenant_deactivated(self, tenant_id: UUID, deactivated_by: UUID):
        """Processa desativação de tenant."""
        logger.info(f"Processing tenant deactivated event: {tenant_id}")
        
        try:
            # 1. Revogar sessões de todos usuários do tenant
            tenant_users = await self.org_uc.get_tenant_users(tenant_id, "active")
            
            for user_tenant in tenant_users:
                from modules.auth.application.dtos.auth_dto import LogoutDTO
                logout_dto = LogoutDTO(all_devices=True)
                try:
                    await self.auth_uc.logout(logout_dto, user_tenant.user_id)
                except Exception as e:
                    logger.warning(f"Failed to logout user {user_tenant.user_id}: {e}")
            
            # 2. Limpar todos os caches relacionados
            if self.cache:
                await self._invalidate_tenant_cache(tenant_id)
            
            logger.info(f"Tenant deactivated event processed: {tenant_id}")
            
        except Exception as e:
            logger.error(f"Failed to process tenant deactivated event: {str(e)}")
    
    # ==========================================
    # ROLE & PERMISSION EVENTS
    # ==========================================
    
    async def handle_role_assigned(
        self,
        user_id: UUID,
        role_name: str,
        tenant_id: UUID,
        assigned_by: UUID
    ):
        """Processa atribuição de papel."""
        logger.info(f"Processing role assigned event: {role_name} to {user_id}")
        
        try:
            # 1. Invalidar cache de permissões do usuário
            if self.cache:
                await self._invalidate_user_permissions_cache(user_id, tenant_id)
            
            # 2. Verificar se usuário está ativo no tenant
            user_tenant = await self.org_uc.get_user_tenants(user_id)
            is_active = any(
                ut.tenant_id == tenant_id and ut.status == "active" 
                for ut in user_tenant
            )
            
            if not is_active:
                logger.warning(f"Role assigned to inactive user {user_id} in tenant {tenant_id}")
            
            # 3. Log para auditoria
            # TODO: Implementar log de auditoria detalhado
            
            logger.info(f"Role assigned event processed: {user_id}")
            
        except Exception as e:
            logger.error(f"Failed to process role assigned event: {str(e)}")
    
    async def handle_permission_granted(
        self,
        subject: str,
        resource: str,
        action: str,
        tenant_id: UUID,
        granted_by: Optional[UUID] = None
    ):
        """Processa concessão de permissão."""
        logger.info(f"Processing permission granted: {subject} -> {action} on {resource}")
        
        try:
            # 1. Invalidar cache de permissões
            if subject.startswith("user:"):
                user_id = UUID(subject.replace("user:", ""))
                if self.cache:
                    await self._invalidate_user_permissions_cache(user_id, tenant_id)
            elif subject.startswith("role:"):
                role_name = subject.replace("role:", "")
                if self.cache:
                    await self._invalidate_role_permissions_cache(role_name, tenant_id)
            
            # 2. Verificar consistência
            await self._check_permission_consistency(subject, resource, tenant_id)
            
            logger.info("Permission granted event processed")
            
        except Exception as e:
            logger.error(f"Failed to process permission granted event: {str(e)}")
    
    # ==========================================
    # CONSISTENCY CHECKS
    # ==========================================
    
    async def check_system_consistency(self, tenant_id: Optional[UUID] = None) -> Dict[str, Any]:
        """Verifica consistência entre módulos."""
        logger.info(f"Running consistency check for tenant {tenant_id}")
        
        issues = {
            "users_without_tenant": [],
            "permissions_for_inactive_users": [],
            "orphaned_sessions": [],
            "invalid_role_assignments": [],
            "total_issues": 0
        }
        
        try:
            # 1. Usuários sem tenant ativo
            if tenant_id:
                tenant_users = await self.org_uc.get_tenant_users(tenant_id)
                for ut in tenant_users:
                    user = await self.user_uc.get_user(ut.user_id)
                    if not user.is_active and ut.status == "active":
                        issues["users_without_tenant"].append({
                            "user_id": str(ut.user_id),
                            "user_status": "inactive",
                            "tenant_status": ut.status
                        })
            
            # 2. Permissões para usuários inativos
            # TODO: Implementar verificação de permissões orphanadas
            
            # 3. Sessões órfãs
            # TODO: Implementar verificação de sessões sem usuário ativo
            
            # 4. Atribuições de papel inválidas
            # TODO: Implementar verificação de papéis inexistentes
            
            issues["total_issues"] = sum([
                len(issues["users_without_tenant"]),
                len(issues["permissions_for_inactive_users"]),
                len(issues["orphaned_sessions"]),
                len(issues["invalid_role_assignments"])
            ])
            
            logger.info(f"Consistency check completed: {issues['total_issues']} issues found")
            
            return issues
            
        except Exception as e:
            logger.error(f"Consistency check failed: {str(e)}")
            raise
    
    async def fix_consistency_issues(
        self,
        issues: Dict[str, Any],
        tenant_id: Optional[UUID] = None,
        dry_run: bool = True
    ) -> Dict[str, Any]:
        """Corrige problemas de consistência."""
        logger.info(f"{'DRY RUN: ' if dry_run else ''}Fixing consistency issues")
        
        results = {
            "fixed": 0,
            "failed": 0,
            "actions": []
        }
        
        try:
            # 1. Corrigir usuários sem tenant
            for issue in issues.get("users_without_tenant", []):
                if not dry_run:
                    # TODO: Implementar correção automática
                    pass
                results["actions"].append(f"Would deactivate user {issue['user_id']}")
            
            # 2. Remover permissões de usuários inativos
            # TODO: Implementar limpeza de permissões
            
            # 3. Limpar sessões órfãs
            # TODO: Implementar limpeza de sessões
            
            logger.info(f"Consistency fixes completed: {results}")
            return results
            
        except Exception as e:
            logger.error(f"Failed to fix consistency issues: {str(e)}")
            raise
    
    # ==========================================
    # CACHE MANAGEMENT
    # ==========================================
    
    async def _invalidate_user_cache(self, user_id: UUID):
        """Invalida cache relacionado ao usuário."""
        if not self.cache:
            return
        
        patterns = [
            f"user:{user_id}:*",
            f"permissions:{user_id}:*",
            f"roles:{user_id}:*",
            f"sessions:{user_id}:*"
        ]
        
        for pattern in patterns:
            await self.cache.invalidate_pattern(pattern)
    
    async def _invalidate_tenant_cache(self, tenant_id: UUID):
        """Invalida cache relacionado ao tenant."""
        if not self.cache:
            return
        
        patterns = [
            f"tenant:{tenant_id}:*",
            f"*:*:{tenant_id}",
            f"permissions:*:{tenant_id}",
            f"roles:*:{tenant_id}"
        ]
        
        for pattern in patterns:
            await self.cache.invalidate_pattern(pattern)
    
    async def _invalidate_user_permissions_cache(self, user_id: UUID, tenant_id: UUID):
        """Invalida cache de permissões do usuário."""
        if not self.cache:
            return
        
        patterns = [
            f"permissions:{user_id}:{tenant_id}",
            f"roles:{user_id}:{tenant_id}"
        ]
        
        for pattern in patterns:
            await self.cache.invalidate(pattern)
    
    async def _invalidate_role_permissions_cache(self, role_name: str, tenant_id: UUID):
        """Invalida cache de permissões do papel."""
        if not self.cache:
            return
        
        await self.cache.invalidate(f"role_permissions:{role_name}:{tenant_id}")
    
    async def _check_permission_consistency(
        self,
        subject: str,
        resource: str,
        tenant_id: UUID
    ):
        """Verifica consistência de permissão específica."""
        # TODO: Implementar verificações de consistência específicas
        # - Verificar se subject existe
        # - Verificar se resource é válido
        # - Verificar se tenant está ativo
        pass
    
    # ==========================================
    # HEALTH CHECKS
    # ==========================================
    
    async def health_check(self) -> Dict[str, Any]:
        """Health check dos módulos IAM."""
        health = {
            "status": "healthy",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "modules": {},
            "issues": []
        }
        
        try:
            # TODO: Implementar health checks específicos para cada módulo
            # - Conectividade com banco de dados
            # - Status do Casbin enforcer
            # - Cache availability
            # - Event bus connectivity
            
            modules_to_check = [
                ("auth", self.auth_uc),
                ("user", self.user_uc),
                ("organization", self.org_uc),
                ("authorization", self.authz_uc)
            ]
            
            for module_name, use_case in modules_to_check:
                try:
                    # Verificação básica - se o use case responde
                    if hasattr(use_case, 'health_check'):
                        module_health = await use_case.health_check()
                    else:
                        module_health = {"status": "unknown", "message": "No health check implemented"}
                    
                    health["modules"][module_name] = module_health
                    
                except Exception as e:
                    health["modules"][module_name] = {
                        "status": "unhealthy",
                        "error": str(e)
                    }
                    health["issues"].append(f"{module_name}: {str(e)}")
            
            # Determinar status geral
            unhealthy_modules = [
                name for name, status in health["modules"].items()
                if status.get("status") == "unhealthy"
            ]
            
            if unhealthy_modules:
                health["status"] = "degraded" if len(unhealthy_modules) < len(health["modules"]) else "unhealthy"
            
            return health
            
        except Exception as e:
            logger.error(f"Health check failed: {str(e)}")
            health.update({
                "status": "unhealthy",
                "error": str(e)
            })
            return health