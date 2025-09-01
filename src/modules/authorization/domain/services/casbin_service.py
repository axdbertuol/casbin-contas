"""
Serviço centralizado Casbin para gerenciar todas autorizações.
Sistema multi-tenant com papéis, permissões e hierarquia de recursos.
"""

import casbin
from typing import List, Set, Dict, Optional, Tuple
from uuid import UUID
from datetime import datetime
from core.logger import get_logger

logger = get_logger("iam.casbin")


class CasbinService:
    """
    Serviço unificado para todas operações de autorização via Casbin.
    Gerencia papéis, permissões e políticas em contexto multi-tenant.
    """
    
    def __init__(self, enforcer: casbin.Enforcer):
        self.enforcer = enforcer
    
    # ==========================================
    # Role Management
    # ==========================================
    
    def create_role(
        self, 
        role_name: str, 
        tenant_id: UUID,
        description: Optional[str] = None
    ) -> bool:
        """
        Cria um papel no tenant.
        Papel é um agrupamento lógico de permissões.
        """
        role = f"role:{role_name}"
        tenant = str(tenant_id)
        
        # Adiciona política base para marcar que o papel existe
        success = self.enforcer.add_policy(
            role, 
            "system:role", 
            "exists", 
            tenant, 
            "allow",
            description or ""
        )
        
        if success:
            logger.info(f"Role {role_name} created in tenant {tenant_id}")
        
        return success
    
    def delete_role(self, role_name: str, tenant_id: UUID) -> bool:
        """Remove um papel e todas suas permissões."""
        role = f"role:{role_name}"
        tenant = str(tenant_id)
        
        # Remove todas políticas do papel
        removed = self.enforcer.remove_filtered_policy(0, role, "", "", tenant)
        
        # Remove todas atribuições do papel
        removed = removed or self.enforcer.remove_filtered_grouping_policy(
            1, role, tenant
        )
        
        if removed:
            logger.info(f"Role {role_name} deleted from tenant {tenant_id}")
        
        return removed
    
    def assign_role_to_user(
        self, 
        user_id: UUID, 
        role_name: str, 
        tenant_id: UUID
    ) -> bool:
        """Atribui papel ao usuário no tenant."""
        user = f"user:{user_id}"
        role = f"role:{role_name}"
        tenant = str(tenant_id)
        
        success = self.enforcer.add_grouping_policy(user, role, tenant)
        
        if success:
            logger.info(f"Role {role_name} assigned to user {user_id} in tenant {tenant_id}")
        
        return success
    
    def remove_role_from_user(
        self,
        user_id: UUID,
        role_name: str,
        tenant_id: UUID
    ) -> bool:
        """Remove papel do usuário."""
        user = f"user:{user_id}"
        role = f"role:{role_name}"
        tenant = str(tenant_id)
        
        success = self.enforcer.remove_grouping_policy(user, role, tenant)
        
        if success:
            logger.info(f"Role {role_name} removed from user {user_id}")
        
        return success
    
    def get_user_roles(self, user_id: UUID, tenant_id: UUID) -> List[str]:
        """Lista papéis do usuário no tenant."""
        user = f"user:{user_id}"
        tenant = str(tenant_id)
        
        roles = self.enforcer.get_roles_for_user_in_domain(user, tenant)
        # Remove prefixo "role:"
        return [r.replace("role:", "") for r in roles if r.startswith("role:")]
    
    def get_all_roles(self, tenant_id: UUID) -> List[str]:
        """Lista todos os papéis do tenant."""
        tenant = str(tenant_id)
        all_subjects = self.enforcer.get_all_subjects()
        
        roles = []
        for subject in all_subjects:
            if subject.startswith("role:"):
                # Verifica se o papel pertence ao tenant
                policies = self.enforcer.get_filtered_policy(0, subject, "", "", tenant)
                if policies:
                    roles.append(subject.replace("role:", ""))
        
        return list(set(roles))
    
    def get_users_with_role(
        self, 
        role_name: str, 
        tenant_id: UUID
    ) -> List[UUID]:
        """Lista usuários com determinado papel."""
        role = f"role:{role_name}"
        tenant = str(tenant_id)
        
        users = self.enforcer.get_users_for_role_in_domain(role, tenant)
        
        result = []
        for user in users:
            if user.startswith("user:"):
                try:
                    result.append(UUID(user.replace("user:", "")))
                except ValueError:
                    continue
        
        return result
    
    # ==========================================
    # Permission Management
    # ==========================================
    
    def grant_permission(
        self,
        subject: str,  # user:id ou role:name
        resource: str,  # folder:id, api:endpoint, etc
        action: str,    # read, write, delete, etc
        tenant_id: UUID,
        effect: str = "allow"
    ) -> bool:
        """Concede permissão a usuário ou papel."""
        tenant = str(tenant_id)
        
        success = self.enforcer.add_policy(
            subject, resource, action, tenant, effect
        )
        
        if success:
            logger.info(f"Permission granted: {subject} can {action} {resource} in {tenant}")
        
        return success
    
    def revoke_permission(
        self,
        subject: str,
        resource: str,
        action: str,
        tenant_id: UUID
    ) -> bool:
        """Revoga permissão."""
        tenant = str(tenant_id)
        
        # Remove tanto allow quanto deny
        removed = False
        for effect in ["allow", "deny"]:
            if self.enforcer.remove_policy(
                subject, resource, action, tenant, effect
            ):
                removed = True
        
        if removed:
            logger.info(f"Permission revoked: {subject} {action} {resource} in {tenant}")
        
        return removed
    
    def grant_role_permission(
        self,
        role_name: str,
        resource: str,
        action: str,
        tenant_id: UUID,
        effect: str = "allow"
    ) -> bool:
        """Concede permissão a um papel."""
        role = f"role:{role_name}"
        return self.grant_permission(role, resource, action, tenant_id, effect)
    
    def check_permission(
        self,
        user_id: UUID,
        resource: str,
        action: str,
        tenant_id: UUID
    ) -> bool:
        """Verifica se usuário tem permissão."""
        user = f"user:{user_id}"
        tenant = str(tenant_id)
        
        result = self.enforcer.enforce(user, resource, action, tenant)
        
        logger.debug(f"Permission check: {user} {action} {resource} in {tenant} = {result}")
        return result
    
    def get_user_permissions(
        self,
        user_id: UUID,
        tenant_id: UUID,
        resource_type: Optional[str] = None
    ) -> Dict[str, Set[str]]:
        """
        Lista todas permissões efetivas do usuário.
        Inclui permissões diretas e via papéis.
        """
        user = f"user:{user_id}"
        tenant = str(tenant_id)
        
        permissions = {}
        
        # Permissões diretas
        policies = self.enforcer.get_filtered_policy(0, user, "", "", tenant)
        for policy in policies:
            if len(policy) >= 5 and policy[4] == "allow":
                resource = policy[1]
                action = policy[2]
                
                if resource_type and not resource.startswith(f"{resource_type}:"):
                    continue
                    
                if resource not in permissions:
                    permissions[resource] = set()
                permissions[resource].add(action)
        
        # Permissões via papéis
        roles = self.enforcer.get_roles_for_user_in_domain(user, tenant)
        for role in roles:
            role_policies = self.enforcer.get_filtered_policy(0, role, "", "", tenant)
            for policy in role_policies:
                if len(policy) >= 5 and policy[4] == "allow":
                    resource = policy[1]
                    action = policy[2]
                    
                    if resource_type and not resource.startswith(f"{resource_type}:"):
                        continue
                        
                    if resource not in permissions:
                        permissions[resource] = set()
                    permissions[resource].add(action)
        
        return permissions
    
    def get_role_permissions(
        self,
        role_name: str,
        tenant_id: UUID
    ) -> Dict[str, Set[str]]:
        """Lista permissões de um papel."""
        role = f"role:{role_name}"
        tenant = str(tenant_id)
        
        permissions = {}
        policies = self.enforcer.get_filtered_policy(0, role, "", "", tenant)
        
        for policy in policies:
            if len(policy) >= 5 and policy[4] == "allow":
                resource = policy[1]
                action = policy[2]
                
                if resource == "system:role" and action == "exists":
                    continue  # Skip marker policy
                    
                if resource not in permissions:
                    permissions[resource] = set()
                permissions[resource].add(action)
        
        return permissions
    
    # ==========================================
    # Folder-specific Operations
    # ==========================================
    
    def grant_folder_access(
        self,
        user_id: UUID,
        folder_id: UUID,
        permission_level: str,  # read, write, admin
        tenant_id: UUID
    ) -> bool:
        """Concede acesso a pasta com nível específico."""
        user = f"user:{user_id}"
        folder = f"folder:{folder_id}"
        tenant = str(tenant_id)
        
        # Hierarquia de permissões
        if permission_level == "admin":
            self.enforcer.add_policy(user, folder, "admin", tenant, "allow")
            self.enforcer.add_policy(user, folder, "write", tenant, "allow")
            self.enforcer.add_policy(user, folder, "read", tenant, "allow")
        elif permission_level == "write":
            self.enforcer.add_policy(user, folder, "write", tenant, "allow")
            self.enforcer.add_policy(user, folder, "read", tenant, "allow")
        else:
            self.enforcer.add_policy(user, folder, "read", tenant, "allow")
        
        logger.info(f"Folder access granted: user {user_id} has {permission_level} on folder {folder_id}")
        return True
    
    def revoke_folder_access(
        self,
        user_id: UUID,
        folder_id: UUID,
        tenant_id: UUID
    ) -> bool:
        """Remove todo acesso do usuário à pasta."""
        user = f"user:{user_id}"
        folder = f"folder:{folder_id}"
        tenant = str(tenant_id)
        
        removed = False
        for action in ["read", "write", "admin"]:
            if self.enforcer.remove_policy(user, folder, action, tenant, "allow"):
                removed = True
        
        if removed:
            logger.info(f"Folder access revoked: user {user_id} on folder {folder_id}")
        
        return removed
    
    def set_folder_hierarchy(
        self,
        child_id: UUID,
        parent_id: UUID,
        tenant_id: UUID
    ) -> bool:
        """Define hierarquia de pastas (herança de permissões)."""
        child = f"folder:{child_id}"
        parent = f"folder:{parent_id}"
        tenant = str(tenant_id)
        
        # g2 para hierarquia de recursos
        success = self.enforcer.add_named_grouping_policy("g2", child, parent, tenant)
        
        if success:
            logger.info(f"Folder hierarchy set: {child_id} inherits from {parent_id}")
        
        return success
    
    def remove_folder_hierarchy(
        self,
        child_id: UUID,
        parent_id: UUID,
        tenant_id: UUID
    ) -> bool:
        """Remove hierarquia de pastas."""
        child = f"folder:{child_id}"
        parent = f"folder:{parent_id}"
        tenant = str(tenant_id)
        
        success = self.enforcer.remove_named_grouping_policy("g2", child, parent, tenant)
        
        if success:
            logger.info(f"Folder hierarchy removed: {child_id} from {parent_id}")
        
        return success
    
    def get_accessible_folders(
        self,
        user_id: UUID,
        tenant_id: UUID,
        min_permission: str = "read"
    ) -> Set[UUID]:
        """Lista pastas acessíveis ao usuário."""
        permissions = self.get_user_permissions(user_id, tenant_id, "folder")
        
        folders = set()
        for resource, actions in permissions.items():
            if not resource.startswith("folder:"):
                continue
                
            has_access = False
            if min_permission == "read" and actions:
                has_access = True
            elif min_permission == "write" and ("write" in actions or "admin" in actions):
                has_access = True
            elif min_permission == "admin" and "admin" in actions:
                has_access = True
            
            if has_access:
                try:
                    folder_id = UUID(resource.replace("folder:", ""))
                    folders.add(folder_id)
                except ValueError:
                    continue
        
        return folders
    
    def get_folder_users(
        self,
        folder_id: UUID,
        tenant_id: UUID,
        min_permission: str = "read"
    ) -> List[Tuple[UUID, Set[str]]]:
        """
        Lista usuários com acesso à pasta.
        Retorna lista de tuplas (user_id, permissions).
        """
        folder = f"folder:{folder_id}"
        tenant = str(tenant_id)
        
        users_permissions = {}
        
        # Busca todas políticas para a pasta
        all_policies = self.enforcer.get_filtered_policy(1, folder, "", tenant)
        
        for policy in all_policies:
            if len(policy) >= 5 and policy[4] == "allow":
                subject = policy[0]
                action = policy[2]
                
                # Processa usuários diretos
                if subject.startswith("user:"):
                    user_id = UUID(subject.replace("user:", ""))
                    if user_id not in users_permissions:
                        users_permissions[user_id] = set()
                    users_permissions[user_id].add(action)
                
                # Processa papéis
                elif subject.startswith("role:"):
                    role_users = self.get_users_with_role(
                        subject.replace("role:", ""),
                        UUID(tenant_id)
                    )
                    for user_id in role_users:
                        if user_id not in users_permissions:
                            users_permissions[user_id] = set()
                        users_permissions[user_id].add(action)
        
        # Filtra por permissão mínima
        result = []
        for user_id, permissions in users_permissions.items():
            if min_permission == "read" and permissions:
                result.append((user_id, permissions))
            elif min_permission == "write" and ("write" in permissions or "admin" in permissions):
                result.append((user_id, permissions))
            elif min_permission == "admin" and "admin" in permissions:
                result.append((user_id, permissions))
        
        return result
    
    # ==========================================
    # Tenant Operations
    # ==========================================
    
    def setup_default_roles(self, tenant_id: UUID):
        """Cria papéis padrão para novo tenant."""
        tenant = str(tenant_id)
        
        # Super Admin
        self.create_role("super_admin", tenant_id, "Full system access")
        self.enforcer.add_policy("role:super_admin", "*", "*", tenant, "allow")
        
        # Admin
        self.create_role("admin", tenant_id, "Administrative access")
        self.enforcer.add_policy("role:admin", "user:*", "*", tenant, "allow")
        self.enforcer.add_policy("role:admin", "settings:*", "*", tenant, "allow")
        self.enforcer.add_policy("role:admin", "folder:*", "*", tenant, "allow")
        
        # Editor
        self.create_role("editor", tenant_id, "Content creation and editing")
        self.enforcer.add_policy("role:editor", "folder:*", "write", tenant, "allow")
        self.enforcer.add_policy("role:editor", "folder:*", "read", tenant, "allow")
        
        # Viewer
        self.create_role("viewer", tenant_id, "Read-only access")
        self.enforcer.add_policy("role:viewer", "folder:*", "read", tenant, "allow")
        
        logger.info(f"Default roles created for tenant {tenant_id}")
    
    def copy_user_permissions_between_tenants(
        self,
        user_id: UUID,
        from_tenant: UUID,
        to_tenant: UUID,
        include_roles: bool = True
    ) -> int:
        """Copia permissões de usuário entre tenants."""
        user = f"user:{user_id}"
        from_t = str(from_tenant)
        to_t = str(to_tenant)
        count = 0
        
        # Copiar papéis
        if include_roles:
            roles = self.enforcer.get_roles_for_user_in_domain(user, from_t)
            for role in roles:
                if self.enforcer.add_grouping_policy(user, role, to_t):
                    count += 1
        
        # Copiar permissões diretas
        policies = self.enforcer.get_filtered_policy(0, user, "", "", from_t)
        for policy in policies:
            if len(policy) >= 5:
                if self.enforcer.add_policy(
                    policy[0],  # subject
                    policy[1],  # resource
                    policy[2],  # action
                    to_t,       # new tenant
                    policy[4]   # effect
                ):
                    count += 1
        
        logger.info(f"Copied {count} permissions for user {user_id} from {from_tenant} to {to_tenant}")
        return count
    
    def remove_user_from_tenant(
        self,
        user_id: UUID,
        tenant_id: UUID
    ) -> int:
        """Remove todas permissões do usuário no tenant."""
        user = f"user:{user_id}"
        tenant = str(tenant_id)
        count = 0
        
        # Remove papéis
        roles = self.enforcer.get_roles_for_user_in_domain(user, tenant)
        for role in roles:
            if self.enforcer.remove_grouping_policy(user, role, tenant):
                count += 1
        
        # Remove permissões diretas
        policies = self.enforcer.get_filtered_policy(0, user, "", "", tenant)
        for policy in policies:
            if self.enforcer.remove_policy(*policy):
                count += 1
        
        logger.info(f"Removed {count} permissions for user {user_id} from tenant {tenant_id}")
        return count
    
    def get_tenant_statistics(self, tenant_id: UUID) -> Dict:
        """Estatísticas de autorização do tenant."""
        tenant = str(tenant_id)
        
        stats = {
            "roles": len(self.get_all_roles(UUID(tenant))),
            "total_policies": len(self.enforcer.get_filtered_policy(3, tenant)),
            "total_groupings": len(self.enforcer.get_filtered_grouping_policy(2, tenant)),
            "users_with_roles": 0,
            "folder_hierarchies": 0
        }
        
        # Conta usuários com papéis
        groupings = self.enforcer.get_filtered_grouping_policy(2, tenant)
        users = set()
        for g in groupings:
            if g[0].startswith("user:"):
                users.add(g[0])
        stats["users_with_roles"] = len(users)
        
        # Conta hierarquias de pasta
        g2_policies = self.enforcer.get_filtered_named_grouping_policy("g2", 2, tenant)
        stats["folder_hierarchies"] = len(g2_policies)
        
        return stats
    
    # ==========================================
    # Utility Methods
    # ==========================================
    
    def reload_policy(self) -> bool:
        """Recarrega políticas do banco."""
        success = self.enforcer.load_policy()
        logger.info("Policies reloaded from database")
        return success
    
    def save_policy(self) -> bool:
        """Salva políticas no banco."""
        success = self.enforcer.save_policy()
        logger.info("Policies saved to database")
        return success
    
    def clear_cache(self):
        """Limpa cache de políticas (se habilitado)."""
        if hasattr(self.enforcer, 'clear_cache'):
            self.enforcer.clear_cache()
            logger.info("Policy cache cleared")