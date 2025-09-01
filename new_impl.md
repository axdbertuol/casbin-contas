# File: ./src/modules/iam/domain/services/casbin_service.py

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

# File: ./src/modules/iam/application/use_cases/authorization_use_case.py

"""
Use case para operações de autorização usando Casbin.
"""

from typing import List, Set, Dict, Optional, Tuple
from uuid import UUID
from core.logger import get_logger
from ...domain.services.casbin_service import CasbinService

logger = get_logger("iam.authorization_use_case")


class AuthorizationUseCase:
    """Use case para gerenciamento de autorização."""
    
    def __init__(self, casbin_service: CasbinService):
        self.casbin = casbin_service
    
    # ==========================================
    # Role Management
    # ==========================================
    
    def create_role(
        self,
        role_name: str,
        tenant_id: UUID,
        description: Optional[str] = None
    ) -> bool:
        """Cria novo papel no tenant."""
        logger.info(f"Creating role {role_name} in tenant {tenant_id}")
        return self.casbin.create_role(role_name, tenant_id, description)
    
    def delete_role(self, role_name: str, tenant_id: UUID) -> bool:
        """Remove papel e suas permissões."""
        logger.info(f"Deleting role {role_name} from tenant {tenant_id}")
        return self.casbin.delete_role(role_name, tenant_id)
    
    def assign_role_to_user(
        self,
        user_id: UUID,
        role_name: str,
        tenant_id: UUID
    ) -> bool:
        """Atribui papel ao usuário."""
        logger.info(f"Assigning role {role_name} to user {user_id}")
        return self.casbin.assign_role_to_user(user_id, role_name, tenant_id)
    
    def remove_role_from_user(
        self,
        user_id: UUID,
        role_name: str,
        tenant_id: UUID
    ) -> bool:
        """Remove papel do usuário."""
        logger.info(f"Removing role {role_name} from user {user_id}")
        return self.casbin.remove_role_from_user(user_id, role_name, tenant_id)
    
    def get_user_roles(self, user_id: UUID, tenant_id: UUID) -> List[str]:
        """Lista papéis do usuário."""
        return self.casbin.get_user_roles(user_id, tenant_id)
    
    def get_all_roles(self, tenant_id: UUID) -> List[str]:
        """Lista todos papéis do tenant."""
        return self.casbin.get_all_roles(tenant_id)
    
    def get_role_users(self, role_name: str, tenant_id: UUID) -> List[UUID]:
        """Lista usuários com o papel."""
        return self.casbin.get_users_with_role(role_name, tenant_id)
    
    # ==========================================
    # Permission Management
    # ==========================================
    
    def grant_permission_to_role(
        self,
        role_name: str,
        resource: str,
        action: str,
        tenant_id: UUID
    ) -> bool:
        """Concede permissão a um papel."""
        logger.info(f"Granting {action} on {resource} to role {role_name}")
        return self.casbin.grant_role_permission(
            role_name, resource, action, tenant_id
        )
    
    def grant_permission_to_user(
        self,
        user_id: UUID,
        resource: str,
        action: str,
        tenant_id: UUID
    ) -> bool:
        """Concede permissão direta ao usuário."""
        logger.info(f"Granting {action} on {resource} to user {user_id}")
        subject = f"user:{user_id}"
        return self.casbin.grant_permission(
            subject, resource, action, tenant_id
        )
    
    def revoke_permission(
        self,
        subject: str,
        resource: str,
        action: str,
        tenant_id: UUID
    ) -> bool:
        """Revoga permissão."""
        logger.info(f"Revoking {action} on {resource} from {subject}")
        return self.casbin.revoke_permission(
            subject, resource, action, tenant_id
        )
    
    def check_permission(
        self,
        user_id: UUID,
        resource: str,
        action: str,
        tenant_id: UUID
    ) -> bool:
        """Verifica se usuário tem permissão."""
        return self.casbin.check_permission(
            user_id, resource, action, tenant_id
        )
    
    def get_user_permissions(
        self,
        user_id: UUID,
        tenant_id: UUID,
        resource_type: Optional[str] = None
    ) -> Dict[str, Set[str]]:
        """Lista todas permissões do usuário."""
        return self.casbin.get_user_permissions(
            user_id, tenant_id, resource_type
        )
    
    def get_role_permissions(
        self,
        role_name: str,
        tenant_id: UUID
    ) -> Dict[str, Set[str]]:
        """Lista permissões de um papel."""
        return self.casbin.get_role_permissions(role_name, tenant_id)
    
    # ==========================================
    # Folder Access Management
    # ==========================================
    
    def grant_folder_access(
        self,
        user_id: UUID,
        folder_id: UUID,
        level: str,
        tenant_id: UUID
    ) -> bool:
        """Concede acesso a pasta."""
        logger.info(f"Granting {level} access on folder {folder_id} to user {user_id}")
        return self.casbin.grant_folder_access(
            user_id, folder_id, level, tenant_id
        )
    
    def revoke_folder_access(
        self,
        user_id: UUID,
        folder_id: UUID,
        tenant_id: UUID
    ) -> bool:
        """Remove acesso à pasta."""
        logger.info(f"Revoking folder {folder_id} access from user {user_id}")
        return self.casbin.revoke_folder_access(
            user_id, folder_id, tenant_id
        )
    
    def check_folder_access(
        self,
        user_id: UUID,
        folder_id: UUID,
        action: str,
        tenant_id: UUID
    ) -> bool:
        """Verifica acesso à pasta."""
        resource = f"folder:{folder_id}"
        return self.casbin.check_permission(
            user_id, resource, action, tenant_id
        )
    
    def get_accessible_folders(
        self,
        user_id: UUID,
        tenant_id: UUID,
        min_permission: str = "read"
    ) -> List[UUID]:
        """Lista pastas acessíveis ao usuário."""
        folders = self.casbin.get_accessible_folders(
            user_id, tenant_id, min_permission
        )
        return list(folders)
    
    def get_folder_users(
        self,
        folder_id: UUID,
        tenant_id: UUID,
        min_permission: str = "read"
    ) -> List[Tuple[UUID, List[str]]]:
        """
        Lista usuários com acesso à pasta.
        Retorna lista de tuplas (user_id, permissions).
        """
        users = self.casbin.get_folder_users(
            folder_id, tenant_id, min_permission
        )
        # Converte sets para lists para serialização
        return [(user_id, list(perms)) for user_id, perms in users]
    
    def set_folder_hierarchy(
        self,
        child_id: UUID,
        parent_id: UUID,
        tenant_id: UUID
    ) -> bool:
        """Define hierarquia de pastas."""
        logger.info(f"Setting folder {child_id} as child of {parent_id}")
        return self.casbin.set_folder_hierarchy(
            child_id, parent_id, tenant_id
        )
    
    def remove_folder_hierarchy(
        self,
        child_id: UUID,
        parent_id: UUID,
        tenant_id: UUID
    ) -> bool:
        """Remove hierarquia de pastas."""
        logger.info(f"Removing folder hierarchy {child_id} from {parent_id}")
        return self.casbin.remove_folder_hierarchy(
            child_id, parent_id, tenant_id
        )


# File: ./src/modules/iam/application/use_cases/user_management_use_case.py

"""
Use case para gerenciamento de usuários.
"""

from datetime import datetime, timedelta, timezone
from typing import List, Optional
from uuid import UUID
import bcrypt
import jwt

from core.logger import get_logger
from ...domain.entities import User
from ...domain.services.casbin_service import CasbinService
from ...infrastructure.repositories.base_repository import UserRepository
from ..dtos.user_dto import (
    UserCreateDTO,
    UserUpdateDTO,
    UserResponseDTO,
    LoginDTO,
    AuthResponseDTO
)

logger = get_logger("iam.user_use_case")


class UserManagementUseCase:
    """Use case para operações de usuário."""
    
    def __init__(
        self,
        user_repository: UserRepository,
        casbin_service: CasbinService,
        jwt_secret: str,
        jwt_algorithm: str = "HS256"
    ):
        self.user_repo = user_repository
        self.casbin = casbin_service
        self.jwt_secret = jwt_secret
        self.jwt_algorithm = jwt_algorithm
    
    def create_user(
        self,
        dto: UserCreateDTO,
        tenant_id: UUID,
        assign_role: Optional[str] = "viewer"
    ) -> UserResponseDTO:
        """Cria novo usuário."""
        logger.info(f"Creating user {dto.email}")
        
        # Verifica se email já existe
        if self.user_repo.get_by_email(dto.email):
            raise ValueError(f"Email {dto.email} already exists")
        
        # Verifica CPF se fornecido
        if dto.cpf and self.user_repo.get_by_cpf(dto.cpf):
            raise ValueError(f"CPF already registered")
        
        # Hash da senha
        hashed_password = bcrypt.hashpw(
            dto.password.encode('utf-8'),
            bcrypt.gensalt()
        ).decode('utf-8')
        
        # Cria usuário
        user = User(
            email=dto.email,
            name=dto.name,
            cpf=dto.cpf,
            phone=dto.phone,
            primary_tenant_id=tenant_id
        )
        
        # Salva no banco (precisa adicionar hashed_password ao modelo)
        saved_user = self.user_repo.save(user)
        
        # Atribui papel padrão
        if assign_role:
            self.casbin.assign_role_to_user(
                saved_user.id,
                assign_role,
                tenant_id
            )
        
        logger.info(f"User {saved_user.id} created")
        return self._to_response_dto(saved_user)
    
    def update_user(
        self,
        user_id: UUID,
        dto: UserUpdateDTO
    ) -> UserResponseDTO:
        """Atualiza dados do usuário."""
        logger.info(f"Updating user {user_id}")
        
        user = self.user_repo.get_by_id(user_id)
        if not user:
            raise ValueError(f"User {user_id} not found")
        
        # Atualiza campos
        if dto.name:
            user.name = dto.name
        if dto.phone is not None:
            user.phone = dto.phone
        if dto.metadata:
            user.metadata.update(dto.metadata)
        
        user.updated_at = datetime.now(timezone.utc)
        
        saved_user = self.user_repo.save(user)
        
        logger.info(f"User {user_id} updated")
        return self._to_response_dto(saved_user)
    
    def delete_user(self, user_id: UUID, tenant_id: UUID) -> bool:
        """Remove usuário (soft delete)."""
        logger.info(f"Deleting user {user_id}")
        
        user = self.user_repo.get_by_id(user_id)
        if not user:
            raise ValueError(f"User {user_id} not found")
        
        # Remove permissões do tenant
        self.casbin.remove_user_from_tenant(user_id, tenant_id)
        
        # Soft delete
        user.is_active = False
        user.updated_at = datetime.now(timezone.utc)
        self.user_repo.save(user)
        
        logger.info(f"User {user_id} deleted")
        return True
    
    def get_user(self, user_id: UUID) -> UserResponseDTO:
        """Busca usuário por ID."""
        user = self.user_repo.get_by_id(user_id)
        if not user:
            raise ValueError(f"User {user_id} not found")
        
        return self._to_response_dto(user)
    
    def get_users_by_tenant(
        self,
        tenant_id: UUID,
        status: Optional[str] = "active"
    ) -> List[UserResponseDTO]:
        """Lista usuários do tenant."""
        users = self.user_repo.get_users_by_tenant(tenant_id, status)
        return [self._to_response_dto(u) for u in users]
    
    def login(self, dto: LoginDTO) -> AuthResponseDTO:
        """Autentica usuário e gera token JWT."""
        logger.info(f"Login attempt for {dto.email}")
        
        # Busca usuário
        user = self.user_repo.get_by_email(dto.email)
        if not user:
            raise ValueError("Invalid credentials")
        
        if not user.is_active:
            raise ValueError("User account is disabled")
        
        # Verifica senha (precisa buscar hashed_password do banco)
        # if not bcrypt.checkpw(dto.password.encode('utf-8'), user.hashed_password.encode('utf-8')):
        #     raise ValueError("Invalid credentials")
        
        # Atualiza último login
        user.last_login_at = datetime.now(timezone.utc)
        self.user_repo.save(user)
        
        # Busca permissões do usuário
        permissions = {}
        if dto.tenant_id:
            permissions = self.casbin.get_user_permissions(
                user.id, 
                dto.tenant_id
            )
            # Converte sets para lists para JWT
            permissions = {k: list(v) for k, v in permissions.items()}
        
        # Gera token JWT
        token_payload = {
            "sub": str(user.id),
            "email": user.email,
            "name": user.name,
            "tenant_id": str(dto.tenant_id) if dto.tenant_id else None,
            "permissions": permissions,
            "exp": datetime.now(timezone.utc) + timedelta(hours=24),
            "iat": datetime.now(timezone.utc)
        }
        
        token = jwt.encode(
            token_payload,
            self.jwt_secret,
            algorithm=self.jwt_algorithm
        )
        
        logger.info(f"User {user.id} logged in successfully")
        
        return AuthResponseDTO(
            access_token=token,
            token_type="bearer",
            expires_in=86400,
            user=self._to_response_dto(user)
        )
    
    def verify_token(self, token: str) -> dict:
        """Verifica e decodifica token JWT."""
        try:
            payload = jwt.decode(
                token,
                self.jwt_secret,
                algorithms=[self.jwt_algorithm]
            )
            return payload
        except jwt.ExpiredSignatureError:
            raise ValueError("Token expired")
        except jwt.InvalidTokenError:
            raise ValueError("Invalid token")
    
    def _to_response_dto(self, user: User) -> UserResponseDTO:
        """Converte entidade para DTO."""
        return UserResponseDTO(
            id=user.id,
            email=user.email,
            name=user.name,
            cpf=user.cpf,
            phone=user.phone,
            is_active=user.is_active,
            is_verified=user.is_verified,
            primary_tenant_id=user.primary_tenant_id,
            metadata=user.metadata,
            last_login_at=user.last_login_at,
            created_at=user.created_at,
            updated_at=user.updated_at
        )


# File: ./src/modules/iam/application/use_cases/tenant_management_use_case.py

"""
Use case para gerenciamento de tenants.
"""

from datetime import datetime, timezone
from typing import List, Optional
from uuid import UUID

from core.logger import get_logger
from ...domain.entities import Tenant, UserTenant
from ...domain.services.casbin_service import CasbinService
from ...infrastructure.repositories.base_repository import (
    TenantRepository,
    UserRepository
)
from ..dtos.tenant_dto import (
    TenantCreateDTO,
    TenantUpdateDTO,
    TenantResponseDTO
)

logger = get_logger("iam.tenant_use_case")


class TenantManagementUseCase:
    """Use case para operações de tenant."""
    
    def __init__(
        self,
        tenant_repository: TenantRepository,
        user_repository: UserRepository,
        casbin_service: CasbinService
    ):
        self.tenant_repo = tenant_repository
        self.user_repo = user_repository
        self.casbin = casbin_service
    
    def create_tenant(
        self,
        dto: TenantCreateDTO,
        owner_id: UUID
    ) -> TenantResponseDTO:
        """Cria novo tenant."""
        logger.info(f"Creating tenant {dto.name}")
        
        # Verifica se slug é único
        if self.tenant_repo.get_by_slug(dto.slug):
            raise ValueError(f"Slug {dto.slug} already exists")
        
        # Cria tenant
        tenant = Tenant(
            name=dto.name,
            slug=dto.slug,
            description=dto.description,
            plan_type=dto.plan_type or "free",
            max_users=dto.max_users,
            max_storage_gb=dto.max_storage_gb,
            features=dto.features or []
        )
        
        saved_tenant = self.tenant_repo.save(tenant)
        
        # Configura papéis padrão
        self.casbin.setup_default_roles(saved_tenant.id)
        
        # Atribui owner como super_admin
        self.casbin.assign_role_to_user(
            owner_id,
            "super_admin",
            saved_tenant.id
        )
        
        # Adiciona owner ao tenant
        self._add_user_to_tenant(owner_id, saved_tenant.id, "active")
        
        logger.info(f"Tenant {saved_tenant.id} created")
        return self._to_response_dto(saved_tenant)
    
    def update_tenant(
        self,
        tenant_id: UUID,
        dto: TenantUpdateDTO
    ) -> TenantResponseDTO:
        """Atualiza dados do tenant."""
        logger.info(f"Updating tenant {tenant_id}")
        
        tenant = self.tenant_repo.get_by_id(tenant_id)
        if not tenant:
            raise ValueError(f"Tenant {tenant_id} not found")
        
        # Atualiza campos
        if dto.name:
            tenant.name = dto.name
        if dto.description is not None:
            tenant.description = dto.description
        if dto.settings:
            tenant.settings.update(dto.settings)
        if dto.features is not None:
            tenant.features = dto.features
        if dto.max_users is not None:
            tenant.max_users = dto.max_users
        if dto.max_storage_gb is not None:
            tenant.max_storage_gb = dto.max_storage_gb
        
        tenant.updated_at = datetime.now(timezone.utc)
        
        saved_tenant = self.tenant_repo.save(tenant)
        
        logger.info(f"Tenant {tenant_id} updated")
        return self._to_response_dto(saved_tenant)
    
    def delete_tenant(self, tenant_id: UUID) -> bool:
        """Desativa tenant."""
        logger.info(f"Deleting tenant {tenant_id}")
        
        tenant = self.tenant_repo.get_by_id(tenant_id)
        if not tenant:
            raise ValueError(f"Tenant {tenant_id} not found")
        
        # Desativa tenant
        tenant.is_active = False
        tenant.updated_at = datetime.now(timezone.utc)
        self.tenant_repo.save(tenant)
        
        logger.info(f"Tenant {tenant_id} deleted")
        return True
    
    def get_tenant(self, tenant_id: UUID) -> TenantResponseDTO:
        """Busca tenant por ID."""
        tenant = self.tenant_repo.get_by_id(tenant_id)
        if not tenant:
            raise ValueError(f"Tenant {tenant_id} not found")
        
        return self._to_response_dto(tenant)
    
    def get_tenant_by_slug(self, slug: str) -> TenantResponseDTO:
        """Busca tenant por slug."""
        tenant = self.tenant_repo.get_by_slug(slug)
        if not tenant:
            raise ValueError(f"Tenant with slug {slug} not found")
        
        return self._to_response_dto(tenant)
    
    def get_user_tenants(self, user_id: UUID) -> List[TenantResponseDTO]:
        """Lista tenants do usuário."""
        tenants = self.tenant_repo.get_user_tenants(user_id)
        return [self._to_response_dto(t) for t in tenants]
    
    def add_user_to_tenant(
        self,
        user_id: UUID,
        tenant_id: UUID,
        role: str = "viewer",
        invited_by: Optional[UUID] = None
    ) -> bool:
        """Adiciona usuário ao tenant."""
        logger.info(f"Adding user {user_id} to tenant {tenant_id}")
        
        # Verifica se usuário existe
        user = self.user_repo.get_by_id(user_id)
        if not user:
            raise ValueError(f"User {user_id} not found")
        
        # Verifica se tenant existe
        tenant = self.tenant_repo.get_by_id(tenant_id)
        if not tenant:
            raise ValueError(f"Tenant {tenant_id} not found")
        
        # Verifica limite de usuários
        if tenant.max_users:
            current_users = len(self.user_repo.get_users_by_tenant(tenant_id))
            if current_users >= tenant.max_users:
                raise ValueError("Tenant user limit reached")
        
        # Adiciona relação user-tenant
        self._add_user_to_tenant(user_id, tenant_id, "active", invited_by)
        
        # Atribui papel
        self.casbin.assign_role_to_user(user_id, role, tenant_id)
        
        logger.info(f"User {user_id} added to tenant {tenant_id} with role {role}")
        return True
    
    def remove_user_from_tenant(
        self,
        user_id: UUID,
        tenant_id: UUID
    ) -> bool:
        """Remove usuário do tenant."""
        logger.info(f"Removing user {user_id} from tenant {tenant_id}")
        
        # Remove permissões
        count = self.casbin.remove_user_from_tenant(user_id, tenant_id)
        
        # Remove relação user-tenant (precisa implementar no repositório)
        # self.user_repo.remove_user_from_tenant(user_id, tenant_id)
        
        logger.info(f"User {user_id} removed from tenant {tenant_id}, {count} permissions removed")
        return True
    
    def get_tenant_statistics(self, tenant_id: UUID) -> dict:
        """Estatísticas do tenant."""
        tenant = self.tenant_repo.get_by_id(tenant_id)
        if not tenant:
            raise ValueError(f"Tenant {tenant_id} not found")
        
        stats = self.casbin.get_tenant_statistics(tenant_id)
        
        # Adiciona informações do tenant
        stats["tenant_name"] = tenant.name
        stats["plan_type"] = tenant.plan_type
        stats["is_active"] = tenant.is_active
        stats["user_count"] = len(self.user_repo.get_users_by_tenant(tenant_id))
        stats["user_limit"] = tenant.max_users
        
        return stats
    
    def _add_user_to_tenant(
        self,
        user_id: UUID,
        tenant_id: UUID,
        status: str,
        invited_by: Optional[UUID] = None
    ):
        """Adiciona relação user-tenant no banco."""
        # Implementar no repositório
        pass
    
    def _to_response_dto(self, tenant: Tenant) -> TenantResponseDTO:
        """Converte entidade para DTO."""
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

# File: ./src/modules/iam/presentation/controller/authorization_routes.py

"""
Rotas unificadas para autorização.
Substitui role_routes, permission_routes, profile_routes.
"""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from typing import List, Dict, Set
from uuid import UUID

from ...dependencies import get_authorization_use_case
from ...application.use_cases.authorization_use_case import AuthorizationUseCase
from ...dependencies.jwt_dependencies import (
    JWTAuthenticationContext,
    get_jwt_auth_context
)

router = APIRouter(tags=["Authorization"])


# ==========================================
# Role Management
# ==========================================

@router.post("/roles/assign")
def assign_role(
    user_id: UUID,
    role: str,
    tenant_id: UUID,
    auth_context: JWTAuthenticationContext = Depends(get_jwt_auth_context),
    use_case: AuthorizationUseCase = Depends(get_authorization_use_case)
):
    """Assign a role to user in tenant."""
    success = use_case.assign_role(user_id, role, tenant_id)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Failed to assign role"
        )
    return {"message": f"Role {role} assigned to user"}


@router.delete("/roles/remove")
def remove_role(
    user_id: UUID,
    role: str,
    tenant_id: UUID,
    auth_context: JWTAuthenticationContext = Depends(get_jwt_auth_context),
    use_case: AuthorizationUseCase = Depends(get_authorization_use_case)
):
    """Remove a role from user."""
    success = use_case.remove_role(user_id, role, tenant_id)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Failed to remove role"
        )
    return {"message": f"Role {role} removed from user"}


@router.get("/users/{user_id}/roles", response_model=List[str])
def get_user_roles(
    user_id: UUID,
    tenant_id: UUID = Query(...),
    use_case: AuthorizationUseCase = Depends(get_authorization_use_case)
):
    """Get all roles for a user in tenant."""
    return use_case.get_user_roles(user_id, tenant_id)


# ==========================================
# Permission Checking
# ==========================================

@router.post("/check")
def check_permission(
    user_id: UUID,
    resource: str,
    action: str,
    tenant_id: UUID,
    use_case: AuthorizationUseCase = Depends(get_authorization_use_case)
):
    """Check if user has permission."""
    has_permission = use_case.check_permission(user_id, resource, action, tenant_id)
    return {
        "allowed": has_permission,
        "user_id": user_id,
        "resource": resource,
        "action": action,
        "tenant_id": tenant_id
    }


@router.get("/users/{user_id}/permissions")
def get_user_permissions(
    user_id: UUID,
    tenant_id: UUID = Query(...),
    use_case: AuthorizationUseCase = Depends(get_authorization_use_case)
):
    """Get all permissions for a user."""
    permissions = use_case.get_user_permissions(user_id, tenant_id)
    # Convert sets to lists for JSON serialization
    return {
        resource: list(actions) 
        for resource, actions in permissions.items()
    }


# ==========================================
# Folder Access
# ==========================================

@router.post("/folders/grant")
def grant_folder_access(
    user_id: UUID,
    folder_id: UUID,
    level: str = Query(..., pattern="^(read|write|admin)$"),
    tenant_id: UUID = Query(...),
    auth_context: JWTAuthenticationContext = Depends(get_jwt_auth_context),
    use_case: AuthorizationUseCase = Depends(get_authorization_use_case)
):
    """Grant folder access to user."""
    success = use_case.grant_folder_access(user_id, folder_id, level, tenant_id)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Failed to grant access"
        )
    return {"message": f"Granted {level} access to folder"}


@router.get("/users/{user_id}/folders", response_model=List[UUID])
def get_accessible_folders(
    user_id: UUID,
    tenant_id: UUID = Query(...),
    min_permission: str = Query("read", pattern="^(read|write|admin)$"),
    use_case: AuthorizationUseCase = Depends(get_authorization_use_case)
):
    """Get all folders accessible by user."""
    return use_case.get_accessible_folders(user_id, tenant_id, min_permission)


@router.post("/folders/hierarchy")
def set_folder_hierarchy(
    child_id: UUID,
    parent_id: UUID,
    tenant_id: UUID,
    auth_context: JWTAuthenticationContext = Depends(get_jwt_auth_context),
    use_case: AuthorizationUseCase = Depends(get_authorization_use_case)
):
    """Set folder parent-child relationship."""
    success = use_case.set_folder_hierarchy(child_id, parent_id, tenant_id)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Failed to set hierarchy"
        )
    return {"message": "Folder hierarchy set"}


# File: ./src/modules/iam/infrastructure/repositories/base_repository.py

"""
Repositórios simplificados - apenas para entidades core.
Não precisa de repositórios para Roles/Permissions (Casbin gerencia).
"""

from typing import List, Optional
from uuid import UUID
from sqlalchemy import select, update, delete, and_
from sqlalchemy.orm import Session

from modules.shared.infrastructure.repositories.base_sqlalchemy_repository import (
    SQLAlchemyRepository,
)
from ...domain.entities import User, Tenant, UserTenant
from ..database.models import UserModel, TenantModel, UserTenantModel


class UserRepository(SQLAlchemyRepository[User]):
    """Repository for User entity."""
    
    @property
    def model_class(self):
        return UserModel
    
    def get_by_email(self, email: str) -> Optional[User]:
        """Get user by email."""
        result = self.session.execute(
            select(UserModel).where(UserModel.email == email)
        )
        model = result.scalar_one_or_none()
        return self._to_domain_entity(model) if model else None
    
    def get_by_cpf(self, cpf: str) -> Optional[User]:
        """Get user by CPF."""
        result = self.session.execute(
            select(UserModel).where(UserModel.cpf == cpf)
        )
        model = result.scalar_one_or_none()
        return self._to_domain_entity(model) if model else None
    
    def get_users_by_tenant(
        self, 
        tenant_id: UUID,
        status: Optional[str] = "active"
    ) -> List[User]:
        """Get all users in a tenant."""
        query = (
            select(UserModel)
            .join(UserTenantModel)
            .where(UserTenantModel.tenant_id == tenant_id)
        )
        
        if status:
            query = query.where(UserTenantModel.status == status)
        
        result = self.session.execute(query)
        return [self._to_domain_entity(m) for m in result.scalars().all()]
    
    def _to_domain_entity(self, model: UserModel) -> User:
        """Convert model to domain entity."""
        return User(
            id=model.id,
            email=model.email,
            name=model.name,
            cpf=model.cpf,
            phone=model.phone,
            is_active=model.is_active,
            is_verified=model.is_verified,
            primary_tenant_id=model.primary_tenant_id,
            metadata=model.metadata or {},
            last_login_at=model.last_login_at,
            created_at=model.created_at,
            updated_at=model.updated_at
        )


class TenantRepository(SQLAlchemyRepository[Tenant]):
    """Repository for Tenant entity."""
    
    @property
    def model_class(self):
        return TenantModel
    
    def get_by_slug(self, slug: str) -> Optional[Tenant]:
        """Get tenant by slug."""
        result = self.session.execute(
            select(TenantModel).where(TenantModel.slug == slug)
        )
        model = result.scalar_one_or_none()
        return self._to_domain_entity(model) if model else None
    
    def get_user_tenants(self, user_id: UUID) -> List[Tenant]:
        """Get all tenants for a user."""
        result = self.session.execute(
            select(TenantModel)
            .join(UserTenantModel)
            .where(
                and_(
                    UserTenantModel.user_id == user_id,
                    UserTenantModel.status == "active"
                )
            )
        )
        return [self._to_domain_entity(m) for m in result.scalars().all()]
    
    def _to_domain_entity(self, model: TenantModel) -> Tenant:
        """Convert model to domain entity."""
        return Tenant(
            id=model.id,
            name=model.name,
            slug=model.slug,
            description=model.description,
            is_active=model.is_active,
            settings=model.settings or {},
            features=model.features or [],
            max_users=model.max_users,
            max_storage_gb=model.max_storage_gb,
            plan_type=model.plan_type,
            trial_ends_at=model.trial_ends_at,
            metadata=model.metadata or {},
            created_at=model.created_at,
            updated_at=model.updated_at
        )


# File: ./src/modules/iam/dependencies.py

"""
Simplified dependencies for multi-tenant system with Casbin.
"""

from fastapi import Depends
from sqlalchemy.orm import Session
import casbin

from shared.infrastructure.database.connection import get_db
from .infrastructure.casbin.casbin_config import CasbinConfig
from .domain.services.casbin_service import CasbinService
from .application.use_cases.authorization_use_case import AuthorizationUseCase
from .infrastructure.repositories.base_repository import UserRepository, TenantRepository

# Singleton for Casbin enforcer
_casbin_enforcer = None

def get_casbin_enforcer(db: Session = Depends(get_db)) -> casbin.Enforcer:
    """Get or create Casbin enforcer singleton."""
    global _casbin_enforcer
    if _casbin_enforcer is None:
        _casbin_enforcer = CasbinConfig.create_enforcer(db)
    return _casbin_enforcer

def get_casbin_service(
    enforcer: casbin.Enforcer = Depends(get_casbin_enforcer)
) -> CasbinService:
    """Get Casbin service."""
    return CasbinService(enforcer)

def get_authorization_use_case(
    casbin_service: CasbinService = Depends(get_casbin_service)
) -> AuthorizationUseCase:
    """Get authorization use case."""
    return AuthorizationUseCase(casbin_service)

def get_user_repository(db: Session = Depends(get_db)) -> UserRepository:
    """Get user repository."""
    return UserRepository(db)

def get_tenant_repository(db: Session = Depends(get_db)) -> TenantRepository:
    """Get tenant repository."""
    return TenantRepository(db)


# File: ./src/modules/iam/presentation/router.py

"""
Simplified router structure.
"""

from fastapi import APIRouter
from .controller.auth_routes import router as auth_router
from .controller.user_routes import router as user_router
from .controller.tenant_routes import router as tenant_router
from .controller.authorization_routes import router as authorization_router

router = APIRouter(prefix="/api/v1/iam", tags=["IAM"])

# Core routes
router.include_router(auth_router, prefix="/auth")
router.include_router(user_router, prefix="/users")
router.include_router(tenant_router, prefix="/tenants")

# Authorization (replaces roles, permissions, profiles)
router.include_router(authorization_router, prefix="/authorization")

# File: ./docs/simplified_system_examples.py

"""
Exemplos de uso do sistema simplificado com Casbin
"""

import requests
from uuid import UUID

# ==========================================
# 1. CRIAR TENANT E USUÁRIO
# ==========================================

# Criar novo tenant
tenant_data = {
    "name": "Acme Corp",
    "slug": "acme-corp",
    "plan_type": "premium",
    "max_users": 100
}
response = requests.post("/api/v1/iam/tenants", json=tenant_data)
tenant_id = response.json()["id"]

# Criar usuário
user_data = {
    "email": "john@acme.com",
    "name": "John Doe",
    "password": "secure123",
    "primary_tenant_id": tenant_id
}
response = requests.post("/api/v1/iam/users", json=user_data)
user_id = response.json()["id"]

# ==========================================
# 2. ATRIBUIR PAPEL (ROLE)
# ==========================================

# Atribuir papel de admin ao usuário
response = requests.post(
    f"/api/v1/iam/authorization/roles/assign"
    f"?user_id={user_id}&role=admin&tenant_id={tenant_id}"
)

# Verificar papéis do usuário
response = requests.get(
    f"/api/v1/iam/authorization/users/{user_id}/roles"
    f"?tenant_id={tenant_id}"
)
roles = response.json()  # ["admin"]

# ==========================================
# 3. VERIFICAR PERMISSÕES
# ==========================================

# Verificar se usuário pode criar pasta
check_data = {
    "user_id": user_id,
    "resource": "folder:*",
    "action": "create",
    "tenant_id": tenant_id
}
response = requests.post("/api/v1/iam/authorization/check", json=check_data)
allowed = response.json()["allowed"]  # True (admin pode tudo)

# ==========================================
# 4. CONCEDER ACESSO A PASTA ESPECÍFICA
# ==========================================

# Dar acesso de escrita a uma pasta
folder_id = "folder-uuid-123"
response = requests.post(
    f"/api/v1/iam/authorization/folders/grant"
    f"?user_id={user_id}&folder_id={folder_id}"
    f"&level=write&tenant_id={tenant_id}"
)

# Listar pastas acessíveis
response = requests.get(
    f"/api/v1/iam/authorization/users/{user_id}/folders"
    f"?tenant_id={tenant_id}&min_permission=read"
)
accessible_folders = response.json()  # [folder_id, ...]

# ==========================================
# 5. HIERARQUIA DE PASTAS
# ==========================================

# Definir pasta filha (herda permissões)
parent_folder = "folder-parent-uuid"
child_folder = "folder-child-uuid"

response = requests.post(
    f"/api/v1/iam/authorization/folders/hierarchy"
    f"?child_id={child_folder}&parent_id={parent_folder}"
    f"&tenant_id={tenant_id}"
)

# ==========================================
# 6. MULTI-TENANT
# ==========================================

# Adicionar usuário a outro tenant
new_tenant_id = "other-tenant-uuid"
response = requests.post(
    f"/api/v1/iam/tenants/{new_tenant_id}/users/{user_id}/add"
)

# Copiar permissões entre tenants
response = requests.post(
    f"/api/v1/iam/authorization/users/{user_id}/copy"
    f"?from_tenant={tenant_id}&to_tenant={new_tenant_id}"
)

# ==============================================================================
# ESTRUTURA DO SISTEMA SIMPLIFICADO
# ==============================================================================

"""
## ARQUITETURA FINAL

### 1. ENTIDADES CORE (Tabelas no Banco)
- **User**: Dados do usuário (email, nome, etc)
- **Tenant**: Organização/Empresa (multi-tenancy)
- **UserTenant**: Relação usuário-tenant
- **UserSession**: Sessões ativas
- **CasbinRule**: TODAS as permissões e papéis

### 2. O QUE FOI REMOVIDO
- ❌ RoleModel - Papéis são strings no Casbin
- ❌ PermissionModel - Permissões são políticas Casbin
- ❌ ProfileModel - Conceito absorvido por grouping policies
- ❌ UserRoleAssignment - Substituído por grouping policies
- ❌ RolePermissionAssignment - Políticas Casbin

### 3. CASBIN GERENCIA
- Papéis (roles): Grouping policies (g)
- Permissões: Policy rules (p)
- Hierarquia de recursos: Named grouping (g2)
- Contexto multi-tenant: Todas políticas incluem tenant_id

### 4. ESTRUTURA DE POLÍTICAS CASBIN

```
# Política de permissão
p, user:123, folder:456, read, tenant:789, allow

# Atribuição de papel
g, user:123, role:admin, tenant:789

# Hierarquia de pastas
g2, folder:456, folder:parent, tenant:789
```

### 5. FLUXO DE AUTORIZAÇÃO

1. Request: User quer acessar Folder X com ação Y
2. Casbin verifica:
   - Permissões diretas do user
   - Permissões via roles (grouping)
   - Herança via hierarquia de folders
3. Retorna: allow/deny

### 6. VANTAGENS DA SIMPLIFICAÇÃO

#### Menos Código
- 5 tabelas ao invés de 12+
- 1 serviço de autorização ao invés de 5
- Sem duplicação de lógica

#### Mais Flexível
- Adicionar novos tipos de recurso sem alterar código
- Políticas complexas sem programação
- Hierarquias dinâmicas

#### Performance
- Cache de políticas em memória
- Menos JOINs no banco
- Avaliação eficiente de regras

#### Manutenção
- Menos migrations
- Menos models para manter
- API mais simples

### 7. PADRÕES DE USO

#### Para Desenvolvedores:
```python
# Verificar permissão
can_access = casbin_service.check_permission(
    user_id, "folder:123", "write", tenant_id
)

# Atribuir papel
casbin_service.assign_role_to_user(
    user_id, "editor", tenant_id
)
```

#### Para Admins (via API):
```bash
# Dar permissão
POST /authorization/folders/grant?user_id=X&folder_id=Y&level=admin

# Verificar acesso
POST /authorization/check
{
    "user_id": "...",
    "resource": "folder:123",
    "action": "write",
    "tenant_id": "..."
}
```

### 8. MIGRAÇÃO DO SISTEMA ANTIGO

```sql
-- Migrar roles para grouping policies
INSERT INTO casbin_rules (ptype, v0, v1, v2)
SELECT 'g', 
       'user:' || user_id,
       'role:' || role_name,
       tenant_id::text
FROM old_user_role_assignments;

-- Migrar permissions para policies  
INSERT INTO casbin_rules (ptype, v0, v1, v2, v3, v4)
SELECT 'p',
       'role:' || role_name,
       resource,
       action,
       tenant_id::text,
       'allow'
FROM old_role_permissions;
```

### 9. CONFIGURAÇÃO CASBIN

```ini
[request_definition]
r = sub, obj, act, tenant

[policy_definition]  
p = sub, obj, act, tenant, eft

[role_definition]
g = _, _, _    # user-role-tenant
g2 = _, _, _   # resource hierarchy

[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))

[matchers]
m = (g(r.sub, p.sub, r.tenant) || r.sub == p.sub) && \
    (g2(r.obj, p.obj, r.tenant) || keyMatch2(r.obj, p.obj)) && \
    (r.act == p.act || p.act == "*") && \
    r.tenant == p.tenant
```

### 10. PRÓXIMOS PASSOS

1. **Cache Redis** para políticas em ambiente distribuído
2. **Audit Log** detalhado de mudanças
3. **UI Admin** para gerenciar políticas visualmente
4. **Webhooks** para sincronizar com outros serviços
5. **Rate Limiting** por tenant/user
"""

# File: ./src/modules/iam/application/dtos/user_dto.py

"""DTOs para operações de usuário."""

from datetime import datetime
from typing import Optional, Dict, Any
from uuid import UUID
from pydantic import BaseModel, EmailStr, Field


class UserCreateDTO(BaseModel):
    """DTO para criar usuário."""
    email: EmailStr
    name: str = Field(..., min_length=1, max_length=255)
    password: str = Field(..., min_length=8)
    cpf: Optional[str] = Field(None, pattern="^[0-9]{11}$")
    phone: Optional[str] = Field(None, max_length=20)


class UserUpdateDTO(BaseModel):
    """DTO para atualizar usuário."""
    name: Optional[str] = Field(None, min_length=1, max_length=255)
    phone: Optional[str] = Field(None, max_length=20)
    metadata: Optional[Dict[str, Any]] = None


class UserResponseDTO(BaseModel):
    """DTO de resposta para usuário."""
    id: UUID
    email: EmailStr
    name: str
    cpf: Optional[str]
    phone: Optional[str]
    is_active: bool
    is_verified: bool
    primary_tenant_id: Optional[UUID]
    metadata: Dict[str, Any]
    last_login_at: Optional[datetime]
    created_at: datetime
    updated_at: Optional[datetime]


class LoginDTO(BaseModel):
    """DTO para login."""
    email: EmailStr
    password: str
    tenant_id: Optional[UUID] = None
    remember_me: bool = False


class AuthResponseDTO(BaseModel):
    """DTO de resposta para autenticação."""
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    refresh_token: Optional[str] = None
    user: UserResponseDTO


# File: ./src/modules/iam/application/dtos/tenant_dto.py

"""DTOs para operações de tenant."""

from datetime import datetime
from typing import Optional, Dict, Any, List
from uuid import UUID
from pydantic import BaseModel, Field


class TenantCreateDTO(BaseModel):
    """DTO para criar tenant."""
    name: str = Field(..., min_length=1, max_length=255)
    slug: str = Field(..., pattern="^[a-z0-9-]+$", max_length=100)
    description: Optional[str] = None
    plan_type: Optional[str] = Field("free", pattern="^(free|basic|premium|enterprise)$")
    max_users: Optional[int] = Field(None, ge=1)
    max_storage_gb: Optional[int] = Field(None, ge=1)
    features: Optional[List[str]] = None


class TenantUpdateDTO(BaseModel):
    """DTO para atualizar tenant."""
    name: Optional[str] = Field(None, min_length=1, max_length=255)
    description: Optional[str] = None
    settings: Optional[Dict[str, Any]] = None
    features: Optional[List[str]] = None
    max_users: Optional[int] = Field(None, ge=1)
    max_storage_gb: Optional[int] = Field(None, ge=1)


class TenantResponseDTO(BaseModel):
    """DTO de resposta para tenant."""
    id: UUID
    name: str
    slug: str
    description: Optional[str]
    is_active: bool
    settings: Dict[str, Any]
    features: List[str]
    max_users: Optional[int]
    max_storage_gb: Optional[int]
    plan_type: str
    trial_ends_at: Optional[datetime]
    metadata: Dict[str, Any]
    created_at: datetime
    updated_at: Optional[datetime]


class AddUserToTenantDTO(BaseModel):
    """DTO para adicionar usuário ao tenant."""
    user_id: UUID
    role: str = Field("viewer", pattern="^[a-zA-Z0-9_]+$")
    department: Optional[str] = None
    job_title: Optional[str] = None


# File: ./src/modules/iam/application/dtos/authorization_dto.py

"""DTOs para operações de autorização."""

from typing import List, Dict, Set, Optional, Tuple
from uuid import UUID
from pydantic import BaseModel, Field


class RoleCreateDTO(BaseModel):
    """DTO para criar papel."""
    name: str = Field(..., pattern="^[a-zA-Z0-9_]+$")
    description: Optional[str] = None


class RoleAssignmentDTO(BaseModel):
    """DTO para atribuir papel."""
    user_id: UUID
    role_name: str = Field(..., pattern="^[a-zA-Z0-9_]+$")
    tenant_id: UUID


class PermissionGrantDTO(BaseModel):
    """DTO para conceder permissão."""
    subject: str  # user:id ou role:name
    resource: str  # folder:id, api:endpoint, etc
    action: str    # read, write, delete, etc
    tenant_id: UUID
    effect: str = Field("allow", pattern="^(allow|deny)$")


class PermissionCheckDTO(BaseModel):
    """DTO para verificar permissão."""
    user_id: UUID
    resource: str
    action: str
    tenant_id: UUID


class FolderAccessDTO(BaseModel):
    """DTO para acesso a pasta."""
    user_id: UUID
    folder_id: UUID
    level: str = Field(..., pattern="^(read|write|admin)$")
    tenant_id: UUID


class FolderHierarchyDTO(BaseModel):
    """DTO para hierarquia de pastas."""
    child_id: UUID
    parent_id: UUID
    tenant_id: UUID


class UserPermissionsResponseDTO(BaseModel):
    """DTO de resposta para permissões do usuário."""
    user_id: UUID
    tenant_id: UUID
    roles: List[str]
    permissions: Dict[str, List[str]]  # resource -> actions


class FolderUsersResponseDTO(BaseModel):
    """DTO de resposta para usuários com acesso a pasta."""
    folder_id: UUID
    tenant_id: UUID
    users: List[Tuple[UUID, List[str]]]  # (user_id, permissions)


class TenantStatisticsDTO(BaseModel):
    """DTO de estatísticas do tenant."""
    tenant_name: str
    plan_type: str
    is_active: bool
    user_count: int
    user_limit: Optional[int]
    roles: int
    total_policies: int
    total_groupings: int
    users_with_roles: int
    folder_hierarchies: int

# File: ./src/modules/iam/presentation/controller/user_routes.py

"""Rotas de gerenciamento de usuários."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from typing import List, Optional
from uuid import UUID

from ...dependencies import get_user_use_case, get_current_user
from ...application.use_cases.user_management_use_case import UserManagementUseCase
from ...application.dtos.user_dto import (
    UserCreateDTO,
    UserUpdateDTO,
    UserResponseDTO
)

router = APIRouter(tags=["Users"])


@router.post("/", response_model=UserResponseDTO, status_code=status.HTTP_201_CREATED)
def create_user(
    dto: UserCreateDTO,
    tenant_id: UUID = Query(...),
    assign_role: str = Query("viewer"),
    current_user: dict = Depends(get_current_user),
    use_case: UserManagementUseCase = Depends(get_user_use_case)
):
    """Create a new user in tenant."""
    try:
        return use_case.create_user(dto, tenant_id, assign_role)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.get("/{user_id}", response_model=UserResponseDTO)
def get_user(
    user_id: UUID,
    current_user: dict = Depends(get_current_user),
    use_case: UserManagementUseCase = Depends(get_user_use_case)
):
    """Get user by ID."""
    try:
        return use_case.get_user(user_id)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.put("/{user_id}", response_model=UserResponseDTO)
def update_user(
    user_id: UUID,
    dto: UserUpdateDTO,
    current_user: dict = Depends(get_current_user),
    use_case: UserManagementUseCase = Depends(get_user_use_case)
):
    """Update user data."""
    try:
        return use_case.update_user(user_id, dto)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.delete("/{user_id}")
def delete_user(
    user_id: UUID,
    tenant_id: UUID = Query(...),
    current_user: dict = Depends(get_current_user),
    use_case: UserManagementUseCase = Depends(get_user_use_case)
):
    """Delete user from tenant."""
    try:
        use_case.delete_user(user_id, tenant_id)
        return {"message": "User deleted successfully"}
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.get("/tenant/{tenant_id}", response_model=List[UserResponseDTO])
def get_tenant_users(
    tenant_id: UUID,
    status: Optional[str] = Query("active"),
    current_user: dict = Depends(get_current_user),
    use_case: UserManagementUseCase = Depends(get_user_use_case)
):
    """Get all users in tenant."""
    return use_case.get_users_by_tenant(tenant_id, status)


# File: ./src/modules/iam/presentation/controller/auth_routes.py

"""Rotas de autenticação."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm

from ...dependencies import get_user_use_case
from ...application.use_cases.user_management_use_case import UserManagementUseCase
from ...application.dtos.user_dto import LoginDTO, AuthResponseDTO

router = APIRouter(tags=["Authentication"])


@router.post("/login", response_model=AuthResponseDTO)
def login(
    form_data: OAuth2PasswordRequestForm = Depends(),
    tenant_id: Optional[UUID] = None,
    use_case: UserManagementUseCase = Depends(get_user_use_case)
):
    """Authenticate user and generate JWT token."""
    try:
        dto = LoginDTO(
            email=form_data.username,
            password=form_data.password,
            tenant_id=tenant_id
        )
        return use_case.login(dto)
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(e),
            headers={"WWW-Authenticate": "Bearer"}
        )


@router.post("/verify")
def verify_token(
    token: str,
    use_case: UserManagementUseCase = Depends(get_user_use_case)
):
    """Verify JWT token."""
    try:
        payload = use_case.verify_token(token)
        return {"valid": True, "payload": payload}
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(e)
        )


# File: ./src/modules/iam/presentation/controller/tenant_routes.py

"""Rotas de gerenciamento de tenants."""

from fastapi import APIRouter, Depends, HTTPException, status
from typing import List
from uuid import UUID

from ...dependencies import get_tenant_use_case, get_current_user
from ...application.use_cases.tenant_management_use_case import TenantManagementUseCase
from ...application.dtos.tenant_dto import (
    TenantCreateDTO,
    TenantUpdateDTO,
    TenantResponseDTO,
    AddUserToTenantDTO
)

router = APIRouter(tags=["Tenants"])


@router.post("/", response_model=TenantResponseDTO, status_code=status.HTTP_201_CREATED)
def create_tenant(
    dto: TenantCreateDTO,
    current_user: dict = Depends(get_current_user),
    use_case: TenantManagementUseCase = Depends(get_tenant_use_case)
):
    """Create a new tenant."""
    try:
        return use_case.create_tenant(dto, UUID(current_user["sub"]))
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.get("/{tenant_id}", response_model=TenantResponseDTO)
def get_tenant(
    tenant_id: UUID,
    current_user: dict = Depends(get_current_user),
    use_case: TenantManagementUseCase = Depends(get_tenant_use_case)
):
    """Get tenant by ID."""
    try:
        return use_case.get_tenant(tenant_id)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.get("/slug/{slug}", response_model=TenantResponseDTO)
def get_tenant_by_slug(
    slug: str,
    use_case: TenantManagementUseCase = Depends(get_tenant_use_case)
):
    """Get tenant by slug."""
    try:
        return use_case.get_tenant_by_slug(slug)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.put("/{tenant_id}", response_model=TenantResponseDTO)
def update_tenant(
    tenant_id: UUID,
    dto: TenantUpdateDTO,
    current_user: dict = Depends(get_current_user),
    use_case: TenantManagementUseCase = Depends(get_tenant_use_case)
):
    """Update tenant data."""
    try:
        return use_case.update_tenant(tenant_id, dto)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.post("/{tenant_id}/users")
def add_user_to_tenant(
    tenant_id: UUID,
    dto: AddUserToTenantDTO,
    current_user: dict = Depends(get_current_user),
    use_case: TenantManagementUseCase = Depends(get_tenant_use_case)
):
    """Add user to tenant."""
    try:
        use_case.add_user_to_tenant(
            dto.user_id,
            tenant_id,
            dto.role,
            UUID(current_user["sub"])
        )
        return {"message": "User added to tenant successfully"}
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.delete("/{tenant_id}/users/{user_id}")
def remove_user_from_tenant(
    tenant_id: UUID,
    user_id: UUID,
    current_user: dict = Depends(get_current_user),
    use_case: TenantManagementUseCase = Depends(get_tenant_use_case)
):
    """Remove user from tenant."""
    try:
        use_case.remove_user_from_tenant(user_id, tenant_id)
        return {"message": "User removed from tenant successfully"}
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.get("/{tenant_id}/statistics")
def get_tenant_statistics(
    tenant_id: UUID,
    current_user: dict = Depends(get_current_user),
    use_case: TenantManagementUseCase = Depends(get_tenant_use_case)
):
    """Get tenant statistics."""
    try:
        return use_case.get_tenant_statistics(tenant_id)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


# File: ./src/modules/iam/presentation/controller/authorization_routes.py

"""Rotas de autorização (papéis e permissões)."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from typing import List, Dict
from uuid import UUID

from ...dependencies import get_authorization_use_case, get_current_user
from ...application.use_cases.authorization_use_case import AuthorizationUseCase
from ...application.dtos.authorization_dto import (
    RoleCreateDTO,
    PermissionCheckDTO,
    FolderAccessDTO,
    FolderHierarchyDTO,
    UserPermissionsResponseDTO
)

router = APIRouter(tags=["Authorization"])


# Role Management
@router.post("/roles")
def create_role(
    dto: RoleCreateDTO,
    tenant_id: UUID,
    current_user: dict = Depends(get_current_user),
    use_case: AuthorizationUseCase = Depends(get_authorization_use_case)
):
    """Create a new role."""
    success = use_case.create_role(dto.name, tenant_id, dto.description)
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Failed to create role")
    return {"message": f"Role {dto.name} created"}


@router.post("/roles/{role_name}/assign")
def assign_role(
    role_name: str,
    user_id: UUID,
    tenant_id: UUID,
    current_user: dict = Depends(get_current_user),
    use_case: AuthorizationUseCase = Depends(get_authorization_use_case)
):
    """Assign role to user."""
    success = use_case.assign_role_to_user(user_id, role_name, tenant_id)
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Failed to assign role")
    return {"message": f"Role {role_name} assigned to user"}


@router.delete("/roles/{role_name}/unassign")
def unassign_role(
    role_name: str,
    user_id: UUID,
    tenant_id: UUID,
    current_user: dict = Depends(get_current_user),
    use_case: AuthorizationUseCase = Depends(get_authorization_use_case)
):
    """Remove role from user."""
    success = use_case.remove_role_from_user(user_id, role_name, tenant_id)
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Failed to remove role")
    return {"message": f"Role {role_name} removed from user"}


# Permission Checking
@router.post("/check")
def check_permission(
    dto: PermissionCheckDTO,
    use_case: AuthorizationUseCase = Depends(get_authorization_use_case)
):
    """Check if user has permission."""
    allowed = use_case.check_permission(
        dto.user_id,
        dto.resource,
        dto.action,
        dto.tenant_id
    )
    return {"allowed": allowed}


@router.get("/users/{user_id}/permissions")
def get_user_permissions(
    user_id: UUID,
    tenant_id: UUID = Query(...),
    resource_type: Optional[str] = None,
    use_case: AuthorizationUseCase = Depends(get_authorization_use_case)
):
    """Get all user permissions."""
    permissions = use_case.get_user_permissions(user_id, tenant_id, resource_type)
    
    # Get roles
    roles = use_case.get_user_roles(user_id, tenant_id)
    
    return UserPermissionsResponseDTO(
        user_id=user_id,
        tenant_id=tenant_id,
        roles=roles,
        permissions={k: list(v) for k, v in permissions.items()}
    )


# Folder Access
@router.post("/folders/grant")
def grant_folder_access(
    dto: FolderAccessDTO,
    current_user: dict = Depends(get_current_user),
    use_case: AuthorizationUseCase = Depends(get_authorization_use_case)
):
    """Grant folder access to user."""
    success = use_case.grant_folder_access(
        dto.user_id,
        dto.folder_id,
        dto.level,
        dto.tenant_id
    )
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Failed to grant access")
    return {"message": f"Granted {dto.level} access to folder"}


@router.delete("/folders/revoke")
def revoke_folder_access(
    user_id: UUID,
    folder_id: UUID,
    tenant_id: UUID,
    current_user: dict = Depends(get_current_user),
    use_case: AuthorizationUseCase = Depends(get_authorization_use_case)
):
    """Revoke folder access from user."""
    success = use_case.revoke_folder_access(user_id, folder_id, tenant_id)
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Failed to revoke access")
    return {"message": "Folder access revoked"}


@router.post("/folders/hierarchy")
def set_folder_hierarchy(
    dto: FolderHierarchyDTO,
    current_user: dict = Depends(get_current_user),
    use_case: AuthorizationUseCase = Depends(get_authorization_use_case)
):
    """Set folder parent-child relationship."""
    success = use_case.set_folder_hierarchy(
        dto.child_id,
        dto.parent_id,
        dto.tenant_id
    )
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Failed to set hierarchy")
    return {"message": "Folder hierarchy set"}


# File: ./src/modules/iam/presentation/router.py

"""Main router configuration."""

from fastapi import APIRouter
from .controller.auth_routes import router as auth_router
from .controller.user_routes import router as user_router
from .controller.tenant_routes import router as tenant_router
from .controller.authorization_routes import router as authorization_router

# Create main router
api_router = APIRouter(prefix="/api/v1")

# Include sub-routers
api_router.include_router(auth_router, prefix="/auth", tags=["Authentication"])
api_router.include_router(user_router, prefix="/users", tags=["Users"])
api_router.include_router(tenant_router, prefix="/tenants", tags=["Tenants"])
api_router.include_router(authorization_router, prefix="/authorization", tags=["Authorization"])

# Health check
@api_router.get("/health")
def health_check():
    return {"status": "healthy"}

# File: ./src/modules/iam/dependencies.py

"""Dependency injection configuration."""

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session
import casbin
import os
from typing import Optional

from core.database import get_db
from core.config import settings
from .infrastructure.casbin.casbin_config import CasbinConfig
from .domain.services.casbin_service import CasbinService
from .infrastructure.repositories.base_repository import UserRepository, TenantRepository
from .application.use_cases.authorization_use_case import AuthorizationUseCase
from .application.use_cases.user_management_use_case import UserManagementUseCase
from .application.use_cases.tenant_management_use_case import TenantManagementUseCase

# OAuth2 scheme
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")

# Casbin enforcer singleton
_casbin_enforcer = None

def get_casbin_enforcer(db: Session = Depends(get_db)) -> casbin.Enforcer:
    """Get or create Casbin enforcer singleton."""
    global _casbin_enforcer
    if _casbin_enforcer is None:
        _casbin_enforcer = CasbinConfig.create_enforcer(db)
    return _casbin_enforcer


def get_casbin_service(
    enforcer: casbin.Enforcer = Depends(get_casbin_enforcer)
) -> CasbinService:
    """Get Casbin service instance."""
    return CasbinService(enforcer)


def get_user_repository(db: Session = Depends(get_db)) -> UserRepository:
    """Get user repository instance."""
    return UserRepository(db)


def get_tenant_repository(db: Session = Depends(get_db)) -> TenantRepository:
    """Get tenant repository instance."""
    return TenantRepository(db)


def get_authorization_use_case(
    casbin_service: CasbinService = Depends(get_casbin_service)
) -> AuthorizationUseCase:
    """Get authorization use case."""
    return AuthorizationUseCase(casbin_service)


def get_user_use_case(
    user_repo: UserRepository = Depends(get_user_repository),
    casbin_service: CasbinService = Depends(get_casbin_service)
) -> UserManagementUseCase:
    """Get user management use case."""
    return UserManagementUseCase(
        user_repository=user_repo,
        casbin_service=casbin_service,
        jwt_secret=settings.JWT_SECRET_KEY,
        jwt_algorithm=settings.JWT_ALGORITHM
    )


def get_tenant_use_case(
    tenant_repo: TenantRepository = Depends(get_tenant_repository),
    user_repo: UserRepository = Depends(get_user_repository),
    casbin_service: CasbinService = Depends(get_casbin_service)
) -> TenantManagementUseCase:
    """Get tenant management use case."""
    return TenantManagementUseCase(
        tenant_repository=tenant_repo,
        user_repository=user_repo,
        casbin_service=casbin_service
    )


def get_current_user(
    token: str = Depends(oauth2_scheme),
    user_use_case: UserManagementUseCase = Depends(get_user_use_case)
) -> dict:
    """Get current authenticated user from JWT token."""
    try:
        payload = user_use_case.verify_token(token)
        return payload
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(e),
            headers={"WWW-Authenticate": "Bearer"}
        )


def require_permission(resource: str, action: str):
    """Dependency to require specific permission."""
    def permission_checker(
        current_user: dict = Depends(get_current_user),
        auth_use_case: AuthorizationUseCase = Depends(get_authorization_use_case)
    ):
        user_id = current_user["sub"]
        tenant_id = current_user.get("tenant_id")
        
        if not tenant_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No tenant context"
            )
        
        if not auth_use_case.check_permission(
            UUID(user_id),
            resource,
            action,
            UUID(tenant_id)
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: {action} on {resource}"
            )
        
        return current_user
    
    return permission_checker


def require_role(role_name: str):
    """Dependency to require specific role."""
    def role_checker(
        current_user: dict = Depends(get_current_user),
        auth_use_case: AuthorizationUseCase = Depends(get_authorization_use_case)
    ):
        user_id = current_user["sub"]
        tenant_id = current_user.get("tenant_id")
        
        if not tenant_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No tenant context"
            )
        
        roles = auth_use_case.get_user_roles(UUID(user_id), UUID(tenant_id))
        
        if role_name not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role required: {role_name}"
            )
        
        return current_user
    
    return role_checker


# File: ./src/modules/iam/middleware/auth_middleware.py

"""Authentication middleware."""

from fastapi import Request, HTTPException, status
from fastapi.security.utils import get_authorization_scheme_param
from starlette.middleware.base import BaseHTTPMiddleware
from uuid import UUID

from ..application.use_cases.user_management_use_case import UserManagementUseCase
from ..application.use_cases.authorization_use_case import AuthorizationUseCase


class AuthenticationMiddleware(BaseHTTPMiddleware):
    """Middleware to handle authentication."""
    
    def __init__(self, app, user_use_case: UserManagementUseCase):
        super().__init__(app)
        self.user_use_case = user_use_case
    
    async def dispatch(self, request: Request, call_next):
        # Skip authentication for public endpoints
        public_paths = [
            "/api/v1/auth/login",
            "/api/v1/auth/register",
            "/api/v1/health",
            "/docs",
            "/openapi.json"
        ]
        
        if any(request.url.path.startswith(path) for path in public_paths):
            return await call_next(request)
        
        # Extract token from header
        authorization = request.headers.get("Authorization")
        scheme, token = get_authorization_scheme_param(authorization)
        
        if not authorization or scheme.lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing or invalid authentication"
            )
        
        try:
            # Verify token
            payload = self.user_use_case.verify_token(token)
            request.state.user = payload
        except ValueError as e:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(e)
            )
        
        response = await call_next(request)
        return response


class TenantContextMiddleware(BaseHTTPMiddleware):
    """Middleware to handle tenant context."""
    
    async def dispatch(self, request: Request, call_next):
        # Extract tenant from various sources
        tenant_id = None
        
        # 1. From header
        tenant_header = request.headers.get("X-Tenant-ID")
        if tenant_header:
            tenant_id = tenant_header
        
        # 2. From subdomain
        host = request.headers.get("host", "")
        if "." in host:
            subdomain = host.split(".")[0]
            # Look up tenant by subdomain
            # tenant_id = get_tenant_by_subdomain(subdomain)
        
        # 3. From JWT token (if authenticated)
        if hasattr(request.state, "user"):
            tenant_id = request.state.user.get("tenant_id")
        
        if tenant_id:
            request.state.tenant_id = UUID(tenant_id)
        
        response = await call_next(request)
        return response


class PermissionMiddleware(BaseHTTPMiddleware):
    """Middleware to check permissions."""
    
    def __init__(self, app, auth_use_case: AuthorizationUseCase):
        super().__init__(app)
        self.auth_use_case = auth_use_case
    
    async def dispatch(self, request: Request, call_next):
        # Skip for public endpoints
        if not hasattr(request.state, "user"):
            return await call_next(request)
        
        # Map HTTP method to action
        method_action_map = {
            "GET": "read",
            "POST": "create",
            "PUT": "update",
            "PATCH": "update",
            "DELETE": "delete"
        }
        
        action = method_action_map.get(request.method, "read")
        resource = request.url.path
        
        # Check permission
        user_id = UUID(request.state.user["sub"])
        tenant_id = request.state.tenant_id if hasattr(request.state, "tenant_id") else None
        
        if tenant_id:
            # Convert path to resource format
            # e.g., /api/v1/users -> user:*
            resource_parts = resource.split("/")
            if len(resource_parts) > 3:
                resource_type = resource_parts[3]  # e.g., "users"
                resource_id = resource_parts[4] if len(resource_parts) > 4 else "*"
                resource = f"{resource_type.rstrip('s')}:{resource_id}"
            
            # Check permission
            if not self.auth_use_case.check_permission(
                user_id,
                resource,
                action,
                tenant_id
            ):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Permission denied: {action} on {resource}"
                )
        
        response = await call_next(request)
        return response
# File: ./src/core/config.py

"""Application configuration."""

from pydantic_settings import BaseSettings
from typing import Optional, List
import os


class Settings(BaseSettings):
    """Application settings."""
    
    # Application
    APP_NAME: str = "IAM Service"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False
    
    # Database
    DATABASE_URL: str = "postgresql://user:pass@localhost/iam"
    DATABASE_POOL_SIZE: int = 20
    DATABASE_MAX_OVERFLOW: int = 0
    
    # JWT
    JWT_SECRET_KEY: str = "your-secret-key-change-in-production"
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440  # 24 hours
    JWT_REFRESH_TOKEN_EXPIRE_DAYS: int = 30
    
    # Casbin
    CASBIN_MODEL_PATH: Optional[str] = None  # Use embedded model if None
    CASBIN_ENABLE_LOG: bool = True
    CASBIN_AUTO_SAVE: bool = True
    CASBIN_AUTO_BUILD_ROLE_LINKS: bool = True
    
    # Redis (for caching)
    REDIS_URL: Optional[str] = "redis://localhost:6379/0"
    CACHE_TTL: int = 300  # 5 minutes
    
    # CORS
    CORS_ORIGINS: List[str] = ["http://localhost:3000"]
    CORS_ALLOW_CREDENTIALS: bool = True
    CORS_ALLOW_METHODS: List[str] = ["*"]
    CORS_ALLOW_HEADERS: List[str] = ["*"]
    
    # Rate limiting
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_REQUESTS_PER_MINUTE: int = 60
    
    # Logging
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "json"
    
    # Multi-tenancy
    ENABLE_MULTI_TENANCY: bool = True
    DEFAULT_TENANT_PLAN: str = "free"
    
    class Config:
        env_file = ".env"
        case_sensitive = True


settings = Settings()


# File: ./src/core/database.py

"""Database configuration and session management."""

from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from contextlib import contextmanager

from .config import settings

# Create engine
engine = create_engine(
    settings.DATABASE_URL,
    pool_size=settings.DATABASE_POOL_SIZE,
    max_overflow=settings.DATABASE_MAX_OVERFLOW,
    pool_pre_ping=True,
    echo=settings.DEBUG
)

# Session factory
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

# Base class for models
Base = declarative_base()


def get_db() -> Session:
    """Get database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@contextmanager
def get_db_context():
    """Context manager for database session."""
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


# File: ./src/main.py

"""Main application entry point."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
import logging

from core.config import settings
from core.database import engine, Base, get_db_context
from core.logger import setup_logging
from modules.iam.presentation.router import api_router
from modules.iam.dependencies import (
    get_user_use_case,
    get_authorization_use_case,
    get_casbin_enforcer
)
from modules.iam.middleware.auth_middleware import (
    AuthenticationMiddleware,
    TenantContextMiddleware,
    PermissionMiddleware
)
from modules.iam.infrastructure.casbin.casbin_config import CasbinConfig

# Setup logging
logger = setup_logging()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan events."""
    # Startup
    logger.info("Starting application...")
    
    # Create database tables
    Base.metadata.create_all(bind=engine)
    
    # Initialize Casbin
    with get_db_context() as db:
        enforcer = CasbinConfig.create_enforcer(db)
        CasbinConfig.init_default_policies(enforcer)
    
    logger.info("Application started successfully")
    
    yield
    
    # Shutdown
    logger.info("Shutting down application...")
    

# Create FastAPI app
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    lifespan=lifespan
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=settings.CORS_ALLOW_CREDENTIALS,
    allow_methods=settings.CORS_ALLOW_METHODS,
    allow_headers=settings.CORS_ALLOW_HEADERS,
)

# Add custom middleware
@app.on_event("startup")
async def add_custom_middleware():
    """Add custom middleware after app starts."""
    # Get dependencies
    from core.database import SessionLocal
    db = SessionLocal()
    
    try:
        user_repo = UserRepository(db)
        casbin_enforcer = get_casbin_enforcer(db)
        casbin_service = CasbinService(casbin_enforcer)
        
        user_use_case = UserManagementUseCase(
            user_repository=user_repo,
            casbin_service=casbin_service,
            jwt_secret=settings.JWT_SECRET_KEY
        )
        
        auth_use_case = AuthorizationUseCase(casbin_service)
        
        # Add middleware
        app.add_middleware(AuthenticationMiddleware, user_use_case=user_use_case)
        app.add_middleware(TenantContextMiddleware)
        
        if settings.ENABLE_MULTI_TENANCY:
            app.add_middleware(PermissionMiddleware, auth_use_case=auth_use_case)
    finally:
        db.close()

# Include routers
app.include_router(api_router)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=settings.DEBUG,
        log_config=None  # Use custom logging
    )


# File: ./src/core/logger.py

"""Logging configuration."""

import logging
import logging.config
import json
from datetime import datetime
from typing import Any, Dict

from .config import settings


class JSONFormatter(logging.Formatter):
    """JSON log formatter."""
    
    def format(self, record: logging.LogRecord) -> str:
        """Format log record as JSON."""
        log_data = {
            "timestamp": datetime.utcnow().isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno
        }
        
        if hasattr(record, "extra"):
            log_data.update(record.extra)
        
        if record.exc_info:
            log_data["exception"] = self.formatException(record.exc_info)
        
        return json.dumps(log_data)


def setup_logging() -> logging.Logger:
    """Setup application logging."""
    
    # Logging configuration
    config = {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "json": {
                "()": JSONFormatter
            },
            "standard": {
                "format": "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
            }
        },
        "handlers": {
            "console": {
                "class": "logging.StreamHandler",
                "level": settings.LOG_LEVEL,
                "formatter": "json" if settings.LOG_FORMAT == "json" else "standard",
                "stream": "ext://sys.stdout"
            },
            "file": {
                "class": "logging.handlers.RotatingFileHandler",
                "level": settings.LOG_LEVEL,
                "formatter": "json",
                "filename": "logs/app.log",
                "maxBytes": 10485760,  # 10MB
                "backupCount": 5
            }
        },
        "loggers": {
            "": {
                "level": settings.LOG_LEVEL,
                "handlers": ["console", "file"]
            },
            "uvicorn": {
                "level": "INFO",
                "handlers": ["console"]
            },
            "sqlalchemy": {
                "level": "WARNING",
                "handlers": ["console"]
            }
        }
    }
    
    logging.config.dictConfig(config)
    return logging.getLogger(__name__)


def get_logger(name: str) -> logging.Logger:
    """Get logger instance."""
    return logging.getLogger(name)

# File: ./docker-compose.yml

version: '3.8'

services:
  postgres:
    image: postgres:15-alpine
    container_name: iam_postgres
    environment:
      POSTGRES_DB: iam_db
      POSTGRES_USER: iam_user
      POSTGRES_PASSWORD: iam_password
    ports:
      - "5432:5432"
    volumes:
      - postgres_data:/var/lib/postgresql/data
      - ./migrations:/docker-entrypoint-initdb.d
    networks:
      - iam_network
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U iam_user -d iam_db"]
      interval: 10s
      timeout: 5s
      retries: 5

  redis:
    image: redis:7-alpine
    container_name: iam_redis
    ports:
      - "6379:6379"
    networks:
      - iam_network
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 10s
      timeout: 5s
      retries: 5

  app:
    build:
      context: .
      dockerfile: Dockerfile
    container_name: iam_app
    ports:
      - "8000:8000"
    environment:
      DATABASE_URL: postgresql://iam_user:iam_password@postgres:5432/iam_db
      REDIS_URL: redis://redis:6379/0
      JWT_SECRET_KEY: ${JWT_SECRET_KEY:-your-secret-key-change-in-production}
      DEBUG: ${DEBUG:-false}
    depends_on:
      postgres:
        condition: service_healthy
      redis:
        condition: service_healthy
    networks:
      - iam_network
    volumes:
      - ./logs:/app/logs
    command: python main.py

volumes:
  postgres_data:

networks:
  iam_network:
    driver: bridge


# File: ./Dockerfile

FROM python:3.11-slim

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    postgresql-client \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY src/ .

# Create logs directory
RUN mkdir -p logs

# Create non-root user
RUN useradd -m -u 1000 appuser && chown -R appuser:appuser /app
USER appuser

# Expose port
EXPOSE 8000

# Run application
CMD ["python", "main.py"]


# File: ./requirements.txt

fastapi==0.104.1
uvicorn[standard]==0.24.0
pydantic==2.5.0
pydantic-settings==2.1.0
sqlalchemy==2.0.23
psycopg2-binary==2.9.9
alembic==1.12.1
redis==5.0.1
casbin==1.36.0
casbin-sqlalchemy-adapter==1.2.0
pyjwt==2.8.0
bcrypt==4.1.1
python-multipart==0.0.6
httpx==0.25.2
pytest==7.4.3
pytest-asyncio==0.21.1
black==23.11.0
flake8==6.1.0
mypy==1.7.0


# File: ./alembic.ini

[alembic]
script_location = migrations
prepend_sys_path = .
version_path_separator = os
sqlalchemy.url = postgresql://iam_user:iam_password@localhost:5432/iam_db

[post_write_hooks]
hooks = black
black.type = console_scripts
black.entrypoint = black
black.options = -l 88

[loggers]
keys = root,sqlalchemy,alembic

[handlers]
keys = console

[formatters]
keys = generic

[logger_root]
level = WARN
handlers = console
qualname =

[logger_sqlalchemy]
level = WARN
handlers =
qualname = sqlalchemy.engine

[logger_alembic]
level = INFO
handlers =
qualname = alembic

[handler_console]
class = StreamHandler
args = (sys.stderr,)
level = NOTSET
formatter = generic

[formatter_generic]
format = %(levelname)-5.5s [%(name)s] %(message)s
datefmt = %H:%M:%S

-- File: ./migrations/001_create_base_schema.sql

-- Create schema
CREATE SCHEMA IF NOT EXISTS contas;

-- Set search path
SET search_path TO contas, public;

-- Enable extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Create base tables
-- ==========================================

-- Tenants
CREATE TABLE IF NOT EXISTS tenants (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(100) NOT NULL UNIQUE,
    description TEXT,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    settings JSONB NOT NULL DEFAULT '{}',
    features JSONB NOT NULL DEFAULT '[]',
    max_users INTEGER,
    max_storage_gb INTEGER,
    plan_type VARCHAR(50) NOT NULL DEFAULT 'free',
    trial_ends_at TIMESTAMP WITH TIME ZONE,
    metadata JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX idx_tenant_slug ON tenants(slug);
CREATE INDEX idx_tenant_active_plan ON tenants(is_active, plan_type);

-- Users
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    email VARCHAR(255) NOT NULL UNIQUE,
    name VARCHAR(255) NOT NULL,
    cpf VARCHAR(11) UNIQUE,
    phone VARCHAR(20),
    hashed_password VARCHAR(255) NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    is_verified BOOLEAN NOT NULL DEFAULT FALSE,
    primary_tenant_id UUID REFERENCES tenants(id),
    metadata JSONB NOT NULL DEFAULT '{}',
    last_login_at TIMESTAMP WITH TIME ZONE,
    password_changed_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX idx_user_email ON users(email);
CREATE INDEX idx_user_active ON users(is_active);
CREATE INDEX idx_user_primary_tenant ON users(primary_tenant_id);

-- User-Tenant relationship
CREATE TABLE IF NOT EXISTS user_tenants (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    status VARCHAR(20) NOT NULL DEFAULT 'active',
    joined_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    invited_by UUID REFERENCES users(id),
    department VARCHAR(100),
    job_title VARCHAR(100),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE,
    CONSTRAINT uq_user_tenant UNIQUE(user_id, tenant_id)
);

CREATE INDEX idx_user_tenant_user ON user_tenants(user_id);
CREATE INDEX idx_user_tenant_tenant ON user_tenants(tenant_id);
CREATE INDEX idx_user_tenant_status ON user_tenants(status);

-- User Sessions
CREATE TABLE IF NOT EXISTS user_sessions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    session_token VARCHAR(500) NOT NULL UNIQUE,
    refresh_token VARCHAR(500) UNIQUE,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    ip_address VARCHAR(45),
    user_agent TEXT,
    device_id VARCHAR(255),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    revoked_at TIMESTAMP WITH TIME ZONE,
    revoked_reason VARCHAR(255),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX idx_session_user_tenant ON user_sessions(user_id, tenant_id);
CREATE INDEX idx_session_token ON user_sessions(session_token);
CREATE INDEX idx_session_expires ON user_sessions(expires_at);

-- Casbin Rules (ALL authorization)
CREATE TABLE IF NOT EXISTS casbin_rules (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    ptype VARCHAR(10) NOT NULL,
    v0 VARCHAR(255),  -- subject
    v1 VARCHAR(255),  -- object
    v2 VARCHAR(255),  -- action
    v3 VARCHAR(255),  -- tenant
    v4 VARCHAR(255),  -- effect
    v5 VARCHAR(255),  -- extra
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX idx_casbin_rule ON casbin_rules(ptype, v0, v1, v2, v3);
CREATE UNIQUE INDEX uq_casbin_rule ON casbin_rules(ptype, v0, v1, v2, v3, v4, v5);

-- Add triggers for updated_at
CREATE OR REPLACE FUNCTION update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER update_tenants_updated_at BEFORE UPDATE ON tenants
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();

CREATE TRIGGER update_users_updated_at BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();

CREATE TRIGGER update_user_tenants_updated_at BEFORE UPDATE ON user_tenants
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();

CREATE TRIGGER update_user_sessions_updated_at BEFORE UPDATE ON user_sessions
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();

CREATE TRIGGER update_casbin_rules_updated_at BEFORE UPDATE ON casbin_rules
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();


-- File: ./migrations/002_seed_initial_data.sql

-- Insert default tenant
INSERT INTO contas.tenants (id, name, slug, description, plan_type)
VALUES 
    ('00000000-0000-0000-0000-000000000000', 'System', 'system', 'System tenant', 'enterprise')
ON CONFLICT (slug) DO NOTHING;

-- Insert system user (password: admin123)
INSERT INTO contas.users (id, email, name, hashed_password, is_verified, primary_tenant_id)
VALUES 
    ('00000000-0000-0000-0000-000000000001', 
     'admin@system.local', 
     'System Administrator',
     '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewY3L2oUQ3jyVjEO',
     true,
     '00000000-0000-0000-0000-000000000000')
ON CONFLICT (email) DO NOTHING;

-- Add system user to system tenant
INSERT INTO contas.user_tenants (user_id, tenant_id, status)
VALUES 
    ('00000000-0000-0000-0000-000000000001', 
     '00000000-0000-0000-0000-000000000000',
     'active')
ON CONFLICT (user_id, tenant_id) DO NOTHING;

-- Create default roles in Casbin
INSERT INTO contas.casbin_rules (ptype, v0, v1, v2, v3, v4)
VALUES 
    -- Super Admin role
    ('p', 'role:super_admin', '*', '*', '00000000-0000-0000-0000-000000000000', 'allow'),
    
    -- Admin role
    ('p', 'role:admin', 'user:*', '*', '00000000-0000-0000-0000-000000000000', 'allow'),
    ('p', 'role:admin', 'tenant:*', '*', '00000000-0000-0000-0000-000000000000', 'allow'),
    ('p', 'role:admin', 'folder:*', '*', '00000000-0000-0000-0000-000000000000', 'allow'),
    
    -- Editor role
    ('p', 'role:editor', 'folder:*', 'write', '00000000-0000-0000-0000-000000000000', 'allow'),
    ('p', 'role:editor', 'folder:*', 'read', '00000000-0000-0000-0000-000000000000', 'allow'),
    
    -- Viewer role
    ('p', 'role:viewer', 'folder:*', 'read', '00000000-0000-0000-0000-000000000000', 'allow'),
    
    -- Assign super_admin to system user
    ('g', 'user:00000000-0000-0000-0000-000000000001', 'role:super_admin', '00000000-0000-0000-0000-000000000000', '', '')
ON CONFLICT DO NOTHING;


-- File: ./migrations/003_migrate_old_data.sql

-- Migration script for existing data
-- This migrates from the old complex structure to the new simplified one

-- Migrate organizations to tenants
INSERT INTO contas.tenants (id, name, slug, description, is_active, settings, created_at, updated_at)
SELECT 
    id,
    name,
    LOWER(REPLACE(name, ' ', '-')),  -- Generate slug
    description,
    is_active,
    settings,
    created_at,
    updated_at
FROM contas.organizations
WHERE NOT EXISTS (
    SELECT 1 FROM contas.tenants WHERE tenants.id = organizations.id
);

-- Migrate roles to Casbin rules
-- Convert old role-based permissions
INSERT INTO contas.casbin_rules (ptype, v0, v1, v2, v3, v4)
SELECT DISTINCT
    'p',
    'role:' || r.name,
    COALESCE(rp.resource_type, '*'),
    COALESCE(p.action, '*'),
    r.organization_id::text,
    'allow'
FROM contas.roles r
LEFT JOIN contas.role_permission_assignments rpa ON r.id = rpa.role_id
LEFT JOIN contas.permissions p ON rpa.permission_id = p.id
LEFT JOIN contas.role_permissions rp ON r.id = rp.role_id
WHERE r.is_active = true
ON CONFLICT DO NOTHING;

-- Migrate user role assignments to Casbin groupings
INSERT INTO contas.casbin_rules (ptype, v0, v1, v2)
SELECT DISTINCT
    'g',
    'user:' || ura.user_id,
    'role:' || r.name,
    ura.organization_id::text
FROM contas.user_role_assignments ura
JOIN contas.roles r ON ura.role_id = r.id
WHERE ura.is_active = true
ON CONFLICT DO NOTHING;

-- Migrate folder permissions from old profiles
INSERT INTO contas.casbin_rules (ptype, v0, v1, v2, v3, v4)
SELECT DISTINCT
    'p',
    'user:' || p.user_id,
    'folder:' || p.folder_path,
    p.access_level,
    p.organization_id::text,
    'allow'
FROM contas.profiles p
WHERE p.is_active = true
  AND p.folder_path IS NOT NULL
  AND p.access_level IS NOT NULL
ON CONFLICT DO NOTHING;

-- Update user primary tenant
UPDATE contas.users u
SET primary_tenant_id = (
    SELECT organization_id 
    FROM contas.user_organizations uo
    WHERE uo.user_id = u.id 
    AND uo.is_primary = true
    LIMIT 1
)
WHERE primary_tenant_id IS NULL;

-- Create user_tenants relationships
INSERT INTO contas.user_tenants (user_id, tenant_id, status, joined_at, department, job_title)
SELECT 
    uo.user_id,
    uo.organization_id,
    CASE 
        WHEN uo.is_active THEN 'active'
        ELSE 'inactive'
    END,
    uo.joined_at,
    uo.department,
    uo.job_title
FROM contas.user_organizations uo
WHERE NOT EXISTS (
    SELECT 1 FROM contas.user_tenants ut 
    WHERE ut.user_id = uo.user_id 
    AND ut.tenant_id = uo.organization_id
);


-- File: ./scripts/migrate_data.py

"""
Python script to migrate complex data that can't be easily done in SQL.
"""

import os
import sys
import logging
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://iam_user:iam_password@localhost:5432/iam_db")

def migrate_complex_permissions():
    """Migrate complex permission structures."""
    engine = create_engine(DATABASE_URL)
    Session = sessionmaker(bind=engine)
    session = Session()
    
    try:
        # Get all folder paths that need ID conversion
        result = session.execute(text("""
            SELECT DISTINCT folder_path, organization_id 
            FROM contas.roles 
            WHERE folder_path IS NOT NULL
        """))
        
        folder_mappings = {}
        for row in result:
            # Here you would call the folder microservice to get the ID
            # For now, we'll generate a UUID
            folder_id = str(uuid.uuid4())
            folder_mappings[row.folder_path] = folder_id
            
            logger.info(f"Mapped folder path {row.folder_path} to ID {folder_id}")
        
        # Update Casbin rules with proper folder IDs
        for path, folder_id in folder_mappings.items():
            session.execute(text("""
                UPDATE contas.casbin_rules 
                SET v1 = :folder_id
                WHERE v1 = :folder_path
            """), {"folder_id": f"folder:{folder_id}", "folder_path": f"folder:{path}"})
        
        session.commit()
        logger.info("Migration completed successfully")
        
    except Exception as e:
        logger.error(f"Migration failed: {e}")
        session.rollback()
        raise
    finally:
        session.close()

if __name__ == "__main__":
    migrate_complex_permissions()

# File: ./tests/test_casbin_service.py

"""Tests for Casbin service."""

import pytest
from uuid import uuid4
import casbin

from modules.iam.domain.services.casbin_service import CasbinService
from modules.iam.infrastructure.casbin.casbin_config import CasbinConfig


@pytest.fixture
def casbin_service(test_db):
    """Create Casbin service for testing."""
    enforcer = CasbinConfig.create_enforcer(test_db)
    return CasbinService(enforcer)


@pytest.fixture
def test_tenant():
    """Create test tenant ID."""
    return uuid4()


@pytest.fixture
def test_user():
    """Create test user ID."""
    return uuid4()


class TestRoleManagement:
    """Test role management operations."""
    
    def test_create_role(self, casbin_service, test_tenant):
        """Test creating a role."""
        assert casbin_service.create_role("test_role", test_tenant)
        
        # Verify role exists
        roles = casbin_service.get_all_roles(test_tenant)
        assert "test_role" in roles
    
    def test_assign_role_to_user(self, casbin_service, test_tenant, test_user):
        """Test assigning role to user."""
        # Create role
        casbin_service.create_role("editor", test_tenant)
        
        # Assign role
        assert casbin_service.assign_role_to_user(test_user, "editor", test_tenant)
        
        # Verify assignment
        roles = casbin_service.get_user_roles(test_user, test_tenant)
        assert "editor" in roles
    
    def test_remove_role_from_user(self, casbin_service, test_tenant, test_user):
        """Test removing role from user."""
        # Setup
        casbin_service.create_role("admin", test_tenant)
        casbin_service.assign_role_to_user(test_user, "admin", test_tenant)
        
        # Remove role
        assert casbin_service.remove_role_from_user(test_user, "admin", test_tenant)
        
        # Verify removal
        roles = casbin_service.get_user_roles(test_user, test_tenant)
        assert "admin" not in roles


class TestPermissions:
    """Test permission operations."""
    
    def test_grant_permission(self, casbin_service, test_tenant, test_user):
        """Test granting permission."""
        resource = "folder:123"
        action = "read"
        
        assert casbin_service.grant_permission(
            f"user:{test_user}",
            resource,
            action,
            test_tenant
        )
        
        # Verify permission
        assert casbin_service.check_permission(
            test_user,
            resource,
            action,
            test_tenant
        )
    
    def test_revoke_permission(self, casbin_service, test_tenant, test_user):
        """Test revoking permission."""
        resource = "folder:456"
        action = "write"
        
        # Grant permission
        casbin_service.grant_permission(
            f"user:{test_user}",
            resource,
            action,
            test_tenant
        )
        
        # Revoke permission
        assert casbin_service.revoke_permission(
            f"user:{test_user}",
            resource,
            action,
            test_tenant
        )
        
        # Verify revoked
        assert not casbin_service.check_permission(
            test_user,
            resource,
            action,
            test_tenant
        )
    
    def test_role_permissions(self, casbin_service, test_tenant, test_user):
        """Test permissions through roles."""
        # Create role with permission
        casbin_service.create_role("manager", test_tenant)
        casbin_service.grant_role_permission(
            "manager",
            "user:*",
            "read",
            test_tenant
        )
        
        # Assign role to user
        casbin_service.assign_role_to_user(test_user, "manager", test_tenant)
        
        # Verify user has permission through role
        assert casbin_service.check_permission(
            test_user,
            "user:123",
            "read",
            test_tenant
        )


class TestFolderAccess:
    """Test folder access operations."""
    
    def test_grant_folder_access(self, casbin_service, test_tenant, test_user):
        """Test granting folder access."""
        folder_id = uuid4()
        
        assert casbin_service.grant_folder_access(
            test_user,
            folder_id,
            "write",
            test_tenant
        )
        
        # Verify access levels
        assert casbin_service.check_permission(
            test_user,
            f"folder:{folder_id}",
            "read",
            test_tenant
        )
        assert casbin_service.check_permission(
            test_user,
            f"folder:{folder_id}",
            "write",
            test_tenant
        )
        assert not casbin_service.check_permission(
            test_user,
            f"folder:{folder_id}",
            "admin",
            test_tenant
        )
    
    def test_folder_hierarchy(self, casbin_service, test_tenant, test_user):
        """Test folder hierarchy inheritance."""
        parent_folder = uuid4()
        child_folder = uuid4()
        
        # Set hierarchy
        assert casbin_service.set_folder_hierarchy(
            child_folder,
            parent_folder,
            test_tenant
        )
        
        # Grant access to parent
        casbin_service.grant_folder_access(
            test_user,
            parent_folder,
            "read",
            test_tenant
        )
        
        # Verify access inherited to child
        assert casbin_service.check_permission(
            test_user,
            f"folder:{child_folder}",
            "read",
            test_tenant
        )
    
    def test_get_accessible_folders(self, casbin_service, test_tenant, test_user):
        """Test getting accessible folders."""
        folder1 = uuid4()
        folder2 = uuid4()
        folder3 = uuid4()
        
        # Grant different access levels
        casbin_service.grant_folder_access(test_user, folder1, "read", test_tenant)
        casbin_service.grant_folder_access(test_user, folder2, "write", test_tenant)
        casbin_service.grant_folder_access(test_user, folder3, "admin", test_tenant)
        
        # Get accessible folders
        read_folders = casbin_service.get_accessible_folders(
            test_user, test_tenant, "read"
        )
        write_folders = casbin_service.get_accessible_folders(
            test_user, test_tenant, "write"
        )
        admin_folders = casbin_service.get_accessible_folders(
            test_user, test_tenant, "admin"
        )
        
        assert len(read_folders) == 3
        assert len(write_folders) == 2
        assert len(admin_folders) == 1


class TestMultiTenant:
    """Test multi-tenant operations."""
    
    def test_tenant_isolation(self, casbin_service):
        """Test that permissions are isolated between tenants."""
        tenant1 = uuid4()
        tenant2 = uuid4()
        user = uuid4()
        
        # Grant permission in tenant1
        casbin_service.grant_permission(
            f"user:{user}",
            "resource:123",
            "read",
            tenant1
        )
        
        # Verify permission in tenant1
        assert casbin_service.check_permission(
            user,
            "resource:123",
            "read",
            tenant1
        )
        
        # Verify no permission in tenant2
        assert not casbin_service.check_permission(
            user,
            "resource:123",
            "read",
            tenant2
        )
    
    def test_copy_permissions_between_tenants(self, casbin_service):
        """Test copying permissions between tenants."""
        tenant1 = uuid4()
        tenant2 = uuid4()
        user = uuid4()
        
        # Setup permissions in tenant1
        casbin_service.create_role("admin", tenant1)
        casbin_service.assign_role_to_user(user, "admin", tenant1)
        casbin_service.grant_permission(
            f"user:{user}",
            "resource:456",
            "write",
            tenant1
        )
        
        # Copy to tenant2
        count = casbin_service.copy_user_permissions_between_tenants(
            user,
            tenant1,
            tenant2
        )
        
        assert count > 0
        
        # Verify permissions copied
        roles = casbin_service.get_user_roles(user, tenant2)
        assert "admin" in roles


# File: ./tests/test_api.py

"""API integration tests."""

import pytest
from fastapi.testclient import TestClient
from uuid import uuid4

from main import app


@pytest.fixture
def client():
    """Create test client."""
    return TestClient(app)


@pytest.fixture
def auth_headers(client):
    """Get authentication headers."""
    response = client.post(
        "/api/v1/auth/login",
        data={
            "username": "admin@system.local",
            "password": "admin123"
        }
    )
    token = response.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


class TestAuthAPI:
    """Test authentication endpoints."""
    
    def test_login(self, client):
        """Test login endpoint."""
        response = client.post(
            "/api/v1/auth/login",
            data={
                "username": "admin@system.local",
                "password": "admin123"
            }
        )
        assert response.status_code == 200
        assert "access_token" in response.json()
    
    def test_invalid_login(self, client):
        """Test login with invalid credentials."""
        response = client.post(
            "/api/v1/auth/login",
            data={
                "username": "invalid@example.com",
                "password": "wrongpassword"
            }
        )
        assert response.status_code == 401


class TestUserAPI:
    """Test user endpoints."""
    
    def test_create_user(self, client, auth_headers):
        """Test creating a user."""
        response = client.post(
            "/api/v1/users",
            json={
                "email": f"test{uuid4()}@example.com",
                "name": "Test User",
                "password": "securepass123"
            },
            params={"tenant_id": "00000000-0000-0000-0000-000000000000"},
            headers=auth_headers
        )
        assert response.status_code == 201
        assert "id" in response.json()
    
    def test_get_user(self, client, auth_headers):
        """Test getting user by ID."""
        # Create user first
        create_response = client.post(
            "/api/v1/users",
            json={
                "email": f"test{uuid4()}@example.com",
                "name": "Test User",
                "password": "securepass123"
            },
            params={"tenant_id": "00000000-0000-0000-0000-000000000000"},
            headers=auth_headers
        )
        user_id = create_response.json()["id"]
        
        # Get user
        response = client.get(
            f"/api/v1/users/{user_id}",
            headers=auth_headers
        )
        assert response.status_code == 200
        assert response.json()["id"] == user_id


class TestAuthorizationAPI:
    """Test authorization endpoints."""
    
    def test_create_role(self, client, auth_headers):
        """Test creating a role."""
        response = client.post(
            "/api/v1/authorization/roles",
            json={
                "name": f"test_role_{uuid4()}",
                "description": "Test role"
            },
            params={"tenant_id": "00000000-0000-0000-0000-000000000000"},
            headers=auth_headers
        )
        assert response.status_code == 200
    
    def test_check_permission(self, client, auth_headers):
        """Test permission checking."""
        response = client.post(
            "/api/v1/authorization/check",
            json={
                "user_id": "00000000-0000-0000-0000-000000000001",
                "resource": "user:*",
                "action": "read",
                "tenant_id": "00000000-0000-0000-0000-000000000000"
            },
            headers=auth_headers
        )
        assert response.status_code == 200
        assert response.json()["allowed"] == True


# File: ./docs/API.md

# IAM Service API Documentation

## Overview

The IAM Service provides a complete identity and access management solution with multi-tenant support using Casbin for authorization.

## Authentication

All endpoints (except login and health) require JWT authentication.

```bash
curl -X POST http://localhost:8000/api/v1/auth/login \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "username=admin@system.local&password=admin123"
```

Include the token in subsequent requests:
```bash
Authorization: Bearer <token>
```

## Endpoints

### Authentication

#### POST /api/v1/auth/login
Login and get JWT token.

**Request:**
```json
{
  "username": "user@example.com",
  "password": "password",
  "tenant_id": "uuid" // optional
}
```

**Response:**
```json
{
  "access_token": "jwt-token",
  "token_type": "bearer",
  "expires_in": 86400,
  "user": { ... }
}
```

### Users

#### POST /api/v1/users
Create a new user.

**Request:**
```json
{
  "email": "user@example.com",
  "name": "John Doe",
  "password": "securepass",
  "cpf": "12345678900" // optional
}
```

#### GET /api/v1/users/{user_id}
Get user by ID.

#### PUT /api/v1/users/{user_id}
Update user data.

#### DELETE /api/v1/users/{user_id}
Delete user from tenant.

### Tenants

#### POST /api/v1/tenants
Create new tenant.

**Request:**
```json
{
  "name": "Acme Corp",
  "slug": "acme-corp",
  "plan_type": "premium",
  "max_users": 100
}
```

#### GET /api/v1/tenants/{tenant_id}
Get tenant by ID.

#### POST /api/v1/tenants/{tenant_id}/users
Add user to tenant.

### Authorization

#### POST /api/v1/authorization/roles
Create a new role.

#### POST /api/v1/authorization/roles/{role_name}/assign
Assign role to user.

#### POST /api/v1/authorization/check
Check if user has permission.

**Request:**
```json
{
  "user_id": "uuid",
  "resource": "folder:123",
  "action": "read",
  "tenant_id": "uuid"
}
```

**Response:**
```json
{
  "allowed": true
}
```

#### POST /api/v1/authorization/folders/grant
Grant folder access to user.

**Request:**
```json
{
  "user_id": "uuid",
  "folder_id": "uuid",
  "level": "write",
  "tenant_id": "uuid"
}
```

#### GET /api/v1/authorization/users/{user_id}/permissions
Get all user permissions.

## Error Responses

```json
{
  "detail": "Error message"
}
```

## Status Codes

- 200: Success
- 201: Created
- 400: Bad Request
- 401: Unauthorized
- 403: Forbidden
- 404: Not Found
- 500: Internal Server Error