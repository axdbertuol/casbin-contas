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