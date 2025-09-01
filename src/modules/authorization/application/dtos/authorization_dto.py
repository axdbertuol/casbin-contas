"""
Data Transfer Objects para operações de autorização.
"""

from typing import Dict, Set, Optional, Any, List
from uuid import UUID
from pydantic import BaseModel, Field


# === ROLE DTOs ===

class RoleCreateDTO(BaseModel):
    """DTO para criação de papel."""
    name: str = Field(min_length=2, max_length=100)
    tenant_id: UUID
    description: Optional[str] = None


class RoleUpdateDTO(BaseModel):
    """DTO para atualização de papel."""
    description: Optional[str] = None


class RoleResponseDTO(BaseModel):
    """DTO para resposta de papel."""
    name: str
    tenant_id: UUID
    description: Optional[str] = None
    user_count: int = 0
    permission_count: int = 0
    created_at: Optional[str] = None


class RoleAssignmentDTO(BaseModel):
    """DTO para atribuição de papel."""
    user_id: UUID
    role_name: str
    tenant_id: UUID


# === PERMISSION DTOs ===

class PermissionGrantDTO(BaseModel):
    """DTO para concessão de permissão."""
    subject: str  # user:id ou role:name
    resource: str
    action: str
    tenant_id: UUID
    effect: str = Field(default="allow", regex="^(allow|deny)$")


class PermissionRevokeDTO(BaseModel):
    """DTO para revogação de permissão."""
    subject: str
    resource: str
    action: str
    tenant_id: UUID


class PermissionCheckDTO(BaseModel):
    """DTO para verificação de permissão."""
    user_id: UUID
    resource: str
    action: str
    tenant_id: UUID
    
    # Context opcional para decisões mais complexas
    context: Optional[Dict[str, Any]] = None


class PermissionResponseDTO(BaseModel):
    """DTO para resposta de verificação de permissão."""
    user_id: UUID
    resource: str
    action: str
    tenant_id: UUID
    allowed: bool
    reason: Optional[str] = None  # Explicação da decisão
    applied_policies: List[str] = Field(default_factory=list)


class UserPermissionsResponseDTO(BaseModel):
    """DTO para permissões do usuário."""
    user_id: UUID
    tenant_id: UUID
    permissions: Dict[str, List[str]]  # resource -> actions
    roles: List[str]
    effective_permissions: Dict[str, List[str]]  # Permissões finais


class RolePermissionsResponseDTO(BaseModel):
    """DTO para permissões de papel."""
    role_name: str
    tenant_id: UUID
    permissions: Dict[str, List[str]]


# === FOLDER-SPECIFIC DTOs ===

class FolderAccessGrantDTO(BaseModel):
    """DTO para concessão de acesso à pasta."""
    user_id: UUID
    folder_id: UUID
    permission_level: str = Field(regex="^(read|write|admin)$")
    tenant_id: UUID


class FolderAccessRevokeDTO(BaseModel):
    """DTO para revogação de acesso à pasta."""
    user_id: UUID
    folder_id: UUID
    tenant_id: UUID


class FolderHierarchyDTO(BaseModel):
    """DTO para hierarquia de pastas."""
    child_id: UUID
    parent_id: UUID
    tenant_id: UUID


class FolderUsersResponseDTO(BaseModel):
    """DTO para usuários com acesso à pasta."""
    folder_id: UUID
    tenant_id: UUID
    users: List[Dict[str, Any]]  # [{"user_id": UUID, "permissions": [str], "name": str}]
    total_users: int


class AccessibleFoldersResponseDTO(BaseModel):
    """DTO para pastas acessíveis ao usuário."""
    user_id: UUID
    tenant_id: UUID
    folders: List[Dict[str, Any]]  # [{"folder_id": UUID, "permissions": [str], "name": str}]
    total_folders: int


# === BULK OPERATIONS DTOs ===

class BulkRoleAssignmentDTO(BaseModel):
    """DTO para atribuição em massa de papéis."""
    user_ids: List[UUID] = Field(max_items=100)
    role_name: str
    tenant_id: UUID


class BulkPermissionGrantDTO(BaseModel):
    """DTO para concessão em massa de permissões."""
    subjects: List[str] = Field(max_items=100)  # Lista de user:id ou role:name
    resource: str
    action: str
    tenant_id: UUID
    effect: str = Field(default="allow")


class BulkOperationResponseDTO(BaseModel):
    """DTO para resposta de operação em massa."""
    total_requested: int
    successful: int
    failed: int
    failed_items: List[Dict[str, str]] = Field(default_factory=list)  # subject -> error


# === POLICY MANAGEMENT DTOs ===

class PolicyExportDTO(BaseModel):
    """DTO para exportação de políticas."""
    tenant_id: Optional[UUID] = None
    include_roles: bool = True
    include_permissions: bool = True
    include_hierarchies: bool = True
    format: str = Field(default="json", regex="^(json|csv|yaml)$")


class PolicyImportDTO(BaseModel):
    """DTO para importação de políticas."""
    tenant_id: UUID
    policies: Dict[str, Any]
    merge_mode: str = Field(default="replace", regex="^(replace|merge|append)$")
    dry_run: bool = False


class PolicyBackupDTO(BaseModel):
    """DTO para backup de políticas."""
    tenant_id: Optional[UUID] = None
    backup_name: Optional[str] = None
    include_metadata: bool = True


# === STATISTICS DTOs ===

class AuthorizationStatisticsDTO(BaseModel):
    """DTO para estatísticas de autorização."""
    tenant_id: UUID
    total_policies: int
    total_groupings: int
    total_roles: int
    users_with_roles: int
    folder_hierarchies: int
    permission_checks_today: Optional[int] = None
    top_accessed_resources: List[Dict[str, Any]] = Field(default_factory=list)
    role_distribution: Dict[str, int] = Field(default_factory=dict)


class PermissionAuditDTO(BaseModel):
    """DTO para auditoria de permissões."""
    user_id: Optional[UUID] = None
    tenant_id: UUID
    resource: Optional[str] = None
    action: Optional[str] = None
    start_date: Optional[str] = None
    end_date: Optional[str] = None
    limit: int = Field(default=100, ge=1, le=1000)
    offset: int = Field(default=0, ge=0)


class AuditLogResponseDTO(BaseModel):
    """DTO para resposta de log de auditoria."""
    timestamp: str
    user_id: UUID
    tenant_id: UUID
    resource: str
    action: str
    result: str  # allowed, denied
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    context: Optional[Dict[str, Any]] = None


# === VALIDATION DTOs ===

class PolicyValidationDTO(BaseModel):
    """DTO para validação de políticas."""
    tenant_id: UUID
    check_conflicts: bool = True
    check_orphaned_policies: bool = True
    check_circular_dependencies: bool = True


class ValidationResultDTO(BaseModel):
    """DTO para resultado da validação."""
    is_valid: bool
    errors: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    suggestions: List[str] = Field(default_factory=list)
    policies_checked: int
    
    # Detalhes específicos
    conflicting_policies: List[Dict[str, Any]] = Field(default_factory=list)
    orphaned_policies: List[str] = Field(default_factory=list)
    circular_dependencies: List[List[str]] = Field(default_factory=list)