"""
Repositório para gerenciamento de usuários.
"""

from abc import ABC, abstractmethod
from typing import List, Optional, Dict, Any
from uuid import UUID
from datetime import datetime

from ...domain.entities import User, UserProfile, EmailVerificationRequest, UserStatus, VerificationStatus
from ...application.dtos.user_dto import UserSearchDTO


class UserRepository(ABC):
    """Interface para repositório de usuários."""
    
    @abstractmethod
    async def save(self, user: User) -> User:
        """Salva um usuário."""
        pass
    
    @abstractmethod
    async def get_by_id(self, user_id: UUID) -> Optional[User]:
        """Busca usuário por ID."""
        pass
    
    @abstractmethod
    async def get_by_email(self, email: str) -> Optional[User]:
        """Busca usuário por email."""
        pass
    
    @abstractmethod
    async def get_by_cpf(self, cpf: str) -> Optional[User]:
        """Busca usuário por CPF."""
        pass
    
    @abstractmethod
    async def search(self, search_dto: UserSearchDTO) -> tuple[List[User], int]:
        """
        Busca usuários com filtros.
        Retorna (usuários, total_count).
        """
        pass
    
    @abstractmethod
    async def get_users_by_tenant(
        self, 
        tenant_id: UUID, 
        status: Optional[UserStatus] = None,
        limit: int = 50,
        offset: int = 0
    ) -> tuple[List[User], int]:
        """Lista usuários de um tenant."""
        pass
    
    @abstractmethod
    async def get_users_by_ids(self, user_ids: List[UUID]) -> List[User]:
        """Busca múltiplos usuários por IDs."""
        pass
    
    @abstractmethod
    async def email_exists(self, email: str, exclude_user_id: Optional[UUID] = None) -> bool:
        """Verifica se email já existe."""
        pass
    
    @abstractmethod
    async def cpf_exists(self, cpf: str, exclude_user_id: Optional[UUID] = None) -> bool:
        """Verifica se CPF já existe."""
        pass
    
    @abstractmethod
    async def delete(self, user_id: UUID) -> bool:
        """Remove usuário (hard delete)."""
        pass
    
    @abstractmethod
    async def soft_delete(self, user_id: UUID, deleted_by: Optional[UUID] = None) -> bool:
        """Remove usuário (soft delete)."""
        pass
    
    @abstractmethod
    async def restore(self, user_id: UUID) -> bool:
        """Restaura usuário soft deleted."""
        pass
    
    @abstractmethod
    async def get_user_statistics(
        self, 
        tenant_id: Optional[UUID] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None
    ) -> Dict[str, Any]:
        """Estatísticas de usuários."""
        pass
    
    @abstractmethod
    async def get_users_created_between(
        self,
        start_date: datetime,
        end_date: datetime,
        tenant_id: Optional[UUID] = None
    ) -> List[User]:
        """Usuários criados em período específico."""
        pass
    
    @abstractmethod
    async def get_inactive_users(
        self,
        days_inactive: int = 90,
        tenant_id: Optional[UUID] = None
    ) -> List[User]:
        """Usuários inativos por período."""
        pass
    
    @abstractmethod
    async def bulk_update_status(
        self,
        user_ids: List[UUID],
        status: UserStatus,
        updated_by: UUID
    ) -> int:
        """Atualiza status de múltiplos usuários."""
        pass
    
    @abstractmethod
    async def update_user_status(
        self,
        user_id: UUID,
        status: UserStatus,
        reason: Optional[str] = None
    ) -> bool:
        """Atualiza status de um usuário específico."""
        pass
    
    @abstractmethod
    async def get_password_hash(self, user_id: UUID) -> Optional[str]:
        """Busca hash da senha do usuário (para o módulo auth)."""
        pass
    
    @abstractmethod
    async def update_password_hash(
        self,
        user_id: UUID,
        hashed_password: str,
        password_changed_at: Optional[datetime] = None
    ) -> bool:
        """Atualiza hash da senha do usuário."""
        pass
    
    # ======================================================================
    # MÉTODOS PARA VERIFICAÇÃO DE EMAIL
    # ======================================================================
    
    @abstractmethod
    async def create_email_verification(
        self,
        verification_request: EmailVerificationRequest
    ) -> EmailVerificationRequest:
        """Cria solicitação de verificação de email."""
        pass
    
    @abstractmethod
    async def get_email_verification_by_token(
        self,
        token: str
    ) -> Optional[EmailVerificationRequest]:
        """Busca verificação por token."""
        pass
    
    @abstractmethod
    async def get_email_verification_by_user_id(
        self,
        user_id: UUID
    ) -> Optional[EmailVerificationRequest]:
        """Busca verificação ativa por usuário."""
        pass
    
    @abstractmethod
    async def mark_email_verification_as_used(
        self,
        token: str
    ) -> bool:
        """Marca token de verificação como usado."""
        pass
    
    @abstractmethod
    async def cleanup_expired_email_verifications(self) -> int:
        """Remove tokens de verificação expirados."""
        pass
    
    @abstractmethod
    async def update_verification_status(
        self,
        user_id: UUID,
        status: VerificationStatus,
        verified_at: Optional[datetime] = None
    ) -> bool:
        """Atualiza status de verificação do usuário."""
        pass
    
    # ======================================================================
    # MÉTODOS PARA PERFIL DO USUÁRIO
    # ======================================================================
    
    @abstractmethod
    async def create_user_profile(
        self,
        profile: UserProfile
    ) -> UserProfile:
        """Cria perfil de usuário."""
        pass
    
    @abstractmethod
    async def get_user_profile_by_user_id(
        self,
        user_id: UUID
    ) -> Optional[UserProfile]:
        """Busca perfil por usuário."""
        pass
    
    @abstractmethod
    async def update_user_profile(
        self,
        profile: UserProfile
    ) -> UserProfile:
        """Atualiza perfil de usuário."""
        pass
    
    @abstractmethod
    async def delete_user_profile(
        self,
        user_id: UUID
    ) -> bool:
        """Remove perfil de usuário."""
        pass
    
    # ======================================================================
    # MÉTODOS AVANÇADOS DE BUSCA E ANÁLISE
    # ======================================================================
    
    @abstractmethod
    async def get_users_by_status(
        self,
        status: UserStatus,
        tenant_id: Optional[UUID] = None,
        limit: int = 50,
        offset: int = 0
    ) -> tuple[List[User], int]:
        """Busca usuários por status."""
        pass
    
    @abstractmethod
    async def get_users_by_verification_status(
        self,
        status: VerificationStatus,
        tenant_id: Optional[UUID] = None,
        limit: int = 50,
        offset: int = 0
    ) -> tuple[List[User], int]:
        """Busca usuários por status de verificação."""
        pass
    
    @abstractmethod
    async def get_deleted_users(
        self,
        tenant_id: Optional[UUID] = None,
        limit: int = 50,
        offset: int = 0
    ) -> tuple[List[User], int]:
        """Lista usuários soft deleted."""
        pass
    
    @abstractmethod
    async def search_users_by_name(
        self,
        name_query: str,
        tenant_id: Optional[UUID] = None,
        limit: int = 50,
        offset: int = 0
    ) -> tuple[List[User], int]:
        """Busca usuários por nome (pesquisa textual)."""
        pass
    
    @abstractmethod
    async def get_users_without_login(
        self,
        days_since_creation: int = 7,
        tenant_id: Optional[UUID] = None
    ) -> List[User]:
        """Usuários que nunca fizeram login."""
        pass
    
    @abstractmethod
    async def get_pending_email_verifications(
        self,
        tenant_id: Optional[UUID] = None
    ) -> List[User]:
        """Usuários com email pendente de verificação."""
        pass
    
    @abstractmethod
    async def count_users_by_status(
        self,
        tenant_id: Optional[UUID] = None
    ) -> Dict[str, int]:
        """Conta usuários por status."""
        pass
    
    @abstractmethod
    async def get_user_activity_summary(
        self,
        user_id: UUID
    ) -> Dict[str, Any]:
        """Resumo de atividade do usuário."""
        pass
    
    # ======================================================================
    # MÉTODOS PARA INTEGRAÇÃO COM OUTROS MÓDULOS
    # ======================================================================
    
    @abstractmethod
    async def update_last_login(
        self,
        user_id: UUID,
        login_time: Optional[datetime] = None
    ) -> bool:
        """Atualiza timestamp do último login."""
        pass
    
    @abstractmethod
    async def get_user_for_auth(
        self,
        email: str
    ) -> Optional[Dict[str, Any]]:
        """
        Busca dados do usuário para autenticação.
        Retorna dados mínimos necessários para auth.
        """
        pass
    
    @abstractmethod
    async def validate_user_for_tenant(
        self,
        user_id: UUID,
        tenant_id: UUID
    ) -> bool:
        """Valida se usuário pode acessar o tenant."""
        pass
    
    # ======================================================================
    # MÉTODOS DE MANUTENÇÃO E LIMPEZA
    # ======================================================================
    
    @abstractmethod
    async def cleanup_inactive_users(
        self,
        days_inactive: int = 365,
        dry_run: bool = True
    ) -> Dict[str, Any]:
        """
        Remove usuários inativos por muito tempo.
        dry_run=True apenas simula, não remove.
        """
        pass
    
    @abstractmethod
    async def archive_deleted_users(
        self,
        days_since_deletion: int = 90
    ) -> int:
        """Move usuários soft deleted para arquivo."""
        pass