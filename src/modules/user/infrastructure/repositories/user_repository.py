"""
Repositório para gerenciamento de usuários.
"""

from abc import ABC, abstractmethod
from typing import List, Optional, Dict, Any
from uuid import UUID
from datetime import datetime

from ...domain.entities import User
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
        status: Optional[str] = None,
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
    async def soft_delete(self, user_id: UUID) -> bool:
        """Remove usuário (soft delete - marca como inativo)."""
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
        is_active: bool,
        updated_by: UUID
    ) -> int:
        """Atualiza status de múltiplos usuários."""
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