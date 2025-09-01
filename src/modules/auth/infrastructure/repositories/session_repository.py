"""
Repositório para gerenciamento de sessões de usuário.
"""

from abc import ABC, abstractmethod
from typing import List, Optional
from uuid import UUID
from datetime import datetime

from ...domain.entities import UserSession


class SessionRepository(ABC):
    """Interface para repositório de sessões."""
    
    @abstractmethod
    async def save(self, session: UserSession) -> UserSession:
        """Salva uma sessão."""
        pass
    
    @abstractmethod
    async def get_by_id(self, session_id: UUID) -> Optional[UserSession]:
        """Busca sessão por ID."""
        pass
    
    @abstractmethod
    async def get_by_token(self, session_token: str) -> Optional[UserSession]:
        """Busca sessão por token."""
        pass
    
    @abstractmethod
    async def get_by_refresh_token(self, refresh_token: str) -> Optional[UserSession]:
        """Busca sessão por refresh token."""
        pass
    
    @abstractmethod
    async def get_active_sessions_by_user(self, user_id: UUID, tenant_id: Optional[UUID] = None) -> List[UserSession]:
        """Lista sessões ativas do usuário."""
        pass
    
    @abstractmethod
    async def get_active_sessions_by_device(self, user_id: UUID, device_id: str) -> List[UserSession]:
        """Lista sessões ativas por dispositivo."""
        pass
    
    @abstractmethod
    async def revoke_session(self, session_id: UUID, reason: str = "manual") -> bool:
        """Revoga uma sessão."""
        pass
    
    @abstractmethod
    async def revoke_user_sessions(self, user_id: UUID, except_session_id: Optional[UUID] = None) -> int:
        """Revoga todas as sessões do usuário."""
        pass
    
    @abstractmethod
    async def revoke_expired_sessions(self) -> int:
        """Revoga sessões expiradas."""
        pass
    
    @abstractmethod
    async def cleanup_old_sessions(self, days_old: int = 30) -> int:
        """Remove sessões antigas do banco."""
        pass
    
    @abstractmethod
    async def get_session_statistics(self, tenant_id: Optional[UUID] = None) -> dict:
        """Estatísticas de sessões."""
        pass