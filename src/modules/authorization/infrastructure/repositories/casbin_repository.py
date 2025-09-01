"""
Repositório para regras Casbin.
"""

from abc import ABC, abstractmethod
from typing import List, Optional, Dict, Any, Tuple
from uuid import UUID


class CasbinRuleRepository(ABC):
    """Interface para repositório de regras Casbin."""
    
    @abstractmethod
    async def save_policy(self, policy: List[str]) -> bool:
        """Salva uma política."""
        pass
    
    @abstractmethod
    async def remove_policy(self, policy: List[str]) -> bool:
        """Remove uma política."""
        pass
    
    @abstractmethod
    async def get_policies(
        self,
        ptype: str = "p",
        tenant_id: Optional[UUID] = None
    ) -> List[List[str]]:
        """Lista políticas."""
        pass
    
    @abstractmethod
    async def get_filtered_policies(
        self,
        ptype: str,
        field_index: int,
        *field_values: str
    ) -> List[List[str]]:
        """Lista políticas com filtros."""
        pass
    
    @abstractmethod
    async def save_grouping_policy(self, policy: List[str]) -> bool:
        """Salva política de agrupamento (roles)."""
        pass
    
    @abstractmethod
    async def remove_grouping_policy(self, policy: List[str]) -> bool:
        """Remove política de agrupamento."""
        pass
    
    @abstractmethod
    async def get_grouping_policies(
        self,
        ptype: str = "g",
        tenant_id: Optional[UUID] = None
    ) -> List[List[str]]:
        """Lista políticas de agrupamento."""
        pass
    
    @abstractmethod
    async def get_filtered_grouping_policies(
        self,
        ptype: str,
        field_index: int,
        *field_values: str
    ) -> List[List[str]]:
        """Lista políticas de agrupamento com filtros."""
        pass
    
    @abstractmethod
    async def remove_filtered_policy(
        self,
        ptype: str,
        field_index: int,
        *field_values: str
    ) -> bool:
        """Remove políticas filtradas."""
        pass
    
    @abstractmethod
    async def remove_filtered_grouping_policy(
        self,
        ptype: str,
        field_index: int,
        *field_values: str
    ) -> bool:
        """Remove políticas de agrupamento filtradas."""
        pass
    
    @abstractmethod
    async def clear_policy(self, tenant_id: Optional[UUID] = None) -> bool:
        """Limpa todas as políticas."""
        pass
    
    @abstractmethod
    async def get_policy_statistics(
        self,
        tenant_id: Optional[UUID] = None
    ) -> Dict[str, Any]:
        """Estatísticas das políticas."""
        pass
    
    @abstractmethod
    async def backup_policies(
        self,
        tenant_id: Optional[UUID] = None
    ) -> Dict[str, Any]:
        """Backup das políticas."""
        pass
    
    @abstractmethod
    async def restore_policies(
        self,
        backup_data: Dict[str, Any],
        tenant_id: Optional[UUID] = None
    ) -> bool:
        """Restaura políticas do backup."""
        pass