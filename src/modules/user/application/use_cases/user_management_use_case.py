"""
Use case para gerenciamento de usuários.
"""

import bcrypt
from datetime import datetime, timezone
from typing import List, Optional, Dict, Any, Tuple
from uuid import UUID

from core.logger import get_logger
from ...domain.entities import User
from ...infrastructure.repositories.user_repository import UserRepository
from ...application.dtos.user_dto import (
    UserCreateDTO,
    UserUpdateDTO,
    UserResponseDTO,
    UserSearchDTO,
    UserListResponseDTO,
    UserProfileDTO,
    UserVerificationDTO,
    UserInviteDTO,
    UserBulkCreateDTO,
    UserBulkResponseDTO,
    UserStatisticsDTO
)

logger = get_logger("user.management_use_case")


class UserManagementUseCase:
    """Use case para operações de usuário."""
    
    def __init__(
        self,
        user_repository: UserRepository
    ):
        self.user_repo = user_repository
    
    async def create_user(
        self,
        dto: UserCreateDTO,
        created_by: Optional[UUID] = None
    ) -> UserResponseDTO:
        """Cria novo usuário."""
        logger.info(f"Creating user {dto.email}")
        
        # Validações
        if await self.user_repo.email_exists(dto.email):
            raise ValueError(f"Email {dto.email} already exists")
        
        if dto.cpf and await self.user_repo.cpf_exists(dto.cpf):
            raise ValueError("CPF already registered")
        
        # Hash da senha
        hashed_password = self._hash_password(dto.password)
        
        # Cria usuário
        user = User(
            email=dto.email,
            name=dto.name.strip(),
            cpf=dto.cpf.strip() if dto.cpf else None,
            phone=dto.phone.strip() if dto.phone else None,
            primary_tenant_id=dto.primary_tenant_id,
            metadata=dto.metadata
        )
        
        # Salva usuário
        saved_user = await self.user_repo.save(user)
        
        # Salva hash da senha separadamente
        await self.user_repo.update_password_hash(
            saved_user.id,
            hashed_password,
            datetime.now(timezone.utc)
        )
        
        logger.info(f"User {saved_user.id} created successfully")
        return self._to_response_dto(saved_user)
    
    async def update_user(
        self,
        user_id: UUID,
        dto: UserUpdateDTO,
        updated_by: Optional[UUID] = None
    ) -> UserResponseDTO:
        """Atualiza dados do usuário."""
        logger.info(f"Updating user {user_id}")
        
        user = await self.user_repo.get_by_id(user_id)
        if not user:
            raise ValueError(f"User {user_id} not found")
        
        # Atualiza campos se fornecidos
        if dto.name is not None:
            user.name = dto.name.strip()
        if dto.phone is not None:
            user.phone = dto.phone.strip() if dto.phone else None
        if dto.metadata:
            user.metadata.update(dto.metadata)
        if dto.is_active is not None:
            if dto.is_active:
                user.activate()
            else:
                user.deactivate()
        if dto.primary_tenant_id is not None:
            user.primary_tenant_id = dto.primary_tenant_id
        
        user.updated_at = datetime.now(timezone.utc)
        
        saved_user = await self.user_repo.save(user)
        
        logger.info(f"User {user_id} updated successfully")
        return self._to_response_dto(saved_user)
    
    async def get_user(self, user_id: UUID) -> UserResponseDTO:
        """Busca usuário por ID."""
        user = await self.user_repo.get_by_id(user_id)
        if not user:
            raise ValueError(f"User {user_id} not found")
        
        return self._to_response_dto(user)
    
    async def get_user_by_email(self, email: str) -> UserResponseDTO:
        """Busca usuário por email."""
        user = await self.user_repo.get_by_email(email)
        if not user:
            raise ValueError(f"User with email {email} not found")
        
        return self._to_response_dto(user)
    
    async def search_users(self, search_dto: UserSearchDTO) -> UserListResponseDTO:
        """Busca usuários com filtros."""
        users, total_count = await self.user_repo.search(search_dto)
        
        return UserListResponseDTO(
            users=[self._to_response_dto(user) for user in users],
            total_count=total_count,
            limit=search_dto.limit,
            offset=search_dto.offset,
            has_more=(search_dto.offset + search_dto.limit) < total_count
        )
    
    async def get_users_by_tenant(
        self,
        tenant_id: UUID,
        status: Optional[str] = None,
        limit: int = 50,
        offset: int = 0
    ) -> UserListResponseDTO:
        """Lista usuários de um tenant."""
        users, total_count = await self.user_repo.get_users_by_tenant(
            tenant_id, status, limit, offset
        )
        
        return UserListResponseDTO(
            users=[self._to_response_dto(user) for user in users],
            total_count=total_count,
            limit=limit,
            offset=offset,
            has_more=(offset + limit) < total_count
        )
    
    async def activate_user(self, user_id: UUID, activated_by: Optional[UUID] = None) -> bool:
        """Ativa usuário."""
        logger.info(f"Activating user {user_id}")
        
        user = await self.user_repo.get_by_id(user_id)
        if not user:
            raise ValueError(f"User {user_id} not found")
        
        if user.is_active:
            return True  # Já está ativo
        
        user.activate()
        await self.user_repo.save(user)
        
        logger.info(f"User {user_id} activated")
        return True
    
    async def deactivate_user(self, user_id: UUID, deactivated_by: Optional[UUID] = None) -> bool:
        """Desativa usuário."""
        logger.info(f"Deactivating user {user_id}")
        
        user = await self.user_repo.get_by_id(user_id)
        if not user:
            raise ValueError(f"User {user_id} not found")
        
        if not user.is_active:
            return True  # Já está inativo
        
        user.deactivate()
        await self.user_repo.save(user)
        
        logger.info(f"User {user_id} deactivated")
        return True
    
    async def verify_user(self, dto: UserVerificationDTO) -> bool:
        """Verifica usuário."""
        logger.info(f"Verifying user {dto.email}")
        
        user = await self.user_repo.get_by_email(dto.email)
        if not user:
            raise ValueError("User not found")
        
        if user.is_verified:
            return True  # Já está verificado
        
        # TODO: Implementar lógica de validação do código se fornecido
        
        user.verify()
        await self.user_repo.save(user)
        
        logger.info(f"User {user.id} verified")
        return True
    
    async def delete_user(
        self,
        user_id: UUID,
        soft_delete: bool = True,
        deleted_by: Optional[UUID] = None
    ) -> bool:
        """Remove usuário."""
        logger.info(f"Deleting user {user_id} (soft={soft_delete})")
        
        user = await self.user_repo.get_by_id(user_id)
        if not user:
            raise ValueError(f"User {user_id} not found")
        
        if soft_delete:
            user.deactivate()
            await self.user_repo.save(user)
            logger.info(f"User {user_id} soft deleted")
        else:
            await self.user_repo.delete(user_id)
            logger.info(f"User {user_id} hard deleted")
        
        return True
    
    async def bulk_create_users(
        self,
        dto: UserBulkCreateDTO,
        created_by: Optional[UUID] = None
    ) -> UserBulkResponseDTO:
        """Cria usuários em lote."""
        logger.info(f"Bulk creating {len(dto.users)} users")
        
        created_users = []
        failed_users = []
        
        for user_dto in dto.users:
            try:
                # Adiciona tenant_id padrão se não fornecido
                if not user_dto.primary_tenant_id:
                    user_dto.primary_tenant_id = dto.tenant_id
                
                created_user = await self.create_user(user_dto, created_by)
                created_users.append(created_user)
                
            except Exception as e:
                failed_users.append({
                    "email": user_dto.email,
                    "error": str(e)
                })
                logger.warning(f"Failed to create user {user_dto.email}: {e}")
        
        logger.info(
            f"Bulk creation completed: {len(created_users)} success, {len(failed_users)} failed"
        )
        
        return UserBulkResponseDTO(
            created_users=created_users,
            failed_users=failed_users,
            total_attempted=len(dto.users),
            total_created=len(created_users),
            total_failed=len(failed_users)
        )
    
    async def get_user_statistics(
        self,
        tenant_id: Optional[UUID] = None
    ) -> UserStatisticsDTO:
        """Estatísticas de usuários."""
        stats = await self.user_repo.get_user_statistics(tenant_id)
        
        return UserStatisticsDTO(
            total_users=stats.get("total_users", 0),
            active_users=stats.get("active_users", 0),
            verified_users=stats.get("verified_users", 0),
            users_last_30_days=stats.get("users_last_30_days", 0),
            users_by_tenant=stats.get("users_by_tenant", {}),
            users_by_month=stats.get("users_by_month", {})
        )
    
    async def update_user_password(
        self,
        user_id: UUID,
        new_password: str
    ) -> bool:
        """Atualiza senha do usuário (para uso pelo módulo auth)."""
        user = await self.user_repo.get_by_id(user_id)
        if not user:
            raise ValueError(f"User {user_id} not found")
        
        hashed_password = self._hash_password(new_password)
        
        success = await self.user_repo.update_password_hash(
            user_id,
            hashed_password,
            datetime.now(timezone.utc)
        )
        
        if success:
            logger.info(f"Password updated for user {user_id}")
        
        return success
    
    async def get_user_password_hash(self, user_id: UUID) -> Optional[str]:
        """Busca hash da senha (para uso pelo módulo auth)."""
        return await self.user_repo.get_password_hash(user_id)
    
    def _hash_password(self, password: str) -> str:
        """Gera hash da senha."""
        return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    
    def _to_response_dto(self, user: User) -> UserResponseDTO:
        """Converte entidade para DTO de resposta."""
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
            password_changed_at=user.password_changed_at,
            created_at=user.created_at,
            updated_at=user.updated_at
        )