"""
Use case para operações de autenticação.
"""

import bcrypt
import jwt
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any, List
from uuid import UUID, uuid4

from core.logger import get_logger
from ...domain.entities import UserSession
from ...infrastructure.repositories.session_repository import SessionRepository
from ..dtos.auth_dto import (
    LoginDTO,
    LoginResponseDTO,
    RefreshTokenDTO,
    TokenValidationDTO,
    LogoutDTO,
    UserSessionDTO,
    ChangePasswordDTO,
    ResetPasswordDTO,
    ConfirmPasswordResetDTO
)

logger = get_logger("auth.authentication_use_case")


class AuthenticationUseCase:
    """Use case para operações de autenticação."""
    
    def __init__(
        self,
        session_repository: SessionRepository,
        jwt_secret: str,
        jwt_algorithm: str = "HS256",
        access_token_expire_minutes: int = 60,
        refresh_token_expire_days: int = 30
    ):
        self.session_repo = session_repository
        self.jwt_secret = jwt_secret
        self.jwt_algorithm = jwt_algorithm
        self.access_token_expire = access_token_expire_minutes
        self.refresh_token_expire = refresh_token_expire_days
    
    async def login(
        self,
        dto: LoginDTO,
        user_data: Dict[str, Any],  # Dados do usuário vindos do módulo user
        permissions: Dict[str, Any] = {},  # Permissões vindas do módulo authorization
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> LoginResponseDTO:
        """Realiza login e cria sessão."""
        logger.info(f"Login attempt for user {user_data.get('id')}")
        
        # Valida senha (assumindo que vem hasheada)
        if not self._verify_password(dto.password, user_data.get("hashed_password")):
            raise ValueError("Invalid credentials")
        
        if not user_data.get("is_active", True):
            raise ValueError("User account is disabled")
        
        user_id = user_data["id"]
        tenant_id = dto.tenant_id
        
        # Revoga sessões do mesmo dispositivo se necessário
        if dto.device_id:
            await self._cleanup_device_sessions(user_id, dto.device_id)
        
        # Calcula expiração
        access_expire = datetime.now(timezone.utc) + timedelta(minutes=self.access_token_expire)
        refresh_expire = datetime.now(timezone.utc) + timedelta(days=self.refresh_token_expire)
        
        if dto.remember_me:
            access_expire += timedelta(hours=24)  # Estende para 25 horas se "lembrar"
        
        # Gera tokens
        session_token = self._generate_session_token()
        refresh_token = self._generate_refresh_token() if dto.remember_me else None
        
        access_token = self._create_access_token(
            user_data=user_data,
            tenant_id=tenant_id,
            permissions=permissions,
            expires_delta=timedelta(minutes=self.access_token_expire)
        )
        
        # Cria sessão
        session = UserSession(
            user_id=user_id,
            tenant_id=tenant_id,
            session_token=session_token,
            refresh_token=refresh_token,
            expires_at=access_expire,
            ip_address=ip_address,
            user_agent=user_agent,
            device_id=dto.device_id
        )
        
        await self.session_repo.save(session)
        
        logger.info(f"User {user_id} logged in successfully")
        
        return LoginResponseDTO(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=self.access_token_expire * 60,  # em segundos
            user_id=user_id,
            tenant_id=tenant_id,
            permissions=permissions
        )
    
    async def refresh_token(
        self,
        dto: RefreshTokenDTO,
        user_data: Dict[str, Any],
        permissions: Dict[str, Any] = {}
    ) -> LoginResponseDTO:
        """Renova token usando refresh token."""
        logger.info("Token refresh attempt")
        
        # Busca sessão pelo refresh token
        session = await self.session_repo.get_by_refresh_token(dto.refresh_token)
        if not session or not session.is_valid:
            raise ValueError("Invalid or expired refresh token")
        
        # Gera novo access token
        access_token = self._create_access_token(
            user_data=user_data,
            tenant_id=dto.tenant_id or session.tenant_id,
            permissions=permissions,
            expires_delta=timedelta(minutes=self.access_token_expire)
        )
        
        # Atualiza sessão
        session.updated_at = datetime.now(timezone.utc)
        await self.session_repo.save(session)
        
        logger.info(f"Token refreshed for user {session.user_id}")
        
        return LoginResponseDTO(
            access_token=access_token,
            refresh_token=dto.refresh_token,  # Mantém o mesmo refresh token
            expires_in=self.access_token_expire * 60,
            user_id=session.user_id,
            tenant_id=session.tenant_id,
            permissions=permissions
        )
    
    async def validate_token(self, dto: TokenValidationDTO) -> Dict[str, Any]:
        """Valida token JWT."""
        try:
            payload = jwt.decode(
                dto.token,
                self.jwt_secret,
                algorithms=[self.jwt_algorithm]
            )
            
            # Verifica se a sessão ainda existe e é válida
            session_id = payload.get("session_id")
            if session_id:
                session = await self.session_repo.get_by_id(UUID(session_id))
                if not session or not session.is_valid:
                    raise ValueError("Session is no longer valid")
            
            # Verifica permissões se necessário
            if dto.required_permissions:
                self._check_permissions(payload.get("permissions", {}), dto.required_permissions)
            
            return payload
            
        except jwt.ExpiredSignatureError:
            raise ValueError("Token has expired")
        except jwt.InvalidTokenError:
            raise ValueError("Invalid token")
    
    async def logout(self, dto: LogoutDTO, user_id: UUID) -> bool:
        """Realiza logout."""
        logger.info(f"Logout request for user {user_id}")
        
        if dto.all_devices:
            # Revoga todas as sessões do usuário
            count = await self.session_repo.revoke_user_sessions(user_id)
            logger.info(f"Revoked {count} sessions for user {user_id}")
        else:
            # Revoga apenas a sessão atual
            if dto.session_token:
                session = await self.session_repo.get_by_token(dto.session_token)
                if session:
                    await self.session_repo.revoke_session(session.id, "logout")
                    logger.info(f"Session {session.id} revoked")
        
        return True
    
    async def get_user_sessions(
        self,
        user_id: UUID,
        tenant_id: Optional[UUID] = None,
        active_only: bool = True
    ) -> List[UserSessionDTO]:
        """Lista sessões do usuário."""
        sessions = await self.session_repo.get_active_sessions_by_user(user_id, tenant_id)
        
        return [
            UserSessionDTO(
                id=session.id,
                user_id=session.user_id,
                tenant_id=session.tenant_id,
                device_id=session.device_id,
                ip_address=session.ip_address,
                user_agent=session.user_agent,
                is_active=session.is_active,
                expires_at=session.expires_at,
                created_at=session.created_at,
                last_activity=session.updated_at
            )
            for session in sessions
            if not active_only or session.is_valid
        ]
    
    async def revoke_session(self, session_id: UUID, user_id: UUID, reason: str = "manual") -> bool:
        """Revoga uma sessão específica."""
        session = await self.session_repo.get_by_id(session_id)
        if not session or session.user_id != user_id:
            raise ValueError("Session not found or unauthorized")
        
        await self.session_repo.revoke_session(session_id, reason)
        logger.info(f"Session {session_id} revoked by user {user_id}")
        return True
    
    async def change_password(
        self,
        dto: ChangePasswordDTO,
        user_id: UUID,
        current_hashed_password: str
    ) -> bool:
        """Muda a senha do usuário."""
        logger.info(f"Password change request for user {user_id}")
        
        # Verifica senha atual
        if not self._verify_password(dto.current_password, current_hashed_password):
            raise ValueError("Current password is incorrect")
        
        # Hash da nova senha
        new_hashed_password = self._hash_password(dto.new_password)
        
        # Revoga todas as sessões se solicitado
        if dto.revoke_all_sessions:
            count = await self.session_repo.revoke_user_sessions(user_id)
            logger.info(f"Revoked {count} sessions after password change")
        
        logger.info(f"Password changed for user {user_id}")
        return new_hashed_password
    
    def _verify_password(self, plain_password: str, hashed_password: str) -> bool:
        """Verifica senha."""
        return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))
    
    def _hash_password(self, password: str) -> str:
        """Gera hash da senha."""
        return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    
    def _generate_session_token(self) -> str:
        """Gera token de sessão único."""
        return f"sess_{uuid4().hex}"
    
    def _generate_refresh_token(self) -> str:
        """Gera refresh token único."""
        return f"refresh_{uuid4().hex}"
    
    def _create_access_token(
        self,
        user_data: Dict[str, Any],
        tenant_id: Optional[UUID],
        permissions: Dict[str, Any],
        expires_delta: timedelta
    ) -> str:
        """Cria token JWT."""
        now = datetime.now(timezone.utc)
        expire = now + expires_delta
        
        payload = {
            "sub": str(user_data["id"]),
            "email": user_data.get("email"),
            "name": user_data.get("name"),
            "tenant_id": str(tenant_id) if tenant_id else None,
            "permissions": permissions,
            "iat": now,
            "exp": expire,
            "type": "access"
        }
        
        return jwt.encode(payload, self.jwt_secret, algorithm=self.jwt_algorithm)
    
    async def _cleanup_device_sessions(self, user_id: UUID, device_id: str) -> None:
        """Limpa sessões antigas do mesmo dispositivo."""
        sessions = await self.session_repo.get_active_sessions_by_device(user_id, device_id)
        for session in sessions:
            await self.session_repo.revoke_session(session.id, "new_login_same_device")
    
    def _check_permissions(
        self,
        user_permissions: Dict[str, Any],
        required_permissions: Dict[str, str]
    ) -> None:
        """Verifica se o usuário tem as permissões necessárias."""
        for resource, action in required_permissions.items():
            if resource not in user_permissions:
                raise ValueError(f"Missing permission for resource: {resource}")
            
            if action not in user_permissions[resource]:
                raise ValueError(f"Missing {action} permission for {resource}")
    
    async def cleanup_expired_sessions(self) -> int:
        """Remove sessões expiradas (tarefa de limpeza)."""
        count = await self.session_repo.revoke_expired_sessions()
        logger.info(f"Cleaned up {count} expired sessions")
        return count