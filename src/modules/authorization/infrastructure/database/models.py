"""
Modelos SQLAlchemy para o módulo de autorização.
"""

from sqlalchemy import (
    Column, String, Text, Boolean, DateTime, 
    Index, UniqueConstraint, JSON
)
from sqlalchemy.dialects.postgresql import UUID
from modules.shared.infrastructure.database.base_model import BaseModel


class CasbinRuleModel(BaseModel):
    """
    Modelo para regras Casbin - gerencia TODOS os papéis e permissões.
    Compatível com casbin-sqlalchemy-adapter.
    """
    
    __tablename__ = "casbin_rules"
    __table_args__ = {"schema": "contas"}
    
    # Tipo de política (p = policy, g = grouping policy, g2 = resource grouping)
    ptype = Column(String(10), nullable=False, index=True)
    
    # Campos de política Casbin (v0-v5)
    v0 = Column(String(255), index=True)  # subject (user:id, role:name)
    v1 = Column(String(255), index=True)  # object/resource (folder:id, api:endpoint, etc)
    v2 = Column(String(255), index=True)  # action (read, write, admin, etc)
    v3 = Column(String(255), index=True)  # tenant_id (domain)
    v4 = Column(String(255), index=True)  # effect (allow, deny)
    v5 = Column(String(255))              # conditions/extra data
    
    # Metadados adicionais para auditoria
    description = Column(Text, nullable=True)  # Descrição da política
    created_by = Column(UUID(as_uuid=True), nullable=True)  # Quem criou
    expires_at = Column(DateTime(timezone=True), nullable=True)  # Expiração opcional
    
    # Status da política
    is_active = Column(Boolean, default=True, nullable=False, index=True)
    
    # Metadados JSON para casos especiais
    metadata = Column(JSON, nullable=False, default={})
    
    __table_args__ = (
        # Índices para performance do Casbin
        Index("idx_casbin_rule", "ptype", "v0", "v1", "v2", "v3"),
        Index("idx_casbin_subject", "ptype", "v0", "v3"),  # policies por subject+tenant
        Index("idx_casbin_object", "ptype", "v1", "v3"),   # policies por object+tenant
        Index("idx_casbin_tenant", "v3"),                  # policies por tenant
        Index("idx_casbin_active", "is_active"),
        Index("idx_casbin_expires", "expires_at"),
        
        # Constraint de unicidade para evitar políticas duplicadas
        UniqueConstraint(
            "ptype", "v0", "v1", "v2", "v3", "v4", "v5", 
            name="uq_casbin_rule"
        ),
        {"schema": "contas"}
    )
    
    def __repr__(self) -> str:
        return f"<CasbinRule(ptype={self.ptype}, v0={self.v0}, v1={self.v1}, v2={self.v2}, v3={self.v3})>"
    
    @property
    def is_policy(self) -> bool:
        """Verifica se é uma política (não grouping)."""
        return self.ptype == "p"
    
    @property
    def is_role_assignment(self) -> bool:
        """Verifica se é uma atribuição de papel."""
        return self.ptype == "g"
    
    @property
    def is_resource_hierarchy(self) -> bool:
        """Verifica se é uma hierarquia de recursos."""
        return self.ptype == "g2"
    
    @property
    def subject(self) -> str:
        """Retorna o subject da política."""
        return self.v0 or ""
    
    @property
    def object(self) -> str:
        """Retorna o object/resource da política."""
        return self.v1 or ""
    
    @property
    def action(self) -> str:
        """Retorna a action da política."""
        return self.v2 or ""
    
    @property
    def tenant_id(self) -> str:
        """Retorna o tenant_id (domain) da política."""
        return self.v3 or ""
    
    @property
    def effect(self) -> str:
        """Retorna o effect da política."""
        return self.v4 or "allow"
    
    @property
    def is_expired(self) -> bool:
        """Verifica se a política está expirada."""
        if not self.expires_at:
            return False
        from datetime import datetime, timezone
        return self.expires_at < datetime.now(timezone.utc)
    
    @property
    def is_valid(self) -> bool:
        """Verifica se a política é válida."""
        return self.is_active and not self.is_expired
    
    def to_casbin_rule(self) -> list:
        """Converte para formato de regra Casbin."""
        rule = [self.ptype]
        for field in [self.v0, self.v1, self.v2, self.v3, self.v4, self.v5]:
            if field is not None:
                rule.append(field)
        return rule
    
    @classmethod
    def from_casbin_rule(cls, rule: list, **kwargs):
        """Cria instância a partir de regra Casbin."""
        if not rule:
            raise ValueError("Rule cannot be empty")
        
        instance = cls(ptype=rule[0], **kwargs)
        
        # Preenche os campos v0-v5 baseado na regra
        for i, value in enumerate(rule[1:7], start=0):
            setattr(instance, f'v{i}', value)
        
        return instance
    
    def matches_pattern(self, ptype: str = None, **field_values) -> bool:
        """Verifica se a regra corresponde a um padrão."""
        if ptype and self.ptype != ptype:
            return False
        
        field_map = {
            'v0': self.v0, 'v1': self.v1, 'v2': self.v2,
            'v3': self.v3, 'v4': self.v4, 'v5': self.v5
        }
        
        for field, expected_value in field_values.items():
            if field in field_map and field_map[field] != expected_value:
                return False
        
        return True


class PolicyAuditLogModel(BaseModel):
    """
    Modelo para auditoria de mudanças em políticas.
    Registro de todas as operações de autorização.
    """
    
    __tablename__ = "policy_audit_logs"
    __table_args__ = {"schema": "contas"}
    
    # Identificação da operação
    operation = Column(String(50), nullable=False, index=True)  # add, remove, update
    policy_type = Column(String(10), nullable=False, index=True)  # p, g, g2
    
    # Dados da política afetada
    subject = Column(String(255), nullable=True, index=True)
    object = Column(String(255), nullable=True, index=True)
    action = Column(String(255), nullable=True)
    tenant_id = Column(String(255), nullable=False, index=True)
    effect = Column(String(10), nullable=True)
    
    # Contexto da operação
    performed_by = Column(UUID(as_uuid=True), nullable=True, index=True)
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(Text, nullable=True)
    
    # Dados antes/depois (para updates)
    old_values = Column(JSON, nullable=True)
    new_values = Column(JSON, nullable=True)
    
    # Resultado da operação
    success = Column(Boolean, nullable=False, index=True)
    error_message = Column(Text, nullable=True)
    
    # Metadados adicionais
    reason = Column(String(255), nullable=True)  # Motivo da mudança
    metadata = Column(JSON, nullable=False, default={})
    
    __table_args__ = (
        Index("idx_audit_operation_date", "operation", "created_at"),
        Index("idx_audit_tenant_date", "tenant_id", "created_at"),
        Index("idx_audit_user_date", "performed_by", "created_at"),
        Index("idx_audit_subject", "subject"),
        Index("idx_audit_success", "success"),
        {"schema": "contas"}
    )
    
    def __repr__(self) -> str:
        return f"<PolicyAuditLog(operation={self.operation}, subject={self.subject}, tenant={self.tenant_id})>"
    
    @property
    def is_policy_change(self) -> bool:
        """Verifica se é uma mudança de política."""
        return self.policy_type == "p"
    
    @property
    def is_role_change(self) -> bool:
        """Verifica se é uma mudança de papel."""
        return self.policy_type == "g"