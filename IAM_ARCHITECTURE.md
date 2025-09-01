# Arquitetura IAM Reorganizada

## Visão Geral

O sistema IAM foi reorganizado em módulos especializados seguindo os princípios de **Separação de Responsabilidades** e **Clean Architecture**. Cada módulo tem uma responsabilidade específica e pode ser desenvolvido/mantido independentemente.

## Estrutura de Módulos

```
src/modules/
├── auth/                    # 🔐 Authentication & Sessions
│   ├── domain/
│   │   └── entities.py     # UserSession
│   ├── application/
│   │   ├── use_cases/      # AuthenticationUseCase
│   │   └── dtos/           # LoginDTO, AuthResponseDTO, etc.
│   └── infrastructure/
│       └── repositories/   # SessionRepository
│
├── user/                    # 👤 User Identity Management  
│   ├── domain/
│   │   └── entities.py     # User
│   ├── application/
│   │   ├── use_cases/      # UserManagementUseCase
│   │   └── dtos/           # UserDTO, UserCreateDTO, etc.
│   └── infrastructure/
│       └── repositories/   # UserRepository
│
├── organization/            # 🏢 Multi-tenant Management
│   ├── domain/
│   │   └── entities.py     # Tenant, UserTenant, Department
│   ├── application/
│   │   ├── use_cases/      # OrganizationManagementUseCase
│   │   └── dtos/           # TenantDTO, OrganizationDTO, etc.
│   └── infrastructure/
│       └── repositories/   # TenantRepository, UserTenantRepository
│
├── authorization/           # 🛡️ Access Control
│   ├── domain/
│   │   └── services/       # CasbinService
│   ├── application/
│   │   ├── use_cases/      # AuthorizationUseCase  
│   │   └── dtos/           # PermissionDTO, RoleDTO, etc.
│   └── infrastructure/
│       ├── casbin/         # Casbin config & models
│       └── repositories/   # CasbinRepository
│
├── iam/                     # 🎭 IAM Orchestration
│   ├── application/
│   │   ├── facades/        # IAMFacade (high-level operations)
│   │   └── services/       # IntegrationService
│   └── presentation/
│       └── controllers/    # Unified IAM endpoints
│
└── shared/                  # 📦 Shared Components
    └── infrastructure/
        └── database/       # BaseModel, database config
```

## Responsabilidades por Módulo

### 🔐 Auth Module
- **Responsabilidade**: Autenticação de usuários e gerenciamento de sessões
- **Funcionalidades**:
  - Login/Logout
  - Validação de tokens JWT
  - Gerenciamento de sessões
  - Refresh tokens
  - Device tracking
  - Password validation

### 👤 User Module  
- **Responsabilidade**: Gestão de identidades de usuários
- **Funcionalidades**:
  - CRUD de usuários
  - Perfil de usuário
  - Verificação de usuários
  - Busca e filtros
  - Estatísticas de usuários
  - Password management

### 🏢 Organization Module
- **Responsabilidade**: Gestão organizacional e multi-tenancy
- **Funcionalidades**:
  - Tenant management
  - User-Tenant relationships
  - Departamentos
  - Hierarquia organizacional
  - Convites e onboarding
  - Estatísticas organizacionais

### 🛡️ Authorization Module
- **Responsabilidade**: Controle de acesso e permissões
- **Funcionalidades**:
  - Role management
  - Permission checking
  - Resource access control
  - Folder hierarchies
  - Casbin policy management
  - Audit trails

### 🎭 IAM Module
- **Responsabilidade**: Orquestração e integração entre módulos
- **Funcionalidades**:
  - Operações complexas cross-module
  - Facade pattern para APIs simplificadas
  - Event handling e integration
  - Consistency checks
  - Health monitoring

## Fluxos Principais

### 1. User Onboarding Completo
```
IAMFacade.onboard_user_to_tenant()
├── UserModule.create_user()
├── OrganizationModule.add_user_to_tenant()
├── AuthorizationModule.assign_role()
└── IntegrationService.handle_user_created()
```

### 2. Autenticação com Permissões
```
IAMFacade.authenticate_and_authorize()
├── UserModule.get_user_by_email()
├── UserModule.get_password_hash()
├── AuthorizationModule.get_user_permissions()
├── AuthModule.login()
└── UserModule.update_last_login()
```

### 3. Setup de Tenant
```
IAMFacade.setup_new_tenant_with_owner()
├── UserModule.create_user()
├── OrganizationModule.create_tenant()
├── AuthorizationModule.setup_default_roles()
├── AuthorizationModule.assign_role()
└── OrganizationModule.add_user_to_tenant()
```

## Vantagens da Nova Arquitetura

### 1. **Separação Clara de Responsabilidades**
- Cada módulo tem uma única responsabilidade bem definida
- Reduz acoplamento entre funcionalidades
- Facilita manutenção e evolução

### 2. **Escalabilidade**
- Módulos podem ser desenvolvidos por equipes diferentes
- Podem ter infraestrutura independente
- Deploy independente (microservices ready)

### 3. **Testabilidade**
- Testes unitários mais focados
- Mocks mais simples
- Isolamento de bugs

### 4. **Reutilização**
- Módulos podem ser reutilizados em outros sistemas
- APIs bem definidas
- Contratos claros entre módulos

### 5. **Compliance & Auditoria**
- Separação clara facilita auditoria de segurança
- Módulo de autorização isolado
- Logs de auditoria específicos por domínio

## Dependências Entre Módulos

```
iam (facade)
├── depends on: auth, user, organization, authorization
│
auth
├── depends on: shared
│
user  
├── depends on: shared
│
organization
├── depends on: shared
│
authorization
├── depends on: shared
```

## Modelos de Banco de Dados

### Schema: `contas`
- **users** - Dados básicos dos usuários
- **tenants** - Organizações/empresas  
- **user_tenants** - Relacionamento usuário-tenant
- **user_sessions** - Sessões de usuário
- **casbin_rules** - Todas as políticas de acesso
- **departments** - Departamentos organizacionais (opcional)

## Configuração e Deploy

### Desenvolvimento
```bash
# Cada módulo pode ser desenvolvido independentemente
cd src/modules/auth && python -m pytest
cd src/modules/user && python -m pytest
cd src/modules/organization && python -m pytest
cd src/modules/authorization && python -m pytest
cd src/modules/iam && python -m pytest
```

### Produção
- Todos os módulos podem rodar no mesmo processo
- Ou serem separados em microservices
- Load balancer pode rotear por funcionalidade
- Cache compartilhado entre módulos

## Próximos Passos

1. **Implementar repositórios concretos** para cada módulo
2. **Configurar Casbin** com adapter SQLAlchemy
3. **Criar controllers** para APIs REST
4. **Implementar testes** para cada módulo
5. **Configurar CI/CD** por módulo
6. **Documentar APIs** com OpenAPI/Swagger
7. **Implementar cache** Redis compartilhado
8. **Configurar monitoring** e observabilidade