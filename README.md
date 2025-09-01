# IAM Service - Identity and Access Management

Sistema completo de gerenciamento de identidade e acesso multi-tenant usando Casbin para autorização.

## 🏗️ Arquitetura Simplificada

### Estrutura do Projeto
```
src/
├── core/                       # Configurações centrais
│   ├── config.py              # Settings da aplicação
│   ├── database.py            # Configuração do banco
│   └── logger.py              # Configuração de logs
├── modules/
│   └── iam/
│       ├── domain/            # Camada de domínio
│       │   ├── entities.py   # User, Tenant, UserTenant
│       │   └── services/
│       │       └── casbin_service.py  # Serviço central de autorização
│       ├── application/       # Casos de uso
│       │   ├── use_cases/
│       │   │   ├── authorization_use_case.py
│       │   │   ├── user_management_use_case.py
│       │   │   └── tenant_management_use_case.py
│       │   └── dtos/         # Data Transfer Objects
│       ├── infrastructure/    # Implementação
│       │   ├── casbin/       # Configuração Casbin
│       │   ├── database/     # Modelos SQLAlchemy
│       │   └── repositories/ # Repositórios
│       └── presentation/      # API
│           ├── controller/   # Rotas
│           └── router.py     # Configuração de rotas
├── migrations/                # Scripts SQL
├── tests/                     # Testes
└── main.py                   # Entry point
```

### Tabelas do Banco

Apenas **5 tabelas essenciais**:

1. **tenants** - Organizações/Empresas
2. **users** - Usuários do sistema
3. **user_tenants** - Relação usuário-tenant
4. **user_sessions** - Sessões ativas
5. **casbin_rules** - TODAS as permissões e papéis

### O que foi Eliminado

❌ **Removido completamente:**
- RoleModel, PermissionModel, ProfileModel
- UserRoleAssignment, RolePermissionAssignment
- UserOrganization, UserPermission
- Todas as tabelas de relacionamento complexas

✅ **Substituído por Casbin:**
- Papéis são strings em políticas Casbin
- Permissões são regras Casbin
- Hierarquias são grouping policies

## 🚀 Quick Start

### 1. Requisitos
- Python 3.11+
- PostgreSQL 15+
- Redis (opcional, para cache)

### 2. Instalação

```bash
# Clone o repositório
git clone https://github.com/your/iam-service.git
cd iam-service

# Crie ambiente virtual
python -m venv venv
source venv/bin/activate  # Linux/Mac
# ou
venv\Scripts\activate  # Windows

# Instale dependências
pip install -r requirements.txt
```

### 3. Configuração

Crie um arquivo `.env`:
```env
DATABASE_URL=postgresql://iam_user:iam_password@localhost:5432/iam_db
JWT_SECRET_KEY=your-secret-key-change-in-production
REDIS_URL=redis://localhost:6379/0
DEBUG=false
```

### 4. Banco de Dados

```bash
# Execute as migrations
psql -U postgres -c "CREATE DATABASE iam_db;"
psql -U postgres -d iam_db -f migrations/001_create_base_schema.sql
psql -U postgres -d iam_db -f migrations/002_seed_initial_data.sql

# Ou use Docker
docker-compose up -d postgres
docker exec -i iam_postgres psql -U iam_user -d iam_db < migrations/001_create_base_schema.sql
```

### 5. Executar

```bash
# Desenvolvimento
python src/main.py

# Ou com Docker
docker-compose up
```

A aplicação estará disponível em http://localhost:8000

## 📡 API

### Autenticação

```bash
# Login
curl -X POST http://localhost:8000/api/v1/auth/login \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "username=admin@system.local&password=admin123"

# Resposta
{
  "access_token": "eyJ...",
  "token_type": "bearer",
  "expires_in": 86400
}
```

### Criar Tenant

```bash
curl -X POST http://localhost:8000/api/v1/tenants \
  -H "Authorization: Bearer TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Acme Corp",
    "slug": "acme",
    "plan_type": "premium"
  }'
```

### Criar Usuário

```bash
curl -X POST http://localhost:8000/api/v1/users?tenant_id=TENANT_ID \
  -H "Authorization: Bearer TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "user@acme.com",
    "name": "John Doe",
    "password": "secure123"
  }'
```

### Atribuir Papel

```bash
curl -X POST http://localhost:8000/api/v1/authorization/roles/admin/assign \
  -H "Authorization: Bearer TOKEN" \
  -d "user_id=USER_ID&tenant_id=TENANT_ID"
```

### Verificar Permissão

```bash
curl -X POST http://localhost:8000/api/v1/authorization/check \
  -H "Authorization: Bearer TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "user_id": "USER_ID",
    "resource": "folder:123",
    "action": "read",
    "tenant_id": "TENANT_ID"
  }'
```

## 🔐 Sistema de Permissões Casbin

### Estrutura de Políticas

```ini
# Política básica
p, subject, object, action, tenant, effect

# Exemplos:
p, user:123, folder:456, read, tenant:789, allow
p, role:admin, *, *, tenant:789, allow

# Atribuição de papel
g, user:123, role:admin, tenant:789

# Hierarquia de recursos
g2, folder:child, folder:parent, tenant:789
```

### Papéis Padrão

- **super_admin** - Acesso total ao sistema
- **admin** - Gerenciamento de usuários e configurações
- **editor** - Criação e edição de conteúdo
- **viewer** - Apenas visualização

## 🧪 Testes

```bash
# Executar todos os testes
pytest

# Com coverage
pytest --cov=modules tests/

# Testes específicos
pytest tests/test_casbin_service.py -v
```

## 📊 Migração de Dados Existentes

Se você tem um sistema antigo:

```bash
# 1. Faça backup
pg_dump old_database > backup.sql

# 2. Execute migration SQL
psql -d iam_db -f migrations/003_migrate_old_data.sql

# 3. Execute script Python para dados complexos
python scripts/migrate_data.py
```

## 🔧 Configurações Avançadas

### Cache Redis

```python
# Em config.py
REDIS_URL = "redis://localhost:6379/0"
CACHE_TTL = 300  # 5 minutos
```

### Rate Limiting

```python
RATE_LIMIT_ENABLED = True
RATE_LIMIT_REQUESTS_PER_MINUTE = 60
```

### Multi-tenancy por Subdomínio

```nginx
# nginx.conf
server {
    server_name ~^(?<tenant>.+)\.example\.com$;
    
    location / {
        proxy_set_header X-Tenant-ID $tenant;
        proxy_pass http://localhost:8000;
    }
}
```

## 🐳 Docker

### Build
```bash
docker build -t iam-service .
```

### Run com Docker Compose
```bash
docker-compose up -d
```

### Escalar
```bash
docker-compose up -d --scale app=3
```

## 📈 Monitoramento

### Health Check
```bash
curl http://localhost:8000/api/v1/health
```

### Métricas (Prometheus)
```bash
curl http://localhost:8000/metrics
```

### Logs
```bash
# Docker
docker logs iam_app -f

# Local
tail -f logs/app.log
```

## 🤝 Contribuindo

1. Fork o projeto
2. Crie sua feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit suas mudanças (`git commit -m 'Add some AmazingFeature'`)
4. Push para a branch (`git push origin feature/AmazingFeature`)
5. Abra um Pull Request

## 📝 Licença

Este projeto está sob a licença MIT. Veja o arquivo [LICENSE](LICENSE) para mais detalhes.

## 🆘 Suporte

- Documentação: [docs/](docs/)
- Issues: [GitHub Issues](https://github.com/your/iam-service/issues)
- Email: support@example.com

## 🔮 Roadmap

- [ ] Interface web de administração
- [ ] Suporte a OAuth2/OIDC
- [ ] Integração com Active Directory
- [ ] Audit log detalhado
- [ ] Backup automático de políticas
- [ ] Dashboard de métricas
- [ ] SDK para Python/JS/Go

---

**Desenvolvido com ❤️ usando FastAPI, SQLAlchemy e Casbin**