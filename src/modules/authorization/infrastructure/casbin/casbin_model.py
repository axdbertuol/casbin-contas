"""
Modelo Casbin para sistema multi-tenant.
"""

CASBIN_MODEL = """
[request_definition]
r = sub, obj, act, tenant

[policy_definition]
p = sub, obj, act, tenant, eft

[role_definition]
g = _, _, _
g2 = _, _, _

[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))

[matchers]
m = (g(r.sub, p.sub, r.tenant) || r.sub == p.sub) && \
    (g2(r.obj, p.obj, r.tenant) || keyMatch2(r.obj, p.obj)) && \
    (r.act == p.act || p.act == "*") && \
    r.tenant == p.tenant
"""


def get_casbin_model_content() -> str:
    """Retorna conteúdo do modelo Casbin."""
    return CASBIN_MODEL


def save_casbin_model_to_file(file_path: str) -> None:
    """Salva modelo Casbin em arquivo."""
    with open(file_path, 'w') as f:
        f.write(CASBIN_MODEL)