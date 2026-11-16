#!/usr/bin/env python3
"""Generate docs/architecture/endpoints.md from the live route table + policy registry,
so endpoint documentation can never drift from what the PEP actually enforces."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.routing import APIRoute  # noqa: E402

from app.main import create_app  # noqa: E402
from app.policies.model import ACTION_RULES, PERMISSIONS, Obligation, Role  # noqa: E402
from app.policies.registry import ENDPOINT_POLICIES  # noqa: E402

SCOPE = {"self": "self", "own": "own", "department": "dept", "any": "any"}
OBL = {Obligation.EXCLUDE_OWN: " ¬own", Obligation.EXCLUDE_SELF: " ¬self"}


def roles_for(action) -> str:
    out = []
    for role in Role:
        g = PERMISSIONS[role].get(action)
        if g:
            out.append(f"{role.value} ({SCOPE[g.scope.value]}{''.join(OBL[o] for o in sorted(g.obligations))})")
    return ", ".join(out) or "—"


def main() -> None:
    app = create_app()
    print("# Endpoints de SecureID Core\n")
    print("> Generado por `scripts/gen_endpoint_docs.py` a partir del registro de políticas del PEP. No editar a mano.\n")
    print("| Método | Ruta | Nombre (registro) | Acción | Roles permitidos (alcance) | Reglas dinámicas | Notas |")
    print("|---|---|---|---|---|---|---|")
    for r in app.routes:
        if not isinstance(r, APIRoute):
            continue
        p = ENDPOINT_POLICIES[r.name]
        methods = ",".join(sorted(r.methods - {"HEAD"}))
        if p.public:
            print(f"| {methods} | `{r.path}` | `{r.name}` | — | **PÚBLICO** | {'rate limit: ' + p.rate_limit if p.rate_limit else '—'} | {p.note} |")
        else:
            rules = ", ".join(x.value for x in ACTION_RULES.get(p.action, ())) or "—"
            print(f"| {methods} | `{r.path}` | `{r.name}` | `{p.action.value}` | {roles_for(p.action)} | {rules} | {r.summary or ''} |")
    print("\nCualquier ruta no listada aquí es rechazada por el PEP (deny-by-default) y la aplicación no arranca si existe una ruta sin política.")


if __name__ == "__main__":
    main()
