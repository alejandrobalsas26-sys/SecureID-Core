# Fase 4 — Flujo de remediación

**Estado:** proceso preparado. No hay correcciones registradas porque aún no se recibió el informe del equipo auditor.
No se inventan commits ni hashes: la tabla §5 se llena con `git log` real.

## 1. Flujo por hallazgo

```mermaid
flowchart LR
    A["Hallazgo VULN-XX-NN<br/>(informe recibido)"] --> B["Reproducir localmente<br/>con la request de Burp"]
    B -->|no reproduce| N["Responder al auditor con evidencia<br/>(request-id, logs, test)"]
    B -->|reproduce| C["Test de regresión que FALLA<br/>tests/security/test_regression_vuln_xx_nn.py"]
    C --> D["Análisis de causa raíz<br/>(PEP? PDP? predicado SQL? config?)"]
    D --> E["Fix a nivel de código<br/>(nunca deshabilitar el endpoint)"]
    E --> F["Test de regresión PASA +<br/>suite completa verde"]
    F --> G["Commit con plantilla §3"]
    G --> H["Re-ejecutar la request de Burp<br/>contra el despliegue → bloqueada"]
    H --> I["Actualizar informe: Corregido + Verificado"]
```

## 2. Pasos operativos

```bash
git switch -c fix/VULN-XX-NN-descripcion-corta

# 1) Escribir el test de regresión primero (debe fallar)
./scripts/dev_stack.sh test tests/security/test_regression_vuln_xx_nn.py   # → FAILED (reproduce)

# 2) Corregir el código
# 3) Verificar
./scripts/dev_stack.sh test                                                   # → todo verde
docker compose up -d --build && python3 scripts/smoke_test.py --base-url http://127.0.0.1:8000

# 4) Commit y merge
git commit -m "fix(VULN-XX-NN): <qué se corrigió>"   # plantilla §3
git switch main && git merge --no-ff fix/VULN-XX-NN-descripcion-corta
git log -1 --format='%H %s'                         # ← hash real para el informe
```

## 3. Plantilla de mensaje de commit

```
fix(VULN-XX-NN): <resumen imperativo, ≤ 72 caracteres>

Hallazgo: <título del informe> (CVSS 3.1 x.x, <vector>)
Causa raíz: <componente y razón exacta>
Corrección: <qué cambió en el código y por qué cierra el vector>
Regresión: tests/security/test_regression_vuln_xx_nn.py::<test>
Verificación: request de Burp <ID caso> → <código HTTP esperado> tras el fix
Funcionalidad preservada: <qué flujo legítimo sigue funcionando y qué test lo cubre>
```

## 4. Criterios de aceptación de un fix
- [ ] Existe un test que fallaba antes del cambio y pasa después.
- [ ] La suite completa (`unit`, `integration`, `security`) pasa.
- [ ] La petición original de Burp ya no explota el fallo en el despliegue con Docker Compose.
- [ ] El flujo legítimo del endpoint sigue funcionando (test positivo).
- [ ] El endpoint sigue habilitado (deshabilitarlo no se acepta como remediación).
- [ ] Si cambia la política: actualizados `app/policies/model.py`, `access-control-model.md` y regenerado `endpoints.md`.
- [ ] El evento queda auditado si el intento vuelve a ocurrir.

## 5. Registro de remediaciones
| Hallazgo | CVSS | Causa raíz | Archivo(s) | Commit (hash real) | Test de regresión | Verificado en despliegue |
|---|---|---|---|---|---|---|
| *(vacío hasta recibir el informe)* | | | | | | |

## 6. Mapa rápido "síntoma → dónde corregir"
| Síntoma | Lugar probable |
|---|---|
| Endpoint accesible sin la política correcta | `app/policies/registry.py` (acción equivocada) o `app/policies/model.py` (permiso) |
| Un rol ve filas que no debe | `app/services/scoping.py` / predicado en el servicio |
| Bypass de IP | `app/core/network.py`, `TRUSTED_PROXIES`, flags de uvicorn (`--no-proxy-headers`) |
| Bypass de horario | `app/policies/pdp.py::within_working_hours`, `ABAC_*` |
| Token aceptado indebidamente | `app/auth/tokens.py::decode_token`, `app/middleware/pep.py` |
| Fallo en reset/refresh | `app/services/auth_service.py` |
