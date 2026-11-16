# SEC-01 / SEC-05 — TLS, proxy inverso y aislamiento de red

## Topología

```mermaid
flowchart LR
    LAN(["Equipos de la LAN<br/>(auditores)"]) -- "443 TLS / 80→301" --> PX
    VM(["La propia VM<br/>(origen visto: 172.30.10.1)"]) -- 443 --> PX
    subgraph frontend["frontend 172.30.10.0/24"]
        PX["proxy nginx<br/>172.30.20.10 en edge"]
    end
    subgraph edge["edge 172.30.20.0/24 · internal"]
        APP["app :8000<br/>sin puertos publicados"]
    end
    subgraph backend["backend 172.30.30.0/24 · internal"]
        DB[(PostgreSQL)]
        R[(Redis)]
        MP[Mailpit]
    end
    PX --> APP --> DB & R & MP
    MP -. "UI 127.0.0.1:8025 (red mailui)" .- VM
```

| Control | Implementación | Verificado con |
|---|---|---|
| Solo el proxy publica puertos | `compose.yaml` (app sin `ports`) | `verify_deployment.py`: db/redis/app sin publicaciones |
| db, redis y app inaccesibles desde fuera | redes `edge` y `backend` con `internal: true` | Contenedor ajeno y host LAN emulado: todos `inaccesible` |
| IP de cliente fiable | nginx **sobrescribe** `X-Forwarded-For` con `$remote_addr`; la app solo lo acepta del proxy (`TRUSTED_PROXIES=172.30.20.10/32`); uvicorn con `--no-proxy-headers` | XFF, X-Real-IP, Forwarded, True-Client-IP falsificados → 403 |
| Allowlist de gestión estricta | Por defecto solo la VM (`172.30.10.1/32`); la app rechaza redes > /24 al arrancar | LAN 10.99.0.2 → 403; con `ADMIN_ALLOWED_NETWORKS=…,10.99.0.2/32` → 200 |

## Configuración de la red de gestión
```bash
# .env — añada la IP (o una /24 dedicada) de la estación del administrador/auditor del equipo
ADMIN_ALLOWED_NETWORKS=172.30.10.1/32,192.168.50.23/32
```
Para la máxima estrictez (ver RR-07), quite `172.30.10.1/32` y deje solo la estación de gestión.

## Certificado del laboratorio

`init` genera en el primer arranque:
- una CA propia ECDSA P-384, 2 años. Su clave privada queda en `secrets-admin`, que el proxy nunca monta;
- un certificado de servidor P-256, 397 días, con los SANs de `TLS_SANS`.

**Antes del primer `up`**, incluya la IP de la VM:
```bash
echo 'TLS_SANS=localhost,secureid.lab,127.0.0.1,192.168.56.10' >> .env
echo 'PUBLIC_BASE_URL=https://192.168.56.10' >> .env     # origen confiable para CSRF + enlaces de reset
docker compose up -d --build
```
Para cambiar los SANs después (la CA se conserva):
```bash
docker compose run --rm --no-deps --entrypoint sh -u 0 init -c 'rm /run/secureid-tls/tls.crt /run/secureid-tls/tls.key'
docker compose up -d --force-recreate init proxy
```

### Confiar en la CA (procedimiento documentado)
```bash
# 1) Exportar el certificado de la CA (público)
docker compose exec proxy cat /etc/nginx/tls/ca.crt > secureid-lab-ca.crt
openssl x509 -in secureid-lab-ca.crt -noout -subject -fingerprint -sha256   # compare la huella por un canal aparte

# 2a) Linux (curl, Python, navegadores que usan el almacén del sistema)
sudo cp secureid-lab-ca.crt /usr/local/share/ca-certificates/secureid-lab-ca.crt && sudo update-ca-certificates
# 2b) Windows: certutil -addstore -f Root secureid-lab-ca.crt   (o certmgr.msc → Entidades de certificación raíz de confianza)
# 2c) Burp Suite: Burp no valida por defecto el certificado del servidor destino, así que no hace falta importar esta CA
#     en Burp; el navegador que pasa por Burp debe confiar en la CA *de Burp* (flujo estándar de Burp).
# 2d) Uso puntual sin instalar: curl --cacert secureid-lab-ca.crt https://<ip-vm>/health/ready
```
Para retirar la confianza al terminar el laboratorio: `sudo rm /usr/local/share/ca-certificates/secureid-lab-ca.crt && sudo update-ca-certificates --fresh`.

## Modo HTTP aislado (solo desarrollo)
`docker compose -f compose.yaml -f compose.http-dev.yaml up -d` publica la app en `127.0.0.1:8000` sin TLS
(cookie sin `Secure`). No es alcanzable desde la LAN. No usar en la auditoría ni en la demo.
