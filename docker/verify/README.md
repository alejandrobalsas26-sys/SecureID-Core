# Arnés de verificación offline (NO forma parte del despliegue)

Se usó para validar `compose.yaml` **sin modificarlo** en un entorno sin acceso a Docker Hub.
Construye imágenes locales con las mismas etiquetas que las públicas (`python:3.13-slim`, `postgres:16-alpine`,
`redis:7-alpine`, `nginx:1.27-alpine`, `axllent/mailpit:v1.21`) a partir del userland del host:

```bash
tar -C / -cf - bin sbin lib lib64 usr etc | docker import - secureid-verify/hostroot:latest
for t in python postgres redis nginx mailsink; do docker build --target $t -t verify-$t -f Dockerfile.base .; done
docker tag verify-python python:3.13-slim   # … y el resto de etiquetas
```

Qué valida fielmente: construcción de la imagen de la app con el `Dockerfile` real, `init` (secretos, PKI,
permisos), orden de arranque y healthchecks, migraciones, redes (`internal`, subredes fijas, puertos
publicados), TLS/HSTS/redirección en nginx, propagación de IP por el proxy, ABAC-02, aislamiento L3/L4,
usuarios y capacidades efectivas de la app.

Qué NO valida: el comportamiento exacto de los entrypoints oficiales de PostgreSQL/Redis/nginx/Mailpit
(se emulan con `pg-entrypoint.sh` / `redis-entrypoint.sh` respetando UID 70/999), nginx 1.27 (aquí 1.24) y
Mailpit (sustituido por un contenedor inerte: el correo de reset no se entrega). En la VM con acceso a
Docker Hub se usan las imágenes oficiales y debe repetirse `scripts/verify_deployment.py`.
