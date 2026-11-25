# Runbook operativo derivado de la auditoría final en VM (2026-11-25)

Cubre los huecos operativos F-02 y F-03 del informe `SecureID-Final-VM-Audit`. Esta página es
documentación: **no** añade herramientas nuevas. Lo que sigue sin herramienta aparece como pendiente.

## 1. El ancla externa es un dato que hay que respaldar (F-03)

Si se pierde el volumen `audit-anchor` mientras la BD conserva checkpoints, la API se niega a arrancar
(`ancla externa incompleta: 0 entradas para N checkpoints`). Es el comportamiento correcto
(fail-closed), pero no hay forma de volver a servir sin el archivo.

**Respaldo** (el archivo es pequeño, unos 400 B por checkpoint). Hay que hacerlo después de cada
ventana de cambios y guardarlo **fuera** del host que ejecuta la BD:

```bash
docker run --rm -v <proyecto>_audit-anchor:/a:ro -v "$PWD":/out alpine \
  sh -c 'cp /a/audit-anchors.jsonl /out/anchor-$(date -u +%Y%m%dT%H%M%SZ).jsonl'
sha256sum anchor-*.jsonl >> anchor-backups.sha256
```

**Restauración** (con la API detenida):

1. Copiar el respaldo más reciente al volumen como `audit-anchors.jsonl`, con uid y gid 10001 y modo 0640.
2. Ejecutar `docker compose --profile maintenance run --rm maintenance status`.
3. Si el respaldo es **más antiguo** que la BD, el diagnóstico mostrará checkpoints sin ancla. **No**
   existe herramienta para volver a anclarlos. Re-anclar a partir de la propia BD destruiría la propiedad
   que el ancla protege (independencia frente al superusuario de BD). Es una decisión de gobierno, no un
   comando: documente el incidente, preserve la BD y escale.

**Pendiente (código):** replicar cada línea del ancla a un destino de solo-anexado fuera del host
(syslog remoto o almacenamiento WORM). Así la pérdida del volumen deja de ser irrecuperable.

## 2. Perfil hardened: primer administrador (F-02)

El upgrade a `DEPLOYMENT_PROFILE=hardened` desactiva **todas** las cuentas `@secureid.lab`, incluido el
administrador demo. También borra `demo_credentials.txt`. Resultado medido: 0 administradores activos.

- No existe un comando para crear el primer administrador real. **Pendiente**: un subcomando de
  `maintenance` que cree un admin con MFA obligatorio, exija `--operator/--ticket` y emita un evento de
  auditoría.
- Volver a `lab` sobre los mismos volúmenes **no** reactiva las cuentas demo (`seed` ve que ya existe un
  administrador y no cambia nada). Para una demo académica hay que usar un proyecto o volúmenes nuevos.

## 3. Reinicios en hardened (F-01, corregido en este parche)

Antes del parche, cualquier persona podía registrar `x@secureid.lab` sin autenticarse, y el propio smoke
test lo hacía. Con eso, el siguiente reinicio del contenedor `app` fallaba (guard SEC-08) hasta volver a
ejecutar `migrate`. Ahora el dominio queda reservado en el registro, con la misma respuesta uniforme 202.
Para recuperar un despliegue sin parche:

```bash
DEPLOYMENT_PROFILE=hardened ENABLE_DOCS=false docker compose up -d   # migrate desactiva el dominio reservado
```
