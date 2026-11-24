# Última revisión antes de auditoría cruzada — 24 nov. 2026

## Alcance y resultado

Esta revisión implementa cambios sobre el código del ZIP recibido (commit base `f221c76`).
No es una certificación de seguridad ni reemplaza el pentest externo. Se añadieron
**8 pruebas** de regresión. Los 314 tests y 39/39 previos son resultados históricos.

> **Actualización (24 nov. 2026, revisión independiente):** las 8 pruebas se ejecutaron contra PostgreSQL 16 y Redis 7
> aislados: **322 passed** (nativo, no en contenedor). La revisión encontró que R-01 dejaba un bloqueo permanente ante
> escrituras parciales y crashes, que `/audit/verify` bloqueaba a los escritores y que el coste por escritura era O(n).
> La remediación, los resultados (**368 passed**) y los riesgos que quedan están en
> [`05-anchor-recovery.md`](05-anchor-recovery.md). Los puntos 3 y 4 de R-01 fueron sustituidos (intent + salud basada
> en estado; verificación con snapshot y lock mínimo).

## R-01 · Anclaje del audit con fallo de disco/commit

**Antes:** el checkpoint de PostgreSQL se confirmaba antes de `fsync` del archivo;
el escritor tragaba excepciones `OSError`; un archivo ausente era una lista válida;
el verificador solo comparaba anclas que encontraba. Un atacante de BD podía borrar
un checkpoint que nunca llegó al volumen externo, y `/audit/verify` podía devolver `valid=true`.

**Ahora:**

1. En la transacción protegida por `pg_advisory_xact_lock`, `_append_anchor()` hace
   append completo + `fsync` **antes** de `db.commit()`.
2. Un `OSError` de disco/permisos hace rollback y se propaga como `AuditWriteError`.
   El contador `anchor_degraded` no se borra después de 60 segundos.
3. El verificador exige **exactamente** una ancla válida por checkpoint, en el mismo
   orden y con la misma firma. La ausencia del archivo o líneas faltantes es inválida
   si existen checkpoints.
4. El escritor verifica cantidad y último checkpoint/ancla antes de cada evento.
   El arranque hace una verificación completa y falla si hay corrupción u orfandad.
   Readiness comprueba cantidad/último anclaje sin escanear cada evento. Los
   verificadores adquieren el advisory lock para evitar falsos huérfanos al leer
   durante el intervalo `fsync → commit`; las verificaciones completas largas
   bloquean temporalmente a nuevos escritores (limitación operativa).

**Intercambio de fallos:** puede ocurrir `fsync OK → commit BD falla`, y el archivo
contendrá una ancla huérfana. Es detectable (fail-closed) y requiere reconciliación
operativa basada en evidencia. El caso contrario, `commit BD OK → ancla no escrita`,
ya no debería ocurrir bajo este orden de operaciones, aunque fallos del sistema de
archivos/hardware pueden desafiar garantías de durabilidad. No se ha construido un
almacén externo WORM ni dos fases transaccionales compartidas.

## R-02 · Configuración segura por defecto

`.env.example` ahora coincide con `compose.yaml` para el laboratorio TLS:
`PUBLIC_BASE_URL=https://localhost`, `COOKIE_SECURE=true` y
`ADMIN_ALLOWED_NETWORKS=172.30.10.1/32`. Se documenta `TLS_SANS`.
No copiar estos valores sin ajustar IP/nombre para un despliegue en otra VM.

## R-03 · Candado JWT en Swagger

Se declara en OpenAPI un esquema `BearerAuth` (`type=http`, `scheme=bearer`) y
se exige en la documentación de los endpoints cuyo registro PEP no es público.
No cambia la autorización real: sigue aplicándola el middleware PEP.
`/auth/login` y `/health/ready` siguen documentados como públicos.

## Pruebas nuevas por ejecutar

- Archivo de ancla borrado con checkpoints existentes → verificación inválida y health 503.
- Última línea externa borrada → verificación inválida.
- Error I/O de append → rollback del checkpoint y estado de error persistente.
- Fallo del commit tras `fsync` → ancla huérfana y negativa de arranque.
- Firma externa con Base64 inválido → reporte inválido, no error 500.
- OpenAPI `BearerAuth` en ruta protegida, ausente en las públicas.
- Cache OpenAPI sin cambiar PEP.
- `.env.example` sin HTTP, cookie insegura ni `/12`.

## Verificación que debe ejecutar Claude / auditor en su entorno

1. `docker compose config --quiet` (con el `compose.local.yaml` **local** si usa
   puertos distintos; no se incluye un override con secretos).
2. `docker compose up -d --build` en una pila de pruebas limpia, **sin `down -v`**
   sobre datos existentes.
3. `docker compose --profile test run --rm tests` contra la BD de pruebas
   aislada creada por `prepare_test_db.py`.
4. `python3 scripts/verify_deployment.py --privileged-checks` y ejercicios HTTPS
   con las imágenes oficiales reales, verificando que no interfieran con otros labs.
5. Reproducir con PoCs las ventanas de caída entre `fsync`, `commit` y reinicio;
   exigir evidencia del verificador (no basta con tests que solo cuentan queries).

## Riesgos restantes (NO declarar “invulnerable”)

- Los últimos `N−1` eventos no firmados siguen sin anclaje; reducir
  `AUDIT_CHECKPOINT_EVERY` disminuye esa ventana, pero incrementa I/O y riesgo de
  anclas huérfanas ante fallos de commit.
- La marca de fallo temporal de ancla vive por worker; usar alertas centralizadas
  si se mantienen múltiples trabajadores. Una inconsistencia persistente sí es
  visible en todos gracias a la comprobación del archivo compartido.
- Root del host controla el volumen y podría obtener la clave privada. Para una
  garantía más fuerte, enviar copias inmutables a un sistema externo (WORM/SIEM).
- No hay recuperación **automática** de anclas huérfanas. Requiere procedimiento
  operativo cuidadoso para preservar la cadena de custodia.
- Revisar con pruebas independientes los tiempos de login/reset, el manejo de
  cabeceras y los límites de cuota bajo carga, además de la configuración TLS real.
