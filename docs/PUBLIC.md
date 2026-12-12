# Q-MONITOR-314 v0.5.2 — Portal público

## Activación local, sin red y sin login

Desde la raíz del proyecto, detener Flask y el scheduler durante la instalación. La actualización no importa datos ni publica automáticamente. El CSV del operador no se sobrescribe.

1. `.venv/bin/python -m qmonitor.publication preview --csv examples/institutions.csv`
2. Revisar los conteos y confirmar que están autorizados para publicación agregada (no constituye dictamen legal). Copiar el campo `source_sha256` de la salida anterior.
3. `.venv/bin/python -m qmonitor.publication publish --csv examples/institutions.csv --expect-sha256 HASH_REVISADO --approve-coverage`
4. `bash scripts/start.sh public` y abrir http://127.0.0.1:55554/.

La publicación usa el importador existente en SQLite temporal en memoria. No lee ni modifica la base research. El resultado es `instance/public/catalogue.json`, sustituido atómicamente al publicar de nuevo. No se copian IDs, nombres, dominios, URLs, evidencias, resultados individuales ni datos de proveedor. Se publican conteos por país/sector y región, total de dominios únicos global, fecha y hashes. El conteo de cobertura no equivale a adopción. El SHA-256 de la publicación detecta inconsistencias accidentales; no proporciona autenticidad frente a un atacante con capacidad de escritura. Este archivo no está firmado por ML-DSA. El módulo de firma existente en RESEARCH no se modifica. No se incluyen todavía mecanismos de publicación de métricas de evidencia ni paquetes firmados públicos.

## Administración / investigación

`QMONITOR_PORT=55555 bash scripts/start.sh research` inicia el entorno de administración local separado. Crear administrador si aún no existe con `bash scripts/create_admin.sh`. Importar el CSV mediante Institutional registry > Validar sin guardar > revisar dominios compartidos > Importar. La importación conserva registros y evidencias anteriores; no es reemplazo automático del universo. La publicación del CSV es independiente de esta importación; sincronizar expresamente ambos catálogos cuando se cambien. No se activa ninguna fuente, scheduler ni agente en modo PUBLIC.

## Aislamiento de despliegue

El modo public registra exclusivamente rutas de lectura para cobertura, mapa, metodología, página informativa de atestación y `/data.json`. Los alias `/intelligence` y `/geography` reutilizan por ahora el overview de cobertura. No ofrece login, cookies de sesión, ni endpoints de escritura, administración, exportaciones privadas o fichas individuales. Los assets públicos se limitan a CSS y JS aprobados. Si el JSON falta o falla validación, no hay fallback a RESEARCH o DEMO; la API devuelve 503.

`start.sh` usa el servidor de desarrollo Flask ligado a loopback, NO apto para Internet. No publicar ese servidor directamente. Antes del despliegue, configurar un WSGI de producción, TLS, reverse proxy, límites de peticiones y registros, ejecutar pruebas de seguridad y realizar revisión jurídica/editorial. Usar cuentas Linux separadas y permisos: el proceso PUBLIC debe tener lectura únicamente del código/asset público y del JSON agregado, no de la instancia RESEARCH, descargas, backups, CSV o claves. Copiar el JSON aprobado a un directorio de publicación dedicado con permisos de lectura para la cuenta pública y de escritura solo para el publicador; definir `QMONITOR_PUBLIC_FILE` con esa ruta absoluta. Evitar publicar otros directorios del proyecto por el servidor web. Fijar `QMONITOR_MODE=public` al iniciar WSGI; no exponer RESEARCH ni DEMO a Internet. Esta versión no instala ni configura DNS, certificados, WSGI ni proxy. Las pruebas de aceptación no sustituyen una auditoría de seguridad.
