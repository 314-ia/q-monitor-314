# Q-MONITOR-314 v0.4.0 — Real Data & Longitudinal Monitoring

## Alcance
Actualización incremental sobre v0.3.0. El DEMO permanece aislado y de solo lectura. No se agregan conexiones de red, descubrimiento de dominios, pruebas TLS ni escaneo. El collector CT manual de v0.2.0 sigue condicionado a la política de fuentes y **no** forma parte de la cola ni del scheduler. El motor no obtiene datasets comerciales automáticamente; exige artefactos existentes, lícitos y con autorización de uso y publicación agregada. Sin dichos datos no se puede medir negociación PQC real. La aprobación local no acredita legalidad.

## Catálogo
`examples/institutions.csv` conserva su cabecera. En Institutional registry se puede validar sin guardar: analiza el formato en una copia SQLite, identifica dominios exactos compartidos entre IDs activos y ausencia de referencia oficial. La importación requiere confirmación explícita para dominios compartidos. No verifica identidad ni titularidad en Internet. Revisar manualmente y no confundir dominios compartidos con entidades independientes. No es censo. La importación registra hash y advertencias; no se eliminan instituciones ausentes del CSV.

## Cola local
Arrancar `bash scripts/start.sh research` (crear admin solo si no existe). En Monitoring center cargar un archivo local de una fuente aprobada; formatos en ACQUISITION.md / SCIENCE.md. Las fuentes iniciales permanecen bloqueadas; `instance/sources.json` debe contener aprobación real por jurisdicción, licencia, vencimiento y derechos agregados. No rellenar referencias ficticias. Los artefactos se retienen en SQLite (4 MB por archivo, 200 trabajos pendientes, 256 MB total); no incluir datos personales ni secretos. La cola acepta `tls_dataset`, `document_file`, `ct_file`, `provider_file`. No acepta URLs para descargar contenido. Referencia y fecha obligatorias solo para `ct_file`.

CLI desde raíz del proyecto:
```
.venv/bin/python -m qmonitor.monitor enqueue tls_dataset ID --file /ruta/observations.json
.venv/bin/python -m qmonitor.monitor status
.venv/bin/python -m qmonitor.monitor tick --limit 20
.venv/bin/python -m qmonitor.monitor snapshot
bash scripts/monitor_tick.sh
```
Cada trabajo conserva bytes originales, SHA-256, institución y huella de política. Al procesar, vuelve a comprobar permisos, identidad, vigencia e integridad. Cambios de política bloquean el trabajo; se requiere nueva carga bajo la política vigente. Duplicados exactos son idempotentes. No hay reintento automático. Si un proceso termina abruptamente, RUNNING queda como señal de interrupción y requiere revisión del ledger y recuperación administrativa; no ejecutar de nuevo a ciegas. La etiqueta PENDING_REVIEW describe el resultado de la ingestión, no el estado actual de todas sus evidencias. Revisar Evidence ledger / Provider attribution; ningún resultado se aprueba automáticamente.

## Scheduler
No se instala ni activa al actualizar. `scripts/monitor_tick.sh` usa flock y procesa hasta 20 trabajos offline, luego congela snapshot si hay catálogo. Se puede ejecutar manualmente; para periodicidad, agregar voluntariamente una línea al crontab del usuario de investigación, por ejemplo `0 3 * * * /bin/bash /opt/q-monitor-314/scripts/monitor_tick.sh >> /opt/q-monitor-314/instance/monitor.log 2>&1`. El timer systemd de ejemplo requiere verificar soporte de las opciones de aislamiento con la administración Linux; no está probado aquí. Cron no aísla red por sí solo. El scheduler no recolecta nuevas evidencias de Internet. No dejar el servidor Flask de desarrollo expuesto públicamente.

## Histórico y publicación
Snapshot congela fecha, metodología, identidad de cohorte (ID, dominio, sector, país y titularidad), resultados institucionales y matriz agregada. Duplicados exactos se omiten. Variaciones solo entre snapshots consecutivos válidos con igual cohorte y método; variación de POAR puede reflejar cobertura, caducidad o revisión. Los snapshots antiguos siguen separados. No se afirma causalidad ni extrapolación nacional. SHA-256 detecta cambios accidentales, no impide que un actor con escritura recalcule hashes. El borrador exportable JSON es privado, no aprobado para publicación: celdas disjuntas con n≥10, ≥3 positivos y ≥3 restantes; revisión de licencias, divulgación y riesgo de reidentificación obligatoria. No se exportan dominios ni nombres. Las rutas originales de importación manual siguen disponibles por compatibilidad y no imponen la política de fuentes de la cola; deben someterse a revisión humana y legal antes de cualquier publicación. Las aprobaciones previas no se revocan automáticamente si cambia una licencia. La política de publicación pública completa sigue pendiente.

## Geografía
Mapa SVG local con datos Natural Earth low resolution (dominio público), recortado y simplificado. No usa API, CDN, fuentes de terceros ni conexiones durante renderizado. N/D no se interpreta como ausencia de PQC.
