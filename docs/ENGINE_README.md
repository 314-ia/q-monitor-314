# Q-MONITOR-314 — v0.9.0
**I-314 S.A. | Global Post-Quantum Cryptography Observatory**

Prototipo local de investigación, anteriormente denominado Q-RADAR-314 en el diseño conceptual. Catálogo ISO de países extensible × 7 sectores. El DEMO original conserva 8 países y 56 segmentos. Python 3.11+ (objetivo Debian 13 / Python 3.13), Flask, Jinja2, SQLite, CSS y JavaScript locales. Sin Docker, sin CDN de frontend, sin escáneres ni llamadas a destinos del catálogo.

## Instalación en Debian 13

Descomprimir el ZIP en la ruta que prefieras. Propuesta: `/opt/q-monitor-314`.

```bash
cd /opt/q-monitor-314
# Si faltan los componentes del sistema:
# sudo apt install python3 python3-venv
bash scripts/install.sh
bash scripts/start.sh demo
```

Abrir http://127.0.0.1:55554/ en el navegador. El servidor escucha exclusivamente en loopback cuando se usa `start.sh`. `Ctrl+C` detiene el proceso. El puerto se modifica mediante `QMONITOR_PORT=55555 bash scripts/start.sh demo`.

La demo contiene 672 instituciones **sintéticas**, 12 por segmento. Los dominios `.example` no son targets reales. No utilizar las cifras de demostración en informes. Los archivos de datos se generan bajo `instance/`, que no debe publicarse ni incluirse en Git.

## Modo de investigación

```bash
bash scripts/create_admin.sh
bash scripts/start.sh research
```

Entrar con la contraseña configurada. La base `instance/research.sqlite3` comienza vacía, separada de `demo.sqlite3`. No hay contraseñas predeterminadas. El modo Flask no transmite datos. El recolector CT opcional envía el dominio oficial consultado a crt.sh, solo después de aprobación. Esta entrega es para uso local, **no** para exponer a Internet. No utilizar Flask dev server en producción. Falta endurecimiento de producción, gestión multiusuario, rate limiting, backups operativos y auditoría independiente.

1. Crear un CSV UTF-8 de instituciones con la cabecera de `examples/institutions.csv`. Importar en Institutional Registry. Cada ID debe representar una entidad legal, con sector primario único; verificar dominio y deduplicación manualmente. La importación no consulta el dominio ni modifica entradas omitidas; `enabled=false` deshabilita una fila. No cambiar ID para la misma entidad.
2. Obtener evidencia por vías lícitas y con derechos de reutilización verificados. Transcribirla a `examples/evidence.csv`, siguiendo `docs/CSV_AND_METHODOLOGY.md`. La carga no ejecuta consultas ni descarga las referencias. La app no comprueba por sí sola la licencia, la jurisdicción, la atribución ni el contenido original.
3. Importar evidencias en Evidence Ledger. Revisarlas y aprobarlas individualmente con justificación (o rechazarlas). Solo las aprobadas, vigentes y compatibles con las reglas entran en las métricas. Los datos no concluyentes no son evidencia de ausencia.
4. Consultar métricas y matriz regional. Registrar snapshots manualmente. Los snapshots son del catálogo vigente, no cohortes fijas; cambios de composición impiden interpretar automáticamente una variación como adopción real.
5. Exportar borrador agregado si corresponde. No es autorización de publicación. Revisión jurídica, contractual, científica y editorial externa obligatoria. No publicar el registro privado ni los extractos sin derechos.

## Estado de entrega

Incluye importación transaccional CSV, normalización de valores, ledger con SHA-256 de registros normalizados, historial de decisiones, clasificación determinista, vigencia, contradicciones técnicas, filtros, matriz interactiva, demo separada, snapshots, exportación agregada preliminar y tests. SHA-256 no es firma digital ni prueba de veracidad, y la base no es inmutable frente a un administrador. No incluye medición TLS propia, conector Censys en vivo, búsquedas web, IA, scheduler, PostgreSQL, portal público ni los 25 controles/13 dimensiones completos. SQLite es una decisión de MVP para instalación mínima; migrar a PostgreSQL para concurrencia y producción. No hay validación jurídica de ocho países incorporada: no iniciar recolección/publicación sin revisión profesional. El nombre de producto sigue la solicitud Q-MONITOR-314.

## Pruebas

` .venv/bin/python -m unittest discover -s tests -v `

Validación de la versión anterior: 18 pruebas de núcleo exitosas, 2 pruebas Flask omitidas por falta de Flask/Werkzeug y acceso a paquetes en el entorno de construcción. Compilación Python, sintaxis JS/bash y render de plantillas Jinja con contexto simulado validados. El instalador ejecuta las pruebas web una vez instaladas las dependencias. No se ha realizado prueba visual del navegador ni prueba end-to-end en Debian; no afirmar que es una release de producción.

## Novedades v0.2.0

Paleta grafito Q-LAB, Acquisition Center, importador TLS neutral y análisis local de certificados, consulta CT opcional bloqueada por defecto. Leer `docs/ACQUISITION.md`. El método estadístico permanece en 0.1.0. Para actualizar sobre v0.1.0 usar el script de actualización incluido en el paquete de entrega; conservar instance/ y .venv/.

## v0.3.0 — Scientific Intelligence

Se agregan vistas privadas Scientific intelligence, Institutional profile y Provider attribution; siete indicadores explícitos, estados de evidencia y nuevas importaciones locales de declaraciones y atribuciones. Se conserva la metodología base, la paleta y la base existente. Ver `docs/SCIENCE.md`. Los nuevos adaptadores están bloqueados por defecto; no incorporan conexiones de red. No se han importado datos reales en esta entrega.

## v0.4.0
Monitoring center: cola offline de artefactos autorizados, validación del CSV, histórico de cohortes congeladas y exportación agregada privada. Geographic intelligence: mapa local sin servicios externos. Consultar `docs/MONITORING.md`. No se habilita ninguna fuente ni scheduler automáticamente.

## v0.4.1
Hotfix de ciclo de vida SQLite: cierre explícito de conexiones web y CLI, preservando commit y rollback. Sin cambios de esquema, metodología ni datos.

## Novedades v0.5.0

Atestación privada ML-DSA-65 con OpenSSL 3.5 compatible, keyring local, rotación, revocación local y verificación con clave y huella externas. Ver `docs/ATTESTATION.md`. No se generan claves durante instalación ni se firman datos DEMO. El CSV editable y las bases se preservan.

## v0.5.1
Consultar docs/GLOBAL.md. Migración aditiva en el arranque; fuentes nuevas no se habilitan automáticamente.

## v0.5.2 — Public Observatory & Real Dataset Activation

El modo `public` ofrece un portal sin autenticación de solo lectura que consume un JSON agregado independiente. No lee SQLite de investigación ni claves, no incluye datos sintéticos y no registra sesiones. El modo `research` conserva sus rutas administrativas autenticadas. El modo `demo` mantiene el catálogo de ejemplo. Consultar `docs/PUBLIC.md` para la aprobación explícita del catálogo y las restricciones de despliegue. Los indicadores PQC permanecen N/D hasta que exista un mecanismo de publicación revisada de resultados científicos; no se publica evidencia individual ni se habilitan fuentes nuevas.

## v0.6.0 — AI Research Intelligence (Pilot I)

Cola documental local y tres roles IA con revisión humana. Sin llamadas durante instalación ni arranque. Ver `docs/AI_RESEARCH.md`. Portal público sin cambios de dataset.

## v0.6.1 — Deterministic Cryptographic Intelligence

Motor principal offline, sin tokens ni conexiones a instituciones. Ver docs/DETERMINISTIC.md. IA opcional: requiere QMONITOR_ENABLE_AI=1 además de --allow-api.

## v0.6.2 — Controlled third-party TLS acquisition

`python -m qmonitor.feed_acquisition status` (no network). Fixed HTTPS feeds approved per source and jurisdiction, offline import, persistent batch deduplication, private candidate reports, no target scans or LLM calls. See `docs/FEED_ACQUISITION.md`. No source enabled by default.

## v0.6.3 — Native Cryptographic Observation (local laboratory)

Three real loopback TLS 1.3 cases, distinguishing hybrid/classical key exchange and RSA/ML-DSA authentication. No LLM, external target, or public data update. See `docs/NATIVE_OBSERVATION.md`. Existing feed ingestion is optional.

## v0.6.4 — Native Field Measurement Pilot

Manual, single TLS 1.3 session on an explicitly authorized I-314 endpoint (`i-314.com` or `qlab.i-314.com`). No bulk targets, no HTTP, no LLM, no publication or scientific ledger write. See `docs/FIELD_OBSERVATION.md`.

## v0.6.5 — registro de campo privado

Consultar [docs/NATIVE_LEDGER.md](docs/NATIVE_LEDGER.md). Piloto propio TLS y firma ML-DSA-65 con autorización previa registrada. No se publican las mediciones ni se modifican los indicadores públicos. Las descripciones anteriores corresponden a etapas históricas del proyecto.

## v0.6.6 — piloto periódico privado
Ver `docs/DAILY_MONITOR.md`. Activación explícita, dominios propios, sin publicación ni firma automática.

## Evidencia pública piloto (v0.6.7)

Ver `docs/PUBLIC_EVIDENCE.md`. Resumen depurado firmado ML-DSA-65, publicación explícita de una sola evidencia propia, verificación mediante huella externa. No modifica el catálogo ni el registro privado. No se activa automáticamente.

## Preparación de campañas (v0.6.8)

Ver `docs/CAMPAIGN_READINESS.md`. Cobertura histórica por dominio y revisión documental offline; no amplía el motor de campo ni ejecuta campañas.

## Ingreso de observaciones documentadas (v0.6.9)

`python -m qmonitor.campaign_evidence status` verifica el histórico privado de observaciones importadas. No mide hosts externos. Ver `docs/CAMPAIGN_EVIDENCE.md` para el contrato, limitaciones y comandos de aceptación y verificación.

## Indicadores científicos descriptivos (v0.7.0)

`python -m qmonitor.advanced_science status` y `/advanced-science` (research). Ver `docs/ADVANCED_SCIENCE.md`. Sin publicación automática, red ni IA.

## Inteligencia criptográfica temporal (v0.7.1)

`python -m qmonitor.temporal_science status` compara dos ventanas consecutivas sobre pares del mismo dominio, por fuente. Módulo privado `/temporal-science`. Ver `docs/TEMPORAL_SCIENCE.md`. No realiza mediciones ni publicación.

## Concentración criptográfica observable (v0.7.2)

`python -m qmonitor.dependency_science status` y `/dependency-science` (research). HHI, entropía y CR1/CR3 condicionados a asociaciones de rangos revisados; no atribuyen despliegue PQC. Ver `docs/DEPENDENCY_SCIENCE.md`.

## Open Data & Research API (v0.8.0)

`python -m qmonitor.open_data preview` y `/open-data` (public). Dataset agregado explícitamente aprobado, firmado ML-DSA-65, CSV verificable, API de solo lectura. No publica observaciones ni indicadores privados. Ver `docs/OPEN_DATA.md`.

## Scientific Evidence Acquisition (v0.8.1)
Archivo documental offline, verificación SHA-256 y preparación explícita de declaraciones literales para la cola existente. Ver docs/DOCUMENT_ACQUISITION.md. No agrega conexiones, aprobaciones ni publicación automática.

## Continuous Monitoring Engine (v0.8.2)

Private offline cycles with explicit opt-in, bounded processing, persisted run state and interrupted-job quarantine. See `docs/CONTINUOUS_MONITOR.md`.

### v0.8.3 — Scientific Data Integration
Private source-separated inventory, documentary archive linkage and explicit per-record TLS evidence exclusion. See `docs/SCIENTIFIC_INTEGRATION.md`.

### v0.8.4 — Global Intelligence Dashboard
Mapa privado de indicadores por dominio y fuente de evidencia. Distingue ausencia de catálogo, ausencia de registro, indeterminación y valores observados; no publica estadísticas privadas. Ver `docs/GLOBAL_INTELLIGENCE.md`.

### v0.8.5 — Scientific Reporting Engine
Informes privados guardados con SHA-256, HTML imprimible, JSON y CSV de indicadores. Ver `docs/SCIENTIFIC_REPORTING.md`. Sin publicación automática.

### v0.8.6 — Open Data Completion

Publicación científica independiente y explícita, vinculada al dataset agregado firmado. Consultar `docs/SCIENCE_RELEASE.md`. No amplía el alcance de red ni publica por defecto.

### 0.8.7 — Production Hardening (local opt-in)
See `docs/PRODUCTION_HARDENING.md` for staged public data, Gunicorn, loopback-only
profiles, rate limits, local service examples, dependency inventory and offline
backup/restore staging. The existing development launcher remains unchanged.

### 0.8.8 — Gunicorn control socket hotfix

The hardened launcher disables its optional administrative Unix socket in all three profiles. Requires Gunicorn supporting `--no-control-socket`. No state or publication migration.

### v0.8.9 — Documentary Scientific Metrics

Private documentary coverage, generic PQC statements without invented algorithms, separate from TLS statistics. See `docs/DOCUMENTARY_METRICS.md`. No infrastructure changes or automatic network, AI, approval or publication.

### v0.9.0 — Verified Cryptographic Integration
Cohorte privada fija i-314.com y matrices de dominios por país/industria, con fuentes separadas. Sin ampliar alcance de red ni publicación. Ver docs/VERIFIED_INTEGRATION.md.

### v0.9.1
Private research-participation metrics and offline CORDIS candidate extraction. See docs/CORDIS_ACQUISITION.md.

## v0.9.2 — Documentary policy continuity
Preserve original documentary source policies and compare applicable authorization scope. See `docs/DOCUMENT_POLICY_CONTINUITY.md`. No fuzzy identity matching, source expansion, public release or network acquisition is enabled by this update.

### v0.9.3 — Algorithm Intelligence

Private negotiated TLS parameter distributions in Scientific Integration. See docs/ALGORITHM_INTELLIGENCE.md. No change to acquisition scope, existing evidence or publication.

### v0.9.4 — Native Certificate Intelligence

Offline inspection of a single PEM/DER X.509 artifact with exact DNS SAN; distinct subject key and issuer signature OIDs, reproducible report. No data acquisition, network connections, provider, new dependencies, institutional metric writes or public release. See docs/CERTIFICATE_INTELLIGENCE.md.

### Certificate acquisition (v0.9.5)

Research-only offline catalogue planning and automated certificate capture on the two fixed I-314 endpoints. See [CERTIFICATE_ACQUISITION.md](docs/CERTIFICATE_ACQUISITION.md). External catalogue execution remains blocked.
