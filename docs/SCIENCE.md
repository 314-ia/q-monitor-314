# Q-MONITOR-314 — Scientific Intelligence v0.3.0

**Estado:** software de investigación privado / DEMO; no informe publicable ni dictamen jurídico. `S-0.3.0` es una vista complementaria de la metodología base `0.1.0`, que permanece sin cambios. No se modifican las observaciones, las revisiones, los snapshots ni el catálogo existentes. Dos tablas aditivas almacenan atribuciones y revisiones. El dashboard inicial y la paleta grafito se conservan.

## Vistas

- `/intelligence`: 7 indicadores con numerador, denominador y filtros. N/D si el denominador es cero. Cada columna de algoritmos cuenta instituciones distintas; las columnas no son aditivas. Una misma institución puede tener soporte y negociación. Las funciones observables representan alcance de las evidencias, no una cobertura del inventario interno.
- `/institution/<id>`: abrir desde Institutional registry. Estado técnico de cada evidencia, fecha, fuente, función, algoritmo y huella; límite de observación pública, origen e interior no verificados.
- `/attribution`: atribuciones nominales independientes y revisión humana. El catálogo previo no tenía nombres de proveedores, por lo que el DEMO muestra la ausencia de esos datos sin inventarlos.

## Reglas científicas

Sea N el número de instituciones habilitadas en el catálogo filtrado, P las instituciones con al menos un registro de negociación PQC estandarizada vigente, revisado y no contradictorio según el motor base, I las positivas atribuidas exclusivamente a la institución, T las positivas atribuidas exclusivamente a terceros, A las positivas con autenticación PQC negociada, U las sin resultado concluyente, S las con soporte o negociación PQC y D las con declaración productiva PQC vigente. Los porcentajes son 100 × numerador/denominador:

| Indicador | Numerador | Denominador |
|---|---|---|
| POAR | P | N |
| ICAR* | I | N |
| PAAR | A | N |
| TPDR* | T | P |
| MGR | U | N |
| SUPPORT | S | N |
| DOC | D | N |

ICAR y TPDR reflejan atribuciones revisadas del motor base, no acreditación independiente de control institucional ni totalidad de proveedores. No se estiman cobertura nacional, madurez, seguridad integral, HNDL end-to-end ni probabilidad de veracidad. No se calcula HHI con atribución incompleta o multivaluada. Los conteos nominales por proveedor no son cuotas de mercado y pueden solaparse. Una atribución nominal no altera retroactivamente el indicador base ni la evidencia original. Las observaciones `SUPPORTED`, `CERT_ISSUED` y declaraciones no son negociación.

Estados: PENDING, REJECTED, STALE (>90 días técnica / >365 documental), SUPERSEDED (fecha anterior de observación técnica del mismo servicio/función), CONFLICT (NOT_OBSERVED y positivo en la misma fecha, servicio y función), CURRENT (aprobada, vigente y no excluida por las reglas anteriores). Los conflictos se conservan en el ledger. Aprobación no implica validación independiente. Las ventanas son parámetros metodológicos provisionales. El motor base conserva su política de reemplazo por fecha más reciente; una observación de soporte posterior puede dejar una negociación anterior fuera del corte. No se pretende que una observación negativa pruebe ausencia universal de PQC.

## Adquisición real: offline, previa aprobación

No hay nuevos clientes de red. El único colector online heredado es CT en `crt.sh`, deshabilitado inicialmente y sujeto a los controles de v0.2.0. Antes de cualquier importación mediante colector, revisar `docs/ACQUISITION.md`. `config/sources.example.json` es una plantilla; no sustituye `instance/sources.json`. Si existe una política local, **no se sobreescribe**. Incorporar manualmente las entradas nuevas `document_file` y `provider_file` en estado deshabilitado; solo habilitar después de revisión jurídica, contractual y editorial. Las referencias escritas son declaraciones administrativas, no verificación automatizada de permisos. La importación manual de CSV heredada permanece disponible y requiere revisión humana; no pasa por el gate de los colectores. No hay publicación automática. Se recomienda restringir salida por SO antes de producción.

Los archivos JSON pueden contener datos preexistentes con licencia adecuada, no datos obtenidos mediante un escaneo propio. No se incluyen mediciones reales ni licencias comerciales. No se descarga ni se consulta el `source_ref` en los importadores offline. Conservar el artefacto fuente en un repositorio autorizado; los hashes registran integridad, no certifican origen o veracidad.

### TLS dataset v1 (ampliación compatible)

`python -m qmonitor.collect tls_dataset ID --file /ruta/observaciones.json` dentro de `.venv` (usar `.venv/bin/python`). Los campos de v0.2.0 permanecen. Opcionalmente, el proveedor del dataset puede proporcionar `authentication_algorithm` (firma **medida en el handshake**, no firma del certificado) y `cipher_suite` (nombre IANA). Solo se interpretan si `handshake_completed` es booleano verdadero. Se reconocen AES-128-GCM/SHA-256, AES-256-GCM/SHA-384 y ChaCha20-Poly1305/SHA-256; estos registros CONTEXT no suman a POAR. Se reconocen X25519, ECDHE y X25519Kyber768Draft00 como grupos adicionales del catálogo; el mecanismo preestándar no suma a PQC estandarizado. No se infiere una observación negativa a partir de una negociación clásica. Campos desconocidos no se contabilizan.

### Documentos públicos — nuevo adaptador local

Crear un archivo con `schema: 1` y `claims` (lista, máximo 1000). Cada objeto requiere `institution_id`, `domain` (coincidencia exacta con el catálogo), `service`, `function`, `algorithm` (catálogo existente), `claim` (`DEPLOYMENT_REPORTED`, `PILOT`, `PLANNED`), `source_type` (`OFFICIAL_DOCUMENT`, `VOLUNTARY_SUBMISSION`, `PUBLIC_RECORD`), `source_ref` HTTPS con host aprobado, `observed_on` ISO original, `excerpt` y `scope`. El extractor no inventa datos ni valida que el documento sea oficial: esa tarea corresponde al revisor. Ejemplo vacío en `examples/document_claims.json`.

```bash
.venv/bin/python -m qmonitor.collect document_file ID --file /ruta/document_claims.json
```

Revisar en Evidence ledger. La declaración productiva puede sumar a DOC, nunca automáticamente a POAR.

### Atribución nominal — nuevo adaptador local

Crear `schema: 1` y `assertions` (lista, máximo 1000). Cada objeto requiere `evidence_digest` (SHA-256 del registro técnico PQC negociado, disponible en Evidence ledger), `provider_id` (identificador canónico minúsculas, dígitos, `_` o `-`, máximo 80), `service`, `function`, `observed_on` (mismo servicio, función y fecha del registro técnico), `source_ref` (HTTPS, host aprobado), `excerpt` (evidencia explícita de la relación). No utilizar como prueba suficiente una marca comercial genérica o una inferencia por ausencia de CDN. Normalizar alias de proveedores antes de importar. No se aceptan atribuciones a terceros contra registros etiquetados institucionales sin revisar primero el original. Ejemplo vacío en `examples/provider_assertions.json`.

```bash
.venv/bin/python -m qmonitor.provider ID --file /ruta/provider_assertions.json
```

Las nuevas atribuciones quedan pendientes; revisar en Provider attribution. Solo se computan si la observación técnica original es elegible y la atribución tiene revisión vigente aprobada. Dos proveedores diferentes para un mismo registro se consideran indeterminados. La decisión puede revocarse. Una institución puede tener distintos proveedores en servicios distintos. La evidencia y su política están hasheadas; no hay firmas ML-DSA todavía.

## Pendientes

No se incluye scheduler, cartografía geográfica nueva, HHI, IA, firma ML-DSA, integración comercial ni adquisición real automática. Se mantienen los filtros/heatmap geográfico-sectorial de la base. La exportación agregada de v0.2.0 sigue siendo borrador privado; no exporta detalles nominales de proveedores. Validar derechos de reutilización, fuentes, cobertura y sesgos antes de publicar. La base de investigación real debe permanecer separada del DEMO. El observatorio no constituye auditoría interna ni asesoramiento legal.
