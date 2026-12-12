# Q-ENGINE-314 / DET-1.0 — v0.6.1

El motor principal no utiliza LLM ni establece conexiones de red. Analiza artefactos **locales** de fuentes aprobadas, con las políticas existentes (`instance/sources.json`). No habilita fuentes ni jurisdicciones. La configuración de IA permanece opcional y el worker exige `QMONITOR_ENABLE_AI=1` además de `--allow-api`. No hay ejecución automática de IA.

## Operación

1. Importar el catálogo real en RESEARCH (independiente del portal público). Revisar dominios compartidos. No cambiar el CSV.
2. Obtener artefactos de fuentes legítimas y autorizadas. Aprobar por país, fuente, licencia, host y vencimiento usando el mecanismo documentado en ACQUISITION.md. El programa no verifica por sí solo la veracidad de una aprobación. No se incluyen autorizaciones ficticias.
3. Preparar un directorio privado con los archivos y un manifiesto JSON. Ejemplo de formato (marcadores, no autorizaciones reales):

```json
{"schema":1,"items":[{"institution_id":"ID_REAL","kind":"tls_dataset","file":"tls.json"},{"institution_id":"ID_REAL","kind":"ct_file","file":"cert.pem","source_ref":"https://HOST_AUTORIZADO/cert","observed_on":"YYYY-MM-DD"},{"institution_id":"ID_REAL","kind":"document_text","file":"doc.txt","source_ref":"https://HOST_AUTORIZADO/doc","observed_on":"YYYY-MM-DD"}]}
```

TLS: formato `examples/tls_observations.json` y ACQUISITION.md; solo TLS 1.3, grupos declarados y handshake completado explícitamente. Certificados: PEM o DER, SAN exacto, firma del emisor; no prueba inclusión CT ni despliegue. Documento: texto UTF-8; los extractos son menciones, no declaraciones verificadas. Las reglas iniciales cubren términos en inglés, castellano y portugués; no es análisis semántico multilingüe. No interpreta automáticamente negaciones ni atribuciones. No coincidencia no es un negativo.

```bash
cd /opt/q-monitor-314
.venv/bin/python -m qmonitor.deterministic status
mkdir -p -m 700 instance/deterministic
.venv/bin/python -m qmonitor.deterministic analyze --manifest /ruta/privada/lote.json --out instance/deterministic/lote-001.json
```

Máximo 200 artefactos/lote, 4 MB/archivo y 32 MB acumulados. El informe 0600 no sobrescribe archivos. Registra hashes de entrada, política, lote y resultados; estos hashes no son firmas. Duplicados exactos se omiten dentro del lote. No hay caché persistente entre lotes. No se atribuye la evidencia a otras instituciones que comparten dominio. Un rechazo se registra, el lote continúa y retorna código 2; un fallo fatal retorna 1. No hay escrituras en la base RESEARCH ni cambios en PUBLIC. Conservar originales autorizados. Los resultados requieren revisión; el colector/cola existente permite importar artefactos técnicos como pendientes de revisión. El texto libre requiere elaborar una declaración documental respaldada por revisión humana. Ninguna mención se convierte automáticamente en evidencia.

No se incluyen nuevos conectores, observaciones TLS activas, fuentes contratadas ni publicación de resultados criptográficos. La próxima etapa resolverá adquisición autorizada, deduplicación persistente e integración programada. Mantener el portal público en solo lectura y no exponer el servicio de desarrollo directamente a Internet.
