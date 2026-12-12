# v0.8.1 — Scientific Evidence Acquisition / Documentary intake

Complementa (no reemplaza) DET-1.0, el colector local y la cola. No descarga sitios, no escanea dominios, no habilita fuentes ni IA. Se requieren textos UTF-8 obtenidos lícitamente, sin secretos ni datos personales, y aprobación real en `instance/sources.json` para `document_file`, país y host exacto; ver ACQUISITION.md. Importar el CSV real primero en RESEARCH. El software no acredita identidad, licencia ni autorización por sí mismo. No se incluyen documentos reales ni permisos.

## Flujo

Desde la raíz del proyecto:

```bash
.venv/bin/python -m qmonitor.document_acquisition status
.venv/bin/python -m qmonitor.document_acquisition ingest "$ID" --source-ref "$URL" --observed-on "$FECHA" --file "$TEXTO"
.venv/bin/python -m qmonitor.document_acquisition show "$DOC_ID"
```

ID es la institución del registro privado; URL es referencia HTTPS de la fuente aprobada, nunca se consulta; FECHA es la fecha original documentada, no la de descarga; TEXTO es el archivo local. DOC_ID es el identificador devuelto. El informe muestra posiciones de caracteres (base cero, fin excluido, texto UTF-8 sin BOM) de menciones y extractos. Una coincidencia puede ser una negación, un plan, referencia a terceros o una cita. No es prueba de adopción; ausencia de coincidencia no es prueba negativa. Si proviene de PDF/HTML, conservar aparte original y procedimiento de extracción: el módulo archiva únicamente el texto entregado y no demuestra que corresponda a la URL.

Tras revisión humana del texto y contexto completo, se puede preparar una declaración documental (no negociada) con posiciones del extracto literal:

```bash
.venv/bin/python -m qmonitor.document_acquisition prepare "$DOC_ID" \
  --start "$INICIO" --end "$FIN" --algorithm "$ALGORITMO" --function "$FUNCION" \
  --claim "$TIPO" --source-type "$FUENTE" --service "$SERVICIO" --scope "$ALCANCE" \
  --reviewer "$REVISOR" --reason "$JUSTIFICACION" --out "$NUEVO_DIRECTORIO_PRIVADO" --confirm-reviewed
```

El directorio padre debe existir y estar protegido; el directorio de salida no debe existir. `TIPO`: DEPLOYMENT_REPORTED, PILOT o PLANNED; `FUENTE`: OFFICIAL_DOCUMENT, VOLUNTARY_SUBMISSION o PUBLIC_RECORD. Funciones y algoritmos según core.py (p. ej. KEY_ESTABLISHMENT, ML-KEM-768, solo si el texto lo acredita). No se aceptan NEGOTIATED ni NOT_OBSERVED. No hay clasificación semántica automática ni atribución de otros IDs con dominio compartido. La revisión local no equivale a aprobación del Evidence Ledger.

`claims.json` usa el formato existente; `review.json` registra revisor, razón, rango y hash. Inspeccionar ambos, conservarlos juntos bajo permisos privados. Para enviar a la cola existente, explícitamente:

```bash
.venv/bin/python -m qmonitor.monitor enqueue document_file "$ID" --file "$NUEVO_DIRECTORIO_PRIVADO/claims.json"
.venv/bin/python -m qmonitor.monitor status
```

El tick offline existente lo procesa después; su resultado es PENDING_REVIEW, no aprobado. Revisar fuente original y recibo antes de aprobar en Evidence Ledger. El campo scope contiene DOC-ID para recuperar el archivo original. No se cambia el dashboard público, ni se incorpora a PQAI o a mediciones negociadas. El encolado heredado no exige el recibo (la validación de toda procedencia en una futura integración queda pendiente).

## Integridad y límites

Archivo `instance/document-acquisition/<id>/` 0700, originales e informes 0600, 4 MB texto, 8 MB informe, 256 MB almacén. Ingesta deduplicada por bytes, identidad, referencia, fecha, política y versión de reglas; sin sobrescritura. Cambio de política exige nueva ingesta. `show` verifica hashes y reproduce análisis. Hashes locales no son firmas, sello temporal ni prueba contra un administrador con escritura. `prepare` crea un borrador privado y recibo separados, no firma. `status` cuenta documentos íntegros, no declaraciones aprobadas. El original puede contener material licenciado: revisar retención y derechos, no publicar. No habilita tareas periódicas ni conexiones externas. Pantalla privada `/document-acquisition`.
