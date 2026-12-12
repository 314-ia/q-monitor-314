# Q-MONITOR-314 v0.6.0 — AI Research Intelligence / Pilot I

## Alcance

Tres roles LLM secuenciales (extracción, revisión científica, revisión adversarial) y controles deterministas de identidad, política, esquema, citas, procedencia y presupuesto. No son modelos independientes necesariamente. No descubren documentos, no navegan ni miden TLS, no prueban sistemas, no firman ni publican. Un documento por trabajo, máximo una afirmación candidata por documento. La ausencia de candidato no es una conclusión negativa. El entorno público no lee la cola privada. La v0.6.1 deberá resolver adquisición documental autorizada, evaluación de proveedores y escalamiento.

## Preparación

1. Arrancar RESEARCH local en puerto 55555 (si PUBLIC usa 55554). Si falta administrador, `bash scripts/create_admin.sh`. En Institutional registry, validar y luego importar el CSV maestro tras revisar los dominios compartidos. La publicación del catálogo no equivale a importación en RESEARCH.
2. Consultar `docs/ACQUISITION.md`. La política real es `instance/sources.json`, no el ejemplo. No habilitar países o fuentes sin revisión jurídica y derechos de reutilización. Para `document_file`, además de los requisitos existentes, establecer `ai_processing_allowed: true` y `ai_processing_ref` con referencia real a la autorización de transferir material público a la API de IA. Estos campos son declaraciones del operador, no prueba legal. El valor por defecto es false. No usar información confidencial, datos personales, materiales con licencia incompatible o documentos de acceso restringido. El texto se envía a OpenAI; `store:false` no garantiza retención cero. Ver condiciones del proveedor y jurisdicción. Los hosts son exactos y se validan contra la política; nunca se descargan desde el worker.
3. Conservar los originales autorizados. Preparar un fragmento documental UTF-8 de máximo 16.000 bytes, sin alterar la cita, e identificar el documento, URL HTTPS, fecha original y permiso para su tratamiento. El hash de esta versión corresponde al texto suministrado, no necesariamente al documento original completo.

## CLI

Desde el directorio raíz. No introducir credenciales en código, comandos con valores literales, archivos del proyecto ni chats. La variable solo debe existir en la terminal privada del worker.

```bash
.venv/bin/python -m qmonitor.ai_research status
read -rsp 'OpenAI API key: ' OPENAI_API_KEY; echo
export OPENAI_API_KEY
```

Seleccionar un ID real del registro y un documento previamente autorizado. Los valores siguientes son marcadores, no fuentes verificadas ni aprobaciones reales:

```bash
.venv/bin/python -m qmonitor.ai_research enqueue ID_REAL \
  --file /ruta/fragmento-autorizado.txt \
  --source-ref 'https://HOST_AUTORIZADO/documento' \
  --observed-on YYYY-MM-DD \
  --source-type OFFICIAL_DOCUMENT \
  --approval-ref 'REFERENCIA_REAL_DE_AUTORIZACION'
QMONITOR_ENABLE_AI=1 .venv/bin/python -m qmonitor.ai_research run --model MODELO_HABILITADO --max-calls 3 --allow-api
.venv/bin/python -m qmonitor.ai_research status
.venv/bin/python -m qmonitor.ai_research show 1
unset OPENAI_API_KEY
```

La API utiliza HTTPS hacia `api.openai.com/v1/responses`, sin herramientas, sin redirects, sin proxies de entorno y con JSON estructurado. Usar un modelo disponible en la cuenta que soporte Structured Outputs de Responses API; no se fija un modelo no verificado. No se realiza ninguna petición al instalar, arrancar Flask, encolar o consultar. `run` requiere QMONITOR_ENABLE_AI=1, --allow-api y clave. No se incluyen reintentos HTTP automáticos. La integración real requiere validar disponibilidad y facturación del modelo en la cuenta del operador.

Límites: 10 trabajos históricos por base de piloto, 30 intentos API históricos (incluidos fallidos/interrumpidos), 1 worker, máximo 1.200 tokens de salida por llamada y hasta 16.000 bytes de documento. Se registran los tokens reportados en respuestas válidas; llamadas fallidas pueden tener costo no reflejado. No es un límite monetario ni un cómputo exacto de tokens de entrada. Configurar presupuesto/alertas en la cuenta API; no borrar la cola para resetear límites. No hay ampliación automática. El worker ejecuta como máximo `--max-calls` etapas y termina. Ctrl+C detiene el worker. `pause ID` pausa trabajos en cola cuando no hay worker activo; `retry ID` reanuda trabajos pausados/fallidos o interrumpidos (tras verificar causas). Las etapas exitosas no se repiten. Un cambio de política/identidad bloquea el trabajo; requiere revisión y nuevo registro. Una reserva persistente cuenta incluso si no llega una respuesta.

## Revisión e integración

`PENDING_HUMAN` significa candidato que recibió aceptación de los dos revisores IA, no prueba científica. Revisar el texto original, identidad, fecha, alcance, clasificación y licencia de forma independiente. `show ID` presenta intentos, respuestas, referencias, hashes y versiones de prompts. El operador puede generar un borrador tras esa revisión:

```bash
mkdir -p -m 700 instance/ai_drafts
.venv/bin/python -m qmonitor.ai_research draft 1 \
  --human-review-ref 'REFERENCIA_REAL_DE_REVISION' \
  --out instance/ai_drafts/job-1.json
```

El archivo no sobrescribe otro existente y no se importa automáticamente. El formato `claims` es compatible con el colector documental existente; el bloque `ai_provenance` conserva el vínculo con el documento y los intentos. Solo tras revisión humana y autorización de la fuente podrá importarse explícitamente mediante `qmonitor.collect document_file` (ver ACQUISITION); seguirá como evidencia pendiente de revisión en el ledger. No convertir un anuncio en negociación medida. La atribución permanece UNKNOWN en el colector. El portal público no publica estas evidencias en esta versión. El hash local no constituye firma ni prueba de fecha. La integridad del archivo y sus registros no protege contra un administrador malicioso. Los documentos y respuestas quedan en `instance/ai_research.sqlite3` (0600) y backups privados; no está cifrada en reposo. No copiarla al servidor público.

## Validación

Pruebas unitarias con respuestas API simuladas explícitamente, incluidas citas inventadas, cambios de política, rechazo de revisores, interrupción, presupuesto, ausencia de evidencia y aislamiento de la publicación. Las pruebas de integración Flask requieren la dependencia local. No se usaron credenciales ni se ejecutaron llamadas reales para la validación de construcción. La calidad de extracción en documentos reales exige un piloto y revisión humana.
