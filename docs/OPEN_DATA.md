# Open Data & Research API — v0.8.0

## Alcance

Sólo agregados de catálogo previamente aprobados en `instance/public/catalogue.json` (o `QMONITOR_PUBLIC_FILE`). No lee SQLite privado, CSV maestro, expedientes, autorizaciones, resultados de campañas o ciencia privada desde la API. No añade permisos de medición. No publica automáticamente. La evidencia piloto tiene su canal independiente. No se establece licencia de reutilización en esta versión: definirla antes de ofrecer un dataset como datos abiertos.

## Publicación administrativa offline

```bash
.venv/bin/python -m qmonitor.open_data preview
.venv/bin/python -m qmonitor.attestation status
```

Tras revisar el agregado y aprobar la publicación, ingresar el digest de catálogo devuelto por preview y la huella SPKI activa verificada:

```bash
read -r -p 'Digest de catálogo aprobado: ' DIGEST
read -r -p 'Huella SPKI de confianza: ' PIN
.venv/bin/python -m qmonitor.open_data publish --expect-catalogue-digest "$DIGEST" --expect-key-id "$PIN" --reviewer 'Responsable de publicación' --reason 'Motivo documentado de aprobación del agregado público' --approve-public
```

El operador debe usar su nombre y razón reales. `preview` no firma ni publica. Se crea `instance/public/open-data.json`, un archivo autocontenido. Versiones y aprobaciones privadas quedan en `instance/open-data/versions` y `approvals`; los intentos registrados no garantizan que el último paso de publicación haya ocurrido. El identificador de versión es SHA-256 de los bytes QM-JSON-1 de `dataset` (incluye fecha local de release). Firma ML-DSA-65 sobre esos mismos bytes. El CSV determinista (UTF-8, LF, filas ordenadas, encabezado `country,region,sector,institution_count`) tiene SHA-256 dentro del dataset firmado. La huella del CSV maestro ya formaba parte del agregado público. No hay sello temporal independiente.

Para publicar una nueva versión con la misma clave, añadir `--replace-version ID_ACTIVO` al comando publish. La versión anterior permanece en el archivo privado, no disponible vía API. Para retirar la versión activa:

```bash
.venv/bin/python -m qmonitor.open_data withdraw --expect-key-id "$PIN" --version ID_ACTIVO --confirm-withdraw
```

El retiro no elimina copias previamente descargadas ni revoca firmas. La rotación/revocación de claves no se propaga al portal automáticamente: retirar previamente el dataset, actualizar la huella configurada y publicar de nuevo bajo aprobación explícita. Si el artefacto se corrompe, deja de servirse; recuperación administrativa offline. El servidor público no debe acceder a llaves privadas en producción. La aprobación local no es un certificado de exactitud del catálogo.

## Portal

```bash
QMONITOR_OPEN_DATA_KEY_ID="$PIN" bash scripts/start.sh public
```

Si también se sirve el piloto, conservar `QMONITOR_PUBLIC_EVIDENCE_KEY_ID` con su huella correspondiente. `/open-data` muestra la publicación activa; `/api/v1` describe rutas. `/api/v1/dataset.json`, `/api/v1/dataset.csv`, `/api/v1/key.pem`, `/api/v1/indicators?region=LATAM&industry=BANKING` (alias `sector`). Filtros `country`, `region`, `sector` o `industry`; no duplicados ni filtros desconocidos. Sólo GET/HEAD. Si falta publicación o huella confiable o falla firma, las rutas de datos devuelven 503. Los endpoints previos no cambian. Las respuestas filtradas no se firman individualmente; reproducirlas a partir del agregado firmado. Los dominios únicos sólo se reportan a nivel global, porque las celdas agregadas no permiten deduplicación por filtro. `null` significa no incluido/no disponible, nunca cero de adopción. Los recuentos son de instituciones catalogadas, no un censo ni muestra representativa. Sin CORS, rate limiting o WSGI de producción en este incremento.

## Verificación independiente

Descargar el JSON y CSV de la misma versión. Comparar `X-Dataset-Version` del CSV con `version_id` del JSON (una publicación puede cambiar entre descargas). Obtener la huella SPKI por un canal independiente, no del propio JSON sin verificar. Con OpenSSL ML-DSA-65 y el módulo:

```bash
.venv/bin/python -m qmonitor.open_data verify open-data.json --expect-key-id "$PIN" --csv open-data.csv
```

La clave incluida se verifica contra el pin, no se confía automáticamente. `QM-JSON-1`: Python JSON `sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False`, UTF-8 sin salto final; no RFC 8785. Puede verificarse sin este software reconstruyendo exactamente esos bytes y usando OpenSSL `pkeyutl -verify -rawin -pubin` con la firma base64 decodificada. La firma autentica el contenido aprobado, no su veracidad, completitud, fecha independiente o vigencia de autorización. No se incluyen datos sintéticos en publicaciones reales. No se ejecuta IA ni conexiones de campo.
