# v0.6.9 — Campaign Evidence Intake (offline)

El motor de conexión nativa permanece limitado a los dos hosts propios. Esta fase permite que el titular de un servicio o un operador expresamente autorizado aporte una observación realizada en su propio entorno y que I-314 la revise, clasifique y firme localmente. No hay conexiones de red, colas externas, sondeos, IA ni publicación automática. No sustituye la medición nativa de I-314. La firma no prueba la autenticidad de la captura, la identidad de su aportante, la autorización real, el perfil del cliente ni un sello temporal independiente. El operador debe comprobarlos documentalmente. No se extraen conclusiones de seguridad institucional.

## Estado y revisión previa

Desde la raíz del proyecto, con modo research:

```bash
.venv/bin/python -m qmonitor.campaign status
.venv/bin/python -m qmonitor.campaign_evidence status
.venv/bin/python -m qmonitor.campaign_evidence history
```

Registrar primero la revisión documental de hasta diez dominios conforme a `CAMPAIGN_READINESS.md`. Conservar el hash `review_sha256` devuelto. El registro debe existir antes del inicio de la observación; el inicio y final declarados deben quedar dentro de la vigencia. No ampliar por subdominios. Conservar la versión exacta del CSV usada para la revisión. La verificación contra un CSV diferente excluye el registro hasta utilizar el CSV original explícitamente con `--csv`. No se altera ni se copia automáticamente el CSV del usuario.

## Contrato de entrada

JSON local privado (permisos 0600), máximo 200 KB, claves exactas:

| Campo | Valor |
|---|---|
| schema | `qmonitor-campaign-observation-v1` |
| hostname | hostname exacto del dominio previamente documentado |
| authorization_ref | referencia de la revisión para ese dominio |
| source_reference | identificación documental verificable del aportante y de la captura (5–1000 caracteres) |
| source_kind | `OWNER_SUPPLIED` o `AUTHORIZED_OPERATOR_SUPPLIED` |
| started_at / finished_at | UTC ISO 8601, duración máxima 5 minutos |
| client_profile | `TLS1.3 X25519MLKEM768:X25519` (perfil declarado por el aportante) |
| returncode | entero 0–255, retorno de OpenSSL |
| transcript_b64 | base64 de los bytes originales de la salida breve de OpenSSL, máximo 65536 bytes |

Solo se admite el perfil indicado. No inventar transcripciones ni timestamps. La salida breve se interpreta con el parser nativo existente; los flags `verified_handshake`, `key_exchange` y `authentication` describen lo que indica esa salida, no una comprobación independiente del handshake. Los fallos son indeterminados, no negativos de PQC. No incluir secretos, claves privadas ni datos de aplicación en el expediente. No publicar estos archivos.

Con un expediente real revisado (no usar referencias de ejemplo como autorización):

```bash
.venv/bin/python -m qmonitor.campaign_evidence accept \
  --review-sha256 "$REVIEW_SHA256" --observation "$OBSERVATION_JSON" \
  --reviewer "$REVIEWER" --reason "$REASON" --approve-private
```

El registro se guarda en `instance/campaign-evidence/records/<record_id>.json` (0600), con firma ML-DSA-65 de la clave local activa. El ID depende de revisión y hostname: no se sobrescribe ni se acepta un segundo registro del mismo dominio bajo la misma revisión. Esto no impide que una transcripción se repita entre revisiones diferentes; la procedencia debe evaluarse. Las revocaciones de claves se consideran en el histórico local. No hay aún revocación individual de importaciones ni mecanismo de revocación documental, por lo que estos datos no entran en la publicación o indicadores de adopción. No hay almacenamiento inmutable externo.

Verificación separada de un paquete (archivo privado):

```bash
.venv/bin/python -m qmonitor.campaign_evidence verify "$BUNDLE" \
  --public-key "$PUBLIC_PEM" --expect-key-id "$TRUSTED_KEY_ID"
```

La verificación separada comprueba firma, contenido y consistencia con el CSV exacto; no consulta revocaciones locales. El comando `history` comprueba adicionalmente el keyring y la revisión original conservada localmente. Los conteos son dominios únicos con histórico importado, no cobertura vigente, instituciones independientes ni estimaciones poblacionales. El portal público y el registro nativo no cambian. La sección privada `/campaign-readiness` muestra estos contadores por separado.
