# Q-MONITOR-314 v0.6.7 — Scientific Publication Engine

## Alcance

Publica **un único resumen piloto propio** de `i-314.com` o `qlab.i-314.com`, mediante aprobación explícita en CLI. No publica resultados de terceros ni modifica las métricas del catálogo. No realiza conexiones de red ni llamadas LLM. El estado inicial es sin publicación. No activa el scheduler.

El expediente privado original conserva `publication_eligible=false`. No se modifica ni se copia al portal. Se verifica la firma original, su consistencia, el estado de la clave y la autorización local no revocada. Una nueva firma ML-DSA-65 cubre el resumen público depurado completo (QM-JSON-1: UTF-8, claves ordenadas, separadores compactos, sin NaN; no RFC 8785). El resumen incorpora el hash del informe original como compromiso, no como prueba independiente del expediente privado. No se publican IP, transcripciones, autorizaciones, operador, revisor ni claves privadas. La aprobación local queda registrada como intención en `instance/native-ledger/public-approvals/` antes de publicar. La existencia de esa intención no acredita por sí sola que la publicación se completó.

## Publicar el piloto

Desde la raíz del proyecto, con el administrador local, usando el hash y el ID de la clave previamente comprobados en `native_ledger history` y `attestation status`:

```bash
.venv/bin/python -m qmonitor.public_evidence publish \
  --report-sha256 HASH_DEL_INFORME \
  --expect-key-id HUELLA_SPKI_DE_CONFIANZA \
  --reviewer 'Responsable de publicación' \
  --reason 'Aprobación de resumen piloto propio, sin datos privados' \
  --approve-public
```

No usar los placeholders literalmente. Aprobar solo después de revisar la autorización real, el alcance, las condiciones del proveedor y la decisión editorial. Se requiere clave activa, evidencia original con firma válida y clave original no revocada, handshake verificado y autorización original no revocada. Solo se admiten los perfiles criptográficos reconocidos por el módulo. No se sobrescribe una publicación existente.

Verificación independiente, incluso sobre el JSON descargado:

```bash
.venv/bin/python -m qmonitor.public_evidence verify \
  instance/public/native-evidence.json \
  --expect-key-id HUELLA_SPKI_DE_CONFIANZA
```

Obtener la huella por un canal de confianza independiente del archivo y de la página. El paquete contiene la clave pública y la firma, no una clave privada. El verificador no necesita consultar el registro privado. Requiere OpenSSL 3.5+ con ML-DSA-65. La clave pública también se ofrece como PEM.

## Portal público

```bash
QMONITOR_PUBLIC_EVIDENCE_KEY_ID=HUELLA_SPKI_DE_CONFIANZA bash scripts/start.sh public
```

La huella se configura fuera del JSON. Sin ella, con huella incorrecta o si falla una firma, no se sirve la evidencia. Rutas de solo lectura: `/native-evidence`, `/native-evidence.json`, `/native-evidence-key.pem`. El overview y `/attestation` enlazan a la evidencia. La aplicación no consulta el registro ni las claves privadas para servir estas rutas. La publicación es un archivo independiente en `instance/public/native-evidence.json`. En producción debe copiarse únicamente el catálogo y el resumen aprobados a un directorio accesible a una cuenta de servicio independiente y configurar la huella de confianza en su entorno; no publicar todo `instance/`.

## Retiro, rotación y revocación

```bash
.venv/bin/python -m qmonitor.public_evidence withdraw \
  --report-sha256 HASH_DEL_INFORME \
  --expect-key-id HUELLA_SPKI_DE_CONFIANZA \
  --confirm-withdraw
```

Retira el resumen local sin eliminar el histórico privado. No invalida copias ya descargadas. Si el archivo está corrupto, retirarlo administrativamente del directorio público sin servirlo. La revocación local de una clave o autorización **no se propaga automáticamente** al portal aislado. Retirar inmediatamente la publicación y actualizar la huella configurada cuando corresponda; no hay mecanismo de revocación distribuido. La rotación requiere una nueva publicación y huella explícita. No existe sellado temporal independiente. Una firma válida acredita integridad respecto de una clave confiable, no el hecho científico por sí solo. No es certificación FIPS 140-3. La observación describe una sesión TLS pública, no la protección del origen ni una implementación institucional completa.

## Producción

Solo validación local en loopback. No exponer el servidor de desarrollo Flask. WSGI de producción, cuentas aisladas, HTTPS, protección de recursos y auditoría de seguridad pendientes. La verificación de firma por petición debe limitarse mediante controles de tráfico antes de publicar en Internet. Esta versión no implementa publicaciones múltiples, índices históricos públicos ni estadísticas de adopción; los indicadores siguen N/D.
