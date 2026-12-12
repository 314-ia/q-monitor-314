# Q-MONITOR-314 v0.5.0 — PQC Evidence Attestation

## Dependencias y operación

Usa `/usr/bin/openssl` con soporte nativo ML-DSA-65 (OpenSSL 3.5 o compatible). No instala paquetes, no requiere liboqs, no contacta Internet. Se ejecuta con el proveedor predeterminado: no se afirma validación FIPS 140-3. Si el soporte no está presente, la operación y las pruebas fallan de forma explícita. No hay fallback clásico.

```bash
cd /opt/q-monitor-314
/usr/bin/openssl version
/usr/bin/openssl list -signature-algorithms | grep -i ML-DSA
.venv/bin/python -m qmonitor.attestation status
# Solo cuando decidas crear una clave de investigación:
.venv/bin/python -m qmonitor.attestation init-key
```

`init-key` hace una firma y verificación de prueba y no reemplaza una clave existente. Las claves se guardan en `instance/attestation/keys/<key-id>/`, con directorios 0700 y archivos 0600. La clave privada PEM **no está cifrada en reposo**: se requiere cuenta local protegida, volumen cifrado, backups protegidos y acceso restringido. No compartir el directorio `instance`, ni los backups. No es HSM ni aislamiento de procesos respecto de otro programa ejecutado con el mismo UID. La firma CLI utiliza archivos temporales privados y los elimina al finalizar normalmente; no garantiza borrado seguro ni limpieza ante un corte abrupto. El servidor no carga claves privadas ni ofrece rutas de firma/exportación de paquetes. No se crea ninguna clave en la instalación. DEMO permanece separado y solo lectura.

## Firma

En modo research, importar y revisar evidencias o capturar un snapshot longitudinal desde Monitoring center. El panel PQC attestation muestra IDs disponibles; sustituir 1 por el ID real. No se firma un catálogo sintético ni evidencias sin aprobación vigente en el ledger (aprobación más reciente, no prueba de frescura de la observación).

```bash
.venv/bin/python -m qmonitor.attestation sign-snapshot 1
.venv/bin/python -m qmonitor.attestation sign-evidence 1
```

El paquete queda en `instance/attestation/bundles/<sha256-del-paquete>.json`, sin sobrescribir archivos existentes. Incluye el snapshot congelado o registro normalizado + última decisión aprobatoria, no los bytes originales de un dataset externo ni una prueba completa de todas las evidencias del snapshot. Ambos tipos son privados y no aprobados para publicación. No se firma automáticamente ni se accede a fuentes externas. El snapshot conserva su método original; no se modifican estadísticas.

## Verificación independiente

Obtener y autenticar la huella de la clave pública institucional por un canal independiente del paquete. Exportar únicamente la pública:

```bash
.venv/bin/python -m qmonitor.attestation public-key HUELLA_SHA256 > /tmp/qmonitor-public.pem
.venv/bin/python -m qmonitor.attestation verify RUTA_PAQUETE --public-key /tmp/qmonitor-public.pem --expect-key-id HUELLA_SHA256
```

La verificación exige una clave externa y huella fijada por el operador; no acepta una clave autoafirmada en el paquete. Puede ejecutarse sin base ni keyring con el mismo módulo Python y OpenSSL. Código de retorno distinto de cero si falla. Validar además el estado de revocación por un canal independiente: `verify` comprueba integridad criptográfica, no revocación remota, identidad legal, confianza temporal, derechos de publicación, validez científica ni vigencia actual.

## Formato QM-JSON-1

JSON UTF-8, sin BOM, claves ordenadas según Python, separadores `,` y `:`, `ensure_ascii=False`, valores no finitos y claves duplicadas rechazados. No es RFC 8785. El manifiesto contiene versión de esquema, algoritmo, canonicalización, huella SHA-256 del SPKI DER, tipo, fecha local UTC declarada (no sello de tiempo), visibilidad PRIVATE_NOT_PUBLICATION_APPROVED, longitud y SHA-256 de los bytes del artefacto canónico. Se firma el manifiesto canónico directamente con ML-DSA-65 puro (no HashML-DSA); la firma de 3309 bytes y artefacto se incluyen en base64 estándar. El verificador comprueba longitud, hash, canonicalización, perfil y firma. Consultar https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/ y https://csrc.nist.gov/pubs/fips/204/final.

## Ciclo de vida

```bash
.venv/bin/python -m qmonitor.attestation rotate
.venv/bin/python -m qmonitor.attestation revoke HUELLA_SHA256 --reason 'motivo documentado'
.venv/bin/python -m qmonitor.attestation status
```

La rotación retira la clave activa anterior y registra la nueva. Retiradas/revocadas no firman nuevos paquetes mediante el flujo CLI. No se destruyen las privadas automáticamente; una revocación local no invalida matemáticamente firmas anteriores ni se propaga a terceros. El registro local no es una PKI, CRL autenticada ni log inmutable; un administrador con acceso al filesystem puede modificarlo. Se requiere política institucional de custodia, distribución de clave y revocación antes de publicar. HSM, cifrado de claves en reposo, sello temporal confiable y publicación de manifiestos agregados aprobados quedan pendientes.

## Actualización y pruebas

Preservar `.venv`, `instance`, `descargas`, `backups` y archivos de datos editables bajo `examples` (institutions.csv, evidence.csv, datasets JSON). El actualizador valida los archivos de código, ejecuta tests sobre el payload aislado y aplica solo el diff. No reescribe CSV. Las pruebas criptográficas generan claves efímeras en directorios temporales; nunca usan claves de investigación.
