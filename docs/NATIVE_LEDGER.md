# v0.6.5 — Historical Evidence & PQC Attestation

Módulo de investigación local. Conserva informes originales byte por byte, autorización previa y revisión privada explícita en un manifiesto firmado ML-DSA-65. No publica mediciones, no modifica el registro institucional ni sus métricas, no utiliza IA. El piloto continúa restringido a i-314.com y qlab.i-314.com. No realiza campañas, no busca orígenes, no envía HTTP.

## Procedimiento (CLI, desde la raíz)

1. Verificar `cat VERSION`, pruebas y `python -m qmonitor.attestation status` usando `.venv/bin/python`. Si no existe clave activa, inicializar explícitamente con `... -m qmonitor.attestation init-key` (si hay claves retiradas o revocadas, revisar primero la política de claves). No regenerar una clave existente para cada medición.
2. Documentar una autorización real que abarque el servicio y las condiciones del proveedor de alojamiento. Elegir una referencia interna nueva y única. No utilizar la referencia provisional `REFERENCIA_REAL`. El software no verifica jurídicamente esa autorización. No puede registrar retroactivamente una observación previa. El comando `authorize` crea un registro local con fecha UTC del sistema y vigencia de 1 a 720 horas; la vigencia autoriza una sesión por invocación manual, no un uso masivo. El comando de campo anterior sigue disponible como piloto separado; para el registro formal utilizar `native_ledger observe`.

```bash
cd /opt/q-monitor-314
umask 077
mkdir -p instance/native-field
read -r -p 'Referencia de autorización real: ' REF
read -r -p 'Operador responsable: ' OPERATOR
read -r -p 'Fundamento y alcance documentado: ' BASIS
.venv/bin/python -m qmonitor.native_ledger authorize \
  --host i-314.com --ref "$REF" --operator "$OPERATOR" --basis "$BASIS" \
  --hours 24 --confirm-authorized
```

3. Solo tras confirmación satisfactoria del comando anterior, ejecutar una sesión:

```bash
REPORT="instance/native-field/run-$(date -u +%Y%m%dT%H%M%S)-$$.json"
.venv/bin/python -m qmonitor.native_ledger observe --ref "$REF" --out "$REPORT"
.venv/bin/python -m qmonitor.field_observation verify-report "$REPORT"
```

4. Revisar el archivo original completo y la autorización. Los fallos pueden registrarse como no concluyentes; no cuentan como ausencia de PQC. Si corresponde aprobarlo para el registro privado:

```bash
read -r -p 'Responsable de revisión: ' REVIEWER
read -r -p 'Justificación de revisión: ' REASON
.venv/bin/python -m qmonitor.native_ledger sign "$REPORT" \
  --reviewer "$REVIEWER" --reason "$REASON" --approve-private
.venv/bin/python -m qmonitor.native_ledger history
```

Los paquetes se guardan en `instance/native-ledger/records/<report_sha256>.json`. El registro evita reemplazar una medición con el mismo hash; no es un log inmutable ni prueba de completitud contra un administrador. La autorización puede revocarse con `native_ledger revoke --ref "$REF" --reason 'motivo documentado'`. La revocación impide nuevas mediciones registradas y firmas; las firmas anteriores siguen siendo verificables, y el histórico muestra el estado de revocación local por separado. Una medición debe finalizar dentro de la vigencia. La revisión y firma pueden ser posteriores al vencimiento si la autorización no fue revocada.

5. Verificación independiente: exportar por canal confiable la clave pública con `attestation public-key <KEY_ID>` y fijar la huella SHA-256 SPKI de forma independiente. Ejecutar `native_ledger verify <BUNDLE> --public-key <PEM> --expect-key-id <KEY_ID>`. La firma acredita integridad de los bytes y el manifiesto respecto de esa clave, no la procedencia de red independiente, la veracidad de lo declarado, la vigencia jurídica, la atribución o la fecha certificada. El verificador independiente no consulta revocación. `history` comprueba la firma y el estado de clave registrado localmente; una clave revocada puede conservar una firma matemáticamente válida. Las fechas locales no tienen sello temporal confiable. Los registros de autorización previos a la firma dependen de la integridad de los archivos y el reloj local. No distribuir paquetes privados ni claves privadas.

## Web

`QMONITOR_PORT=55555 bash scripts/start.sh research` → `/native-ledger` (autenticado, conteos de archivos solamente). La verificación completa es CLI, no una operación HTTP. El portal PUBLIC conserva el catálogo agregado y no expone el nuevo registro. DEMO no accede al registro. El histórico no alimenta todavía el motor de métricas ni el dashboard público; esa integración exige una política de publicación separada.
