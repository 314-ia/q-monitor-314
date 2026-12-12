# v0.6.6 — monitoreo periódico nativo

Piloto privado para los dos hosts propios del alcance anterior. Sin consultas al CSV, sin HTTP, sin IA, sin publicación ni firma automática. La autorización manual anterior no habilita el scheduler. Se requiere documentar permiso del titular y condiciones del alojamiento para una medición TLS 1.3 por día, por host, durante la vigencia indicada. No ampliar a terceros. Cada sesión utiliza el perfil existente, sin reintentos, ni fallback. La frecuencia de 24 horas se aplica a los intentos de este scheduler; no controla comandos manuales anteriores, por lo que el operador debe abstenerse de lanzar otras mediciones mientras esté activo. No es un registro inmutable; el reloj local y los permisos del usuario son supuestos de confianza.

## Activación (solo después de documentar permiso periódico)

```bash
cd /opt/q-monitor-314
.venv/bin/python -m qmonitor.daily_monitor status
read -r -p 'Nueva referencia de autorización periódica: ' REF
read -r -p 'Operador: ' OPERATOR
read -r -p 'Fundamento y alcance documentado: ' BASIS
.venv/bin/python -m qmonitor.daily_monitor authorize-periodic --host i-314.com --ref "$REF" --operator "$OPERATOR" --basis "$BASIS" --hours 168 --confirm-periodic-authorized
QMONITOR_ENABLE_DAILY=1 bash scripts/daily_tick.sh
```

La reserva de intento se escribe antes de abrir la sesión, con bloqueo exclusivo. Si se interrumpe no se repite en el mismo intervalo. Se conserva un archivo incompleto para diagnóstico. No se recuperan sesiones perdidas. Si hay planes vencidos/revocados no se mide. La revisión de autorización sucede nuevamente en el ledger. El plan usa una referencia nueva; se registra antes de medir. El límite se conserva entre referencias del mismo host. En caso de reloj retrocedido, se espera. Se recomienda comprobar NTP y espacio libre. Los planes, intentos y resultados se guardan en `instance/daily-monitor/`. Un error de integridad del almacén bloquea el tick; no borrar el journal para reintentar.

## Scheduler opcional

Solo después de validar manualmente el primer tick, como usuario del proyecto (no root):

```bash
mkdir -p ~/.config/systemd/user
cp examples/systemd/qmonitor-native-daily.{service,timer} ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now qmonitor-native-daily.timer
systemctl --user list-timers qmonitor-native-daily.timer
```

El timer revisa elegibilidad cada hora; la medición real ocurre como máximo una vez cada 24 horas por host. No habilitar si no existe autorización vigente. Sin sesión de usuario activa, la ejecución depende de la configuración de systemd del sistema. La instalación no copia ni activa unidades. Para detener:

```bash
systemctl --user disable --now qmonitor-native-daily.timer
systemctl --user stop qmonitor-native-daily.service
.venv/bin/python -m qmonitor.native_ledger revoke --ref "$REF" --reason 'Fin del piloto periódico'
```

## Revisión

La salida del tick devuelve el path del candidato. Verificar con `qmonitor.field_observation verify-report`, revisar el original y usar `qmonitor.native_ledger sign` con responsable y motivo explícitos, `--approve-private`. La clasificación de cambios `qmonitor.daily_monitor changes` compara únicamente informes firmados, válidos, sesiones exitosas y autorizaciones no revocadas localmente; por ahora compara clases de intercambio y autenticación, no cada parámetro TLS. El estado de candidatos cuenta intentos históricos, no pendientes actuales de firma.

## Asociación offline a un proveedor

`provider-hint` recibe un bundle firmado, la clave pública y huella confiables, y un JSON local revisado con su SHA-256. Esquema: `schema: 1`, `reviewer`, `license_ref`, `source_url` HTTPS, `valid_from`, `valid_until` UTC (máximo 90 días), `ranges` lista de objetos `provider`, `cidr`. No se incluyen rangos reales ni se descargan listas. La revisión/licencia son declaraciones del operador, no una validación jurídica automática. El registro debe ser aplicable a la fecha de la medición. El resultado indica asociación a un rango, conflicto o desconocido; no demuestra quién termina TLS ni quién opera o implementa PQC. No se modifica ni firma el resultado original. Uso privado:

```bash
.venv/bin/python -m qmonitor.daily_monitor provider-hint BUNDLE --public-key PUB --expect-key-id HUELLA_CONFIABLE --registry RANGOS.json --expect-registry-sha256 SHA256_REVISADO
```

No hay cambios en las bases SQLite, catálogo ni resultados públicos.
