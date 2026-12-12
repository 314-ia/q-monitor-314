# v0.6.8 — Controlled Global Scaling: readiness

Fase offline de preparación, no una campaña de medición. No modifica el motor de campo (limitado a los dos hosts propios), ni el scheduler, ni el portal público, ni el CSV. Cero IA. Los registros habilitados en el CSV no son autorizaciones. Un historial firmado acredita integridad/autenticidad local, no una fecha certificada ni cobertura actual.

## Estado

Desde la raíz del proyecto, modo research:

```bash
.venv/bin/python -m qmonitor.campaign status --csv examples/institutions.csv
```

Revalida el catálogo en SQLite en memoria, sin escribirlo ni importarlo en la base científica. Cruza por hostname exacto con observaciones firmadas, válidas, exitosas y no revocadas localmente. Mide cobertura histórica de dominios, no adopción, no cobertura institucional. Los hosts fuera del catálogo no alteran sus métricas. Los dominios por segmento pueden repetirse entre segmentos; no sumar sus totales. La página administrativa `/campaign-readiness` muestra estos agregados; usa el CSV maestro local, no la base research ni el catálogo público previamente publicado. No está disponible en PUBLIC o DEMO.

## Revisión documental del piloto

Opcional: preparar un JSON local de revisión de 1–10 dominios seleccionados manualmente. No se genera una lista de objetivos ni se habilita red. Esquema estricto:

- `schema`: `qmonitor-campaign-review-v1`
- `catalogue_sha256`: hash de la versión exacta del CSV.
- `reviewer`: responsable real de revisión.
- `items`: lista de objetos con `domain` (exacto, normalizado), `institution_ids` (todos los IDs vinculados al dominio, incluso deshabilitados), `reference` (referencia documental única no provisional), `basis` (alcance documentado), `hosting_review` (revisión del alojamiento), `jurisdiction_review` (objeto con un texto de revisión por cada código país asociado), `valid_from`, `valid_until` (UTC, vigencia actual, máximo 30 días).

Solo después de realizar esas revisiones, registrar el documento:

```bash
.venv/bin/python -m qmonitor.campaign record-review --csv examples/institutions.csv --review /ruta/al/documento-revisado.json --confirm-review-record
```

Almacena un artefacto privado con SHA-256, permisos restrictivos y sin sobrescritura en `instance/campaign-review/`. Los textos son declaraciones del operador, no una certificación jurídica ni autorización ejecutable; no se verifica externamente su veracidad. No firma, programa, publica ni mide. No se debe alimentar el scheduler con estos artefactos. Para una eventual ampliación activa se necesita una decisión separada sobre alcance, permisos y método; las evidencias externas no deben convertirse en resultados públicos automáticamente.
