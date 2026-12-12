# v0.8.9 — Documentary Scientific Metrics (private)

Objetivo: admitir declaraciones PQC sin inventar algoritmo o función y calcular cobertura documental por institución, separada de TLS. No hay adquisición automática, conexiones a objetivos, IA, cambios de política, aprobaciones automáticas ni publicación.

## Uso

`python -m qmonitor.scientific_integration status` y la pantalla privada `/scientific-integration` muestran el nuevo bloque `documentary.metrics` (ventana documental de 365 días, independiente de `--days` para TLS). No cambia el dataset firmado público ni el formato de las estadísticas técnicas. El campo `documentary.states` mantiene los conteos de inventario anteriores; los nuevos indicadores son más restrictivos.

### Ingesta documental

Con aprobación real de fuente y jurisdicción en `instance/sources.json`, conservar original y método de extracción. Usar `docs/DOCUMENT_ACQUISITION.md`. No habilitar fuentes a partir de un ejemplo. Para un documento que realmente acredita una declaración PQC pero no especifica el algoritmo, usar `--algorithm PQC_UNSPECIFIED --function UNSPECIFIED` en `document_acquisition prepare`. No usar este código para un documento que solo menciona computación cuántica, QKD, una recomendación genérica, una negación o una actividad de un tercero. Se requiere revisión humana del alcance exacto, extracto literal y evidencia de identidad. Es una clasificación documental, no algoritmo criptográfico. La importación rechaza esta categoría con claims técnicos o atribución distinta de UNKNOWN.

Tras preparar la declaración, encolar el claims.json, ejecutar un tick offline y aprobar explícitamente en Evidence Ledger solo después de verificar el original, procedencia, fecha y derechos. Un registro pendiente no entra en el indicador. Conservá también review.json; la verificación del vínculo no acredita todavía el recibo particular de preparación. No trasladar evidencia genérica a las métricas técnicas. Los contadores heredados de pilotos y planes pueden incluir declaraciones sin algoritmo especificado; el contador de despliegues PQC heredado sigue limitado a algoritmos identificados.

## Criterios y denominadores

- Universo: IDs habilitados en el CSV maestro. Cruce exacto con identidad, país, región, sector y dominio en SQLite. No propagar a otras instituciones del mismo dominio.
- Elegibilidad: revisión aprobada, fecha de observación y de importación/revisión no futuras, antigüedad <=365 días, hash de fila, archivo local reproducible, extracto literal, identidad, referencia y fecha vinculados. Solo familias HYBRID/PQC_KEM/PQC_SIG o DOCUMENTARY_UNSPECIFIED. La política actual debe autorizar `document_file`, el país y host exactos, mantener licencia y coincidir íntegramente con el hash archivado. Cambios incluso ajenos a la fuente pueden requerir reingesta; no se borra historial. La evaluación de política es actual, no retrospectiva.
- `documentary_coverage`: instituciones con >=1 declaración elegible / instituciones habilitadas de la selección. Cero cobertura no indica cero adopción. Si el denominador es cero, el porcentaje es null.
- `claims`: conteos de instituciones distintas para cada tipo; pueden superponerse (p. ej. piloto y plan en la misma institución). Nunca sumar categorías como instituciones únicas. `with_named_pqc_algorithm` cuenta IDs con al menos una declaración elegible que identifica algoritmo reconocido.
- `overall`, `strata` (región, país, sector) y `country_sector` son agregados privados. No estiman población, penetración de mercado, madurez ni seguridad de un dominio. No se mezclan con MCI/PQAI/PQAG ni se publican por science_release. No hay ponderaciones, intervalos de confianza ni atribución automática. La verificación de un hash local no acredita autenticidad, licencia ni fecha externa.

## Próximos hitos

Validar con expediente documental real, medición nativa propia y aportes técnicos de titulares autorizados. Evaluar después publicación separada de agregados documentales con revisión de derechos y supresión. El piloto propio fuera del catálogo no entra en indicadores de sus 3.673 dominios. No crear autorizaciones ficticias, no incorporar casos de prueba en RESEARCH y no ejecutar campañas activas sobre el catálogo.

## R1: calendario UTC

Todas las fechas de corte diarias de la evidencia, políticas de adquisición y DEMO se interpretan en UTC, igual que los registros de importación y revisión. El corte explícito `as_of` es un día UTC inclusivo. Las fechas originales aportadas se conservan; no se reescriben registros ni snapshots históricos. Se añadió una regresión con reloj fijo en el cambio de día UTC. Los fixtures usan el calendario UTC del motor sin cambiar sus expectativas. Revisar por separado snapshots históricos generados durante la discrepancia entre fecha local y UTC.
