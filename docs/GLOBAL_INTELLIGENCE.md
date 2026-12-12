# Global Intelligence Dashboard — v0.8.4
Ruta privada autenticada `/global-intelligence`, bloqueada en DEMO y ausente en PUBLIC. Usa CSV maestro habilitado, no el estado mutable del registro SQLite. Los totales pueden diferir si se modifican independientemente. No reemplaza el motor histórico. Los filtros de mapa y matriz se aplican a la misma selección; una celda vacía significa sin catálogo en esa selección, no necesariamente vacío global.

```bash
.venv/bin/python -m qmonitor.global_intelligence status
.venv/bin/python -m qmonitor.global_intelligence status --source imported --metric authentication --region LATAM --sector BANKING --days 30
QMONITOR_PORT=55555 bash scripts/start.sh research
```

Utiliza `advanced_science.select` y `cell` sin combinar fuentes. Las observaciones importadas son afirmaciones de propietarios u operadores autorizados, no capturas independientemente autenticadas. PQAI describe el subconjunto concluyente, MCI la cobertura sobre dominios catalogados, PQAG la brecha condicional. N/D indica denominador cero; cobertura puede ser 0% sin evidencia. No se infiere ausencia de PQC, adopción institucional o protección del origen. Dominios compartidos se deduplican dentro de cada selección, pero las celdas no son aditivas. Colores categóricos, no escalas de riesgo. Calidad de registros global, no solo del filtro.

HHI exclusivamente para asociaciones de IP en observaciones nativas sobre la selección actual, con registro de rangos revisado. No identifica al responsable del despliegue. Evidencia documental sigue en Scientific integration y no se mezcla con indicadores TLS. Confianza local actual, tiempos no sellados. PUBLIC conserva sus agregados aprobados y evidencia piloto independiente. Se aclaran celdas vacías, no se publican resultados nuevos. Sin adquisición nueva, red, IA ni cambios de claves, base o datos editables. Los estados positivos de las pruebas son sintéticos.
