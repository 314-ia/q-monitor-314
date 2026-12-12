# Temporal Cryptographic Intelligence v0.7.1

Análisis privado, offline, de pares de observaciones. No ejecuta conexiones ni campañas, no modifica el registro ni publica resultados. Usa la misma validación local de firmas, claves, alcance, catálogo y revisiones de v0.7.0. La historia importada sigue sin revocación individual; no se combina con evidencia nativa. Además se separan las dos categorías de procedencia importada (propietario y operador autorizado). No se certifica identidad del operador ni uniformidad del entorno efectivo de medición.

## Método v1: ventanas adyacentes y cohorte emparejada

Para fecha de corte T, longitud d (1–180 días; 30 por defecto), se usa base [T−2d,T−d) y reciente [T−d,T], UTC. El límite común pertenece solo a la ventana reciente. Universo: dominios únicos habilitados del CSV **actual**, identificado por su SHA-256; no reconstruye el catálogo pasado. Para cada dominio y fuente se selecciona el último registro elegible de cada ventana (si hay empate contradictorio, indeterminado); un último registro no concluyente no se rellena con otro más antiguo. Se excluyen fechas inválidas/futuras, firmas no válidas, claves revocadas, autorización nativa revocada y observaciones importadas fuera de la revisión del catálogo actual. La confianza se evalúa ahora, no históricamente; fechas no selladas de forma independiente. Ambas fuentes usan el perfil de oferta TLS 1.3 X25519MLKEM768:X25519 validado o declarado por sus motores anteriores, sin garantía de comparabilidad de ruta, región, software o configuración efectiva.

Por dimensión (intercambio y autenticación), matriz 4×4 de estados base→reciente: MISSING (sin registro elegible), INDETERMINATE, CLASSICAL_OBSERVED, PQC_OBSERVED (híbrido para intercambio, ML-DSA para autenticación). Cada dominio cuenta una sola vez. Los estratos de región, país y sector no son aditivos si hay dominios compartidos.

Sea CC, CP, PC, PP el número de pares concluyentes clásico→clásico, clásico→PQC, PQC→clásico y PQC→PQC. P = CC+CP+PC+PP; N = dominios de referencia.

- Cobertura emparejada: 100 P/N.
- Proporción PQC base y reciente en la **misma cohorte**: 100(PC+PP)/P y 100(CP+PP)/P.
- Cambio neto descriptivo (pp): 100(CP−PC)/P.
- Normalización por 30 días: cambio neto ×30/d. Es la diferencia entre proporciones de ventanas con fechas de corte separadas d días, no velocidad instantánea, predicción ni tiempo hasta migración. Las observaciones individuales pueden estar separadas por duraciones diferentes.
- Proporción de cambios clásico→PQC entre los clásicos de base: 100 CP/(CC+CP); reverso 100 PC/(PC+PP). No significa que el servicio abandonó o implementó un algoritmo de forma permanente.

Denominador cero = null/N/D, no cero. Si P>0 y CP=PC, cambio neto cero incluso si hubo cambios en ambas direcciones. Diferencias de selección, IP, CDN, configuración y cliente pueden explicar cambios. No se generan estimaciones de población, causalidad, intervalos de confianza ni atribución institucional. Es un indicador descriptivo propuesto, no un estándar ni un índice validado de migración poblacional. Sin datos suficientes, N/D.

## Uso

```bash
.venv/bin/python -m qmonitor.temporal_science status
.venv/bin/python -m qmonitor.temporal_science status --days 60
.venv/bin/python -m qmonitor.temporal_science status --days 30 --as-of 2026-12-08T20:00:00+00:00
```

Cortes futuros rechazados por CLI. JSON privado incluye matrices por fuente, dimensión y estrato; dashboard privado `/temporal-science` muestra totales y matrices globales. Public 404; demo 403. No redirigir salidas a directorios públicos. La normalización no debe utilizarse para extrapolar tasas de adopción mundial.
