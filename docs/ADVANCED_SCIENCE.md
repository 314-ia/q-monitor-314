# Advanced Scientific Intelligence v0.7.0

## Metodología v1

Unidad de análisis: dominio habilitado único del CSV actual. El denominador no es el número de instituciones ni el universo mundial. El SHA-256 identifica la versión exacta del CSV. Estratos de país, región y sector son descriptivos; un dominio compartido puede aparecer en varios estratos, por lo que los totales no son aditivos. No se generan resultados institucionales.

Fuentes separadas: historial nativo local verificado y observaciones aportadas por operadores/propietarios, firmadas localmente y verificadas según v0.6.9. La firma de estas últimas no demuestra autenticidad de la captura. No se combinan fuentes ni se cuentan como equivalentes. La revisión documental importada debe corresponder al hash actual del catálogo; un cambio del CSV puede excluir importaciones antiguas. No se atribuye protección del origen ni despliegue a un proveedor.

Ventana inclusiva [corte − días, corte] en UTC (30 días por defecto, 1–365 admitidos). Se excluyen registros con firma inválida, clave no activa/retirada, autorización nativa revocada, fecha inválida, fuera del universo o fuera de ventana. Se usa el último registro elegible por dominio **en cada fuente**, incluso si el handshake es no concluyente. No se rellena con un resultado anterior. Clasificaciones contradictorias con misma fecha se degradan a indeterminadas. La confianza local se comprueba al ejecutar, no al corte histórico; fechas de observación no tienen sello temporal independiente. El comando no permite cortes futuros. Las evidencias importadas aún no tienen revocación individual en v0.6.9: esta limitación se conserva.

## Indicadores propuestos (no estándares)

Para cada fuente y estrato, N es el número de dominios del catálogo. H = intercambio híbrido PQC observado, C = intercambio clásico observado, M = autenticación ML-DSA observada, A = autenticación clásica observada. Las clasificaciones son específicas del perfil de cliente declarado, no una prueba de ausencia de soporte alternativo.

- MCI_exchange = (H+C)/N; MCI_authentication = (M+A)/N. Cobertura concluyente reciente, no adopción.
- PQAI_exchange_observed = H/(H+C); PQAI_authentication_observed = M/(M+A). Fracción observada **condicional al subconjunto concluyente**.
- PQAG_hybrid_with_classical_auth = número de dominios con H y A / número de dominios con H y autenticación concluyente. Brecha condicional de autenticación; no equivale a riesgo.
- Calidad: conteos de registros excluidos, antiguos, futuros, conflictos y dominios sin registro reciente; no se introduce un índice de confianza arbitrario.

Cada proporción se emite con numerador, denominador y porcentaje redondeado a cuatro decimales. Denominador cero => JSON null y N/D en pantalla. Cobertura 0/N sí es cero si N>0; adopción 0/0 no es cero. No se calculan intervalos de confianza, extrapolaciones ni rankings: muestra no probabilística, sesgos de selección, dominios compartidos y mediciones ausentes. Dependencia, migración temporal y soberanía requieren evidencia y metodología adicionales.

## Uso

```bash
.venv/bin/python -m qmonitor.advanced_science status
.venv/bin/python -m qmonitor.advanced_science status --days 30 --as-of 2026-12-08T20:00:00+00:00
```

`/advanced-science` requiere autenticación research; demo devuelve 403, public 404. La CLI imprime JSON privado; no redirigir a directorios públicos. Sin escritura del histórico, sin publicación, sin red y sin llamadas a IA. Se conserva el portal anterior, salvo etiqueta de versión. No es una encuesta de adopción mundial.
