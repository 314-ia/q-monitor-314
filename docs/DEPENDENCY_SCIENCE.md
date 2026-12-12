# Q-MONITOR-314 v0.7.2 — Cryptographic Dependency Intelligence

Módulo privado, offline, descriptivo. No amplía alcance de medición ni publica datos. No califica instituciones ni calcula soberanía: una asociación IP/rango no demuestra quién opera la terminación TLS, quién desplegó PQC o quién controla el origen.

## Unidad y elegibilidad

Un dominio habilitado único del CSV actual; los dos hosts propios del piloto se contabilizan por separado solo si están fuera del catálogo. Se vuelve a verificar la firma ML-DSA-65 del paquete nativo local y su informe, el nombre del archivo, la clave local activa/retirada (no revocada) y la no revocación de la autorización. Se usa el último registro elegible dentro de la ventana inclusiva [corte − días, corte], incluso si es inconcluyente. Conflictos de clasificación a igual fecha se excluyen de los asociados. Una coincidencia de varios rangos de la misma etiqueta cuenta una vez; varias etiquetas implican conflicto. Las observaciones importadas y afirmaciones documentales no se mezclan. El catálogo y la confianza son actuales; las fechas no tienen sello independiente.

## Registro revisado

No se incluye ningún rango real ni se descargan fuentes. Utilizar el formato JSON de `daily_monitor provider-hint`: `schema` (entero 1), `reviewer`, `license_ref`, `source_url` HTTPS, `valid_from` y `valid_until` UTC ISO-8601 (máximo 90 días), `ranges` (1–20000 objetos con `provider` y `cidr`). El registro debe cubrir la fecha de la observación; no se inventa vigencia retroactiva. El operador debe validar fuente, licencia, vigencia y etiquetas canónicas, sin alias duplicados. Si reúne fuentes, `source_url` debe referenciar la documentación del registro consolidado y conservar su procedencia fuera del módulo. La huella fija integridad, no veracidad ni autorización. Rango global unicast, CIDR estricto. No hay búsqueda de DNS/WHOIS/ASN ni descargas. El resultado no contiene IPs ni transcripciones.

```
.venv/bin/python -m qmonitor.dependency_science status
.venv/bin/python -m qmonitor.dependency_science status --days 90
# Solo si existe un registro efectivamente revisado y su huella aprobada:
.venv/bin/python -m qmonitor.dependency_science status --registry instance/provider-ranges.json --expect-registry-sha256 "$REVIEWED_SHA256"
# Dashboard: colocar el registro revisado en instance/provider-ranges.json
QMONITOR_PROVIDER_REGISTRY_SHA256="$REVIEWED_SHA256" QMONITOR_PORT=55555 bash scripts/start.sh research
```

Sin la variable de entorno o argumentos explícitos no se lee ningún registro, aunque exista. Un registro inválido produce error, no resultados parciales. El portal research autenticado sirve `/dependency-science` en GET; demo 403, public 404. CLI permite `--as-of` UTC no futuro y `--days` 1–365. Las huellas aprobadas no deben calcularse automáticamente sobre un archivo sin revisión previa.

## Indicadores

Sea m el número de dominios con una coincidencia unívoca y n el número de dominios en el universo. Cobertura = 100 m/n. Sea n_i la cantidad de dominios asociados a la etiqueta i, p_i=n_i/m. HHI=10000 sum(p_i²); H=-sum(p_i log2 p_i) bits; número efectivo=2^H; CR1 y CR3 son las participaciones porcentuales de una y hasta tres etiquetas principales. Se calculan por separado para todos los asociados y para los asociados con intercambio híbrido observado (cobertura de esta segunda serie sobre todos los híbridos observados). Si m=0 los índices y participaciones son N/D; si n>0 la cobertura es 0%. HHI=10000 con un solo dominio asociado no implica dependencia sistémica. No se aplican umbrales regulatorios ni inferencia poblacional. Los segmentos por país/región/sector no son aditivos, por dominios compartidos.

Estados: MATCH, NO_MATCH, CONFLICT, NO_REGISTRY, OUTSIDE_REGISTRY_VALIDITY, INCONCLUSIVE, MISSING. NO_MATCH no implica ausencia de proveedor. Los cambios de IP/CDN/perfil, selección de dirección, registros incompletos, etiquetas alias y selección no probabilística sesgan el resultado. No se estiman cuotas de mercado ni causalidad. Datos privados, sin IA, no modifican estadísticas públicas.
