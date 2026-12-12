# Q-MONITOR-314 v0.5.1 — Global Intelligence Architecture

## Instalación y alcance
Actualización sobre 0.5.0 R1 (plantilla de atestación corregida). El instalador verifica el código y prueba el payload antes de sustituir archivos. No modifica las bases SQLite durante la instalación; crea una copia privada de `instance/` si existe. Detener Flask y el scheduler antes de actualizar. No editar el CSV durante la operación.

Al siguiente arranque de cada modo, `core.init` añade la columna `region` a la tabla institucional si falta y completa la región de países anteriores. No modifica evidencias, revisiones, trabajos, snapshots ni firmas. Conservar el backup previo a cualquier migración. DEMO permanece separado de RESEARCH y conserva 672 registros ficticios y 376 positivos sintéticos.

## CSV
Cabecera histórica admitida; también `Region` o `region` al final o en cualquier posición, pero no ambas. Los 24 países del alcance inicial ampliado (23 del diagnóstico + Paraguay) tienen una región predeterminada. Se admiten códigos ISO alfa-2 del catálogo local de 249 entradas (incluye territorios). Para un país adicional, indicar explícitamente su región; las siguientes importaciones deben respetar la asignación previa. Las regiones iniciales son LATAM, EUROPA y ASIA. NORTH_AMERICA (excluyendo LATAM), AFRICA y OCEANIA están preparadas para ampliaciones. Rusia se mantiene en EUROPA como convención de investigación declarada. No se infiere geografía institucional por el TLD ni se consulta DNS.

Validar primero desde Institutional registry / Validar sin guardar. El preflight usa una copia SQLite en memoria y no cambia el catálogo original. Revisar el SHA-256, las cantidades por región, los dominios compartidos y las fuentes oficiales ausentes. La importación exige confirmación explícita de dominios compartidos; conservar todas las instituciones legítimas, no eliminar por coincidencia de dominio. El CSV real no está incluido en esta entrega: `examples/institutions.csv` de la instalación es propiedad del usuario, fuera de las listas de sobrescritura y hashes de baseline. Los datos de ejemplo incluidos en el payload son únicamente fixtures de distribución.

## Indicadores
El denominador sigue siendo el catálogo habilitado, no un censo. Países presentes y siete sectores configurados generan matrices dinámicas. Celdas sin catálogo: N/D. Si todas las instituciones son indeterminadas, la vista principal muestra N/D, no una inferencia de ausencia de PQC; los valores numéricos de las métricas base conservan su definición (positivos observados sobre el catálogo). Las regiones se agregan por registros institucionales, no por promedios de tasas nacionales. El número de dominios es un conteo de nombres normalizados, no de endpoints ni implementaciones criptográficas independientes. No hay transferencia automática de evidencia entre instituciones con el mismo dominio. Todavía no existe un nuevo ledger de activos ni adquisición deduplicada por dominio.

Los nuevos snapshots longitudinales congelan la región y las matrices regionales junto con la cohorte; cambian la versión de metodología longitudinal. Los snapshots antiguos conservan exactamente su payload y hash. La comparación entre cohortes o metodologías distintas no produce delta. La atestación ML-DSA-65 no cambia.

## Mapa
Geometrías Natural Earth 1:110m (dataset naturalearth_lowres incluido en los fixtures de pyogrio en el entorno de construcción), dominio público; transformación local a SVG equirectangular. Límites referenciales, no declaración de soberanía; no representa ubicaciones de instituciones ni rutas de red. Países sin geometría disponible se consultan desde filtros y tablas. Sin teselas, JavaScript remoto ni APIs cartográficas. Gris: no hay registros en la selección; azul grisáceo: catálogo sin resultado concluyente; azul más intenso: negociación observada según la tasa. Los puntos son centros representativos de polígonos, no servidores ni instalaciones.

## Gobernanza
La ampliación del catálogo no concede autorización de adquisición ni publicación. Las políticas de fuente y país permanecen sin cambios y deny-by-default: nuevas jurisdicciones requieren revisión individual. No se añade ninguna conexión de red. El mapa y los perfiles son privados en RESEARCH. No hay publicación automática. No se ha examinado el CSV real ni validado identidades o derechos de publicación.
