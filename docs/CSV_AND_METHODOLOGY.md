# Especificación preliminar 0.1.0

## Registro

Cabecera exacta de `examples/institutions.csv`. ID estable alfanumérico, guiones y guiones bajos, máximo 64; nombre, país, sector, titularidad, dominio sin esquema ni path, fuente oficial HTTPS opcional, enabled true/false, subsector opcional. UTF-8; coma; comillas CSV cuando corresponda. Países AR UY CL PY CO PE MX ES. Sectores BANKING FINTECH HEALTH ENERGY OIL_GAS GOV TELECOM TECH. Titularidad PUBLIC PRIVATE MIXED UNKNOWN. BANKING prevalece para entidades cuya actividad principal sea banca regulada; documentar excepciones. Un grupo y sus subsidiarias no son automáticamente la misma entidad. No usar estos resultados como censo si el marco de selección no lo permite.

## Evidencias

Todos los campos obligatorios. `institution_id` existente; `service` nombre de servicio público documentado (no dirección a sondear); `function` función criptográfica; `algorithm` ID exacto del catálogo `qmonitor/core.py`; `claim` tipo de afirmación; `attribution` THIRD_PARTY, INSTITUTIONAL, UNKNOWN; `observed_on` fecha ISO YYYY-MM-DD de la medición o documento (no la de descarga); `source_type` familia; `source_ref` ID o referencia inequívoca de la fuente; `excerpt` fragmento mínimo permitido o paráfrasis trazable; `license_ref` referencia de licencia o autorización para uso; `scope` alcance y límites concretos.

Funciones: KEY_ESTABLISHMENT, AUTHENTICATION, CERTIFICATE, SIGNATURE, TRANSPORT, SYMMETRIC, HASH, DNS, WEB_POLICY, GOVERNANCE. Tipos de fuente: LICENSED_DATASET, ACADEMIC_DATASET, PUBLIC_CERT_LOG, OFFICIAL_DOCUMENT, VOLUNTARY_SUBMISSION, PUBLIC_RECORD.

- NEGOTIATED: dato técnico de negociación efectiva; requiere dataset técnico. No confundir grupo aceptado/soportado con negociación efectiva.
- SUPPORTED: soporte de algoritmo documentado por medición existente; no equivale a NEGOTIATED.
- NOT_OBSERVED: solo si el método y alcance permiten concluir que no se observó PQC en ese servicio/función; algoritmo NONE. No inferir de una ausencia de campo ni de un único handshake clásico.
- CERT_ISSUED: registro público de emisión, no certificado desplegado ni firma negociada.
- DEPLOYMENT_REPORTED: declaración documental de adopción productiva; no prueba independiente de negociación. PILOT y PLANNED no cuentan como adopción.
- CONTEXT: dato contextual, no contribuye a POAR.

Ejemplo conceptual (no dato real): `ID,WEB,KEY_ESTABLISHMENT,X25519MLKEM768,NEGOTIATED,THIRD_PARTY,YYYY-MM-DD,ACADEMIC_DATASET,referencia,extracto,licencia,cliente a terminador TLS`. Reemplazar cada valor por evidencia verificable. Identificar el tramo; no asumir protección CDN-origen, core, APIs privadas u OT. Si no se puede demostrar proveedor/gestión, UNKNOWN. No asumir que un servicio sea propio porque no se detectó CDN. La revisión manual es un control de proceso, no una validación científica automática. No almacenar datos personales, secretos, IP internas ni hallazgos explotables.

## Métricas v0.1

N = instituciones habilitadas del catálogo filtrado. P = instituciones con al menos una negociación de PQC estandarizada vigente y aprobada, no contradictoria, en los servicios observados. POAR = P/N, N=0 → N/D. Es un mínimo observado en el catálogo, **no** una estimación de prevalencia nacional ni de toda adopción. P se distribuye en atribución institucional exclusiva, terceros exclusiva, o indeterminada/mixta. Los estados de soporte, declaración productiva, pilotos, planes y autenticación observada se cuentan aparte; pueden superponerse. Una institución con soporte PQC pero sin negociación confirmada puede quedar indeterminada. El indicador NOT_OBSERVED es limitado al alcance técnico revisado y no equivale a falta institucional de PQC. Conflictos de misma fecha para servicio/función no se contabilizan como positivos en ese servicio. Ventanas provisionales: 90 días técnico, 365 días declaraciones/pilotos/planes. Una observación posterior sustituye anteriores de misma función y servicio, aun si el método cambió: mejora futura, incorporar perfil de medición como dimensión. Las fechas de evidencia y decisiones limitan el cálculo; el registro institucional no está temporalmente versionado, por lo que no se reconstruye un catálogo histórico exacto. Los snapshots conservan los agregados tal como se calcularon. El hash verifica serialización normalizada, no origen, licencia ni verdad del dato.

## Límites jurídicos y publicación

El programa no implementa networking hacia instituciones ni hacia proveedores de datos. En esta etapa la obtención de evidencia es externa/manual y debe cumplir legislación, términos, licencias, privacidad y autorizaciones aplicables. No hay permiso implícito derivado de un NDA o del CSV. Prohibidos los escaneos, enumeraciones activas, descubrimiento de orígenes, acceso a sistemas restringidos, pruebas de autenticación, interceptación, OT. Para publicación, la exportación preliminar agrega celdas país-sector no superpuestas, con n>=10, positivos>=3 y restantes>=3; no elimina todo riesgo de inferencia. No generar rankings negativos individualizados. Revisión jurídica en las ocho jurisdicciones y licencia de cada fuente; publicar metodología, fecha, denominadores, limitaciones y conflicto de interés comercial de I-314. Sin dictamen jurídico ni auditoría de seguridad no lanzar el portal público.

## Próximo hito

Validar fuente PQC con cobertura suficiente y permiso de publicación, normalizar adaptadores de datasets importados localmente, añadir revisión de fuente/licencia y evidencia de atribución estructurada, ampliar taxonomía y pruebas de calibración, versionar universo y cohortes, desarrollar 13 dimensiones y métricas faltantes, después evaluar automatización mediante fuentes aprobadas. No introducir sondas directas sin decisión jurídica separada.
