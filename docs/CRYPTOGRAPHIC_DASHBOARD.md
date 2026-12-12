# Q-MONITOR-314 v0.9.14 — Cryptographic Intelligence Dashboard

## Uso privado

En Research (puerto local 55555), el inicio `/` presenta evidencia TLS del almacén firmado `instance/public-tls-pilot`, el mismo que utiliza la campaña FINTECH. Elegir país, región e industria y aplicar filtros. Acceso directo a `/` con `?sector=FINTECH`. La vista histórica se conserva en `/?view=legacy`. Scientific Integration, Global evidence map y las demás vistas conservan sus metodologías independientes; no se combinan fuentes ni se publica automáticamente. Demo y Public no reciben estas nuevas vistas privadas.

## Metodología y denominadores

Se usa el CSV maestro vigente, su hash exacto, las observaciones verificadas por `verified_history`, ventana de 30 días, fecha de corte UTC y la misma selección de registros más recientes que utilizaba `public_pilot_science`. Una observación fallida más reciente no se reemplaza por un éxito previo. Conflictos simultáneos de parámetros permanecen indeterminados. Detalles de certificado se omiten cuando el último registro no es inequívoco. Los segmentos deduplican por dominio; no son aditivos entre segmentos con dominios compartidos.

- **PQC híbrido observado:** dominios con intercambio híbrido / dominios con intercambio concluyente.
- **PQC híbrido confirmado / catálogo:** dominios con intercambio híbrido / dominios del catálogo habilitado en selección. No imputa negativos a los indeterminados; es fracción confirmada sobre catálogo.
- **Cobertura concluyente:** dominios con intercambio concluyente / dominios del catálogo habilitado.
- **Autenticación ML-DSA:** dominios con ML-DSA observado / dominios con autenticación concluyente; el denominador de autenticación puede ser diferente al de intercambio.
- **Algún PQC observado:** unión de dominios con intercambio híbrido o autenticación ML-DSA, sin doble conteo. No incluye inferencia por certificados o declaraciones de terceros.
- **Entradas institucionales asociadas:** entradas habilitadas del catálogo asociadas a dominios con algún PQC observado / entradas del catálogo en selección. No prueba despliegue institucional ni representa un censo de empresas.
- **Certificados hoja únicos:** hashes DER distintos entre los últimos registros inequívocos con certificado verificable dentro de la ventana.

El mapa, las tablas y la matriz muestran la tasa condicional de intercambio híbrido. N/D significa denominador cero. 0% observado requiere evidencia concluyente; dominios sin registro reciente y con registro indeterminado se muestran separados. El mapa indica asociaciones del catálogo y no ubicación de infraestructura. No se infiere protección del origen, atribución a una empresa, protección end-to-end ni población nacional. Los resultados dependen del perfil TLS ofrecido y del estado local de confianza. No hay sellado temporal independiente ni verificación de revocación del certificado remoto. No se interpreta la firma de handshake como firma del certificado.

## Explorador y exportación

Búsqueda local por nombre, ID o dominio; detalle de algoritmo, huella SHA-256 y vigencia del certificado. El CSV de Research exporta todos los dominios de la selección geográfica/sectorial, incluidos indeterminados y sin observación, con denominación institucional, estados y parámetros; el texto de búsqueda solo filtra la tabla paginada. CSV privado, no apto para publicación sin revisión. Los campos potencialmente interpretables como fórmulas se escapan. No se exportan IP, claves ni secretos de sesión. No se descargan certificados nuevos ni se modifica el almacén.

## Instalación

Actualización incremental desde v0.9.13.5. Detener los tres servicios locales antes de instalar. El instalador verifica la baseline y payload, ejecuta regresión con `.venv`, realiza backup y solo copia los archivos de presentación, agregación, documentación y pruebas especificados. No modifica el código de adquisición, el catálogo, las políticas, las bases existentes ni los registros de evidencia. Logs de instalación: `logs/installation`. Reiniciar Research al finalizar.

La regresión incluye pruebas de cobertura, denominadores, duplicados, filtros, nuevos fallos, conflicto, CSV, renderizado Jinja y acceso privado. En el entorno de preparación no estaba instalado Flask; las pruebas de rutas se ejecutarán con la dependencia existente durante la instalación. Los valores reales se calculan al abrir la aplicación: no se incorporaron resultados de ejemplo en la interfaz ni en el almacén.
