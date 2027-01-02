# Q-MONITOR-314 · Observatorio de adopción post-cuántica

[English](README.md) · **Español**

[![licencia: MIT](https://img.shields.io/badge/Licencia-MIT-yellow.svg)](LICENSE)
[![python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![OpenSSL](https://img.shields.io/badge/OpenSSL-3.5%2B-721412.svg)](https://www.openssl.org/)
[![TLS 1.3](https://img.shields.io/badge/TLS-1.3-0F62FE.svg)](https://www.rfc-editor.org/rfc/rfc8446)
[![ML-KEM](https://img.shields.io/badge/ML--KEM-NIST%20FIPS%20203-529a63.svg)](https://csrc.nist.gov/pubs/fips/203/final)
[![pruebas](https://img.shields.io/badge/pruebas-645%20correctas-brightgreen.svg)](#correr-las-pruebas)
[![reproducible](https://img.shields.io/badge/cifras-reproducibles-5c8ec9.svg)](REPRODUCIR.txt)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25885826.svg)](https://doi.org/10.5281/zenodo.25885826)

**[Tablero en vivo](https://qmonitor.i-314.com/?lang=es)** · **[Chequee su propio sitio](https://qmonitor.i-314.com/check/?lang=es)** · **[Reproducir las cifras](REPRODUCIR.txt)** · **[Datos abiertos](reproduce/published/)** · **[Lista de objetivos](reproduce/targets.csv)**

> Las cifras describen **sitios web públicos, no organizaciones**. Parte de lo observado lo activa la infraestructura compartida que sirve al sitio, no la institución que está detrás. No se publica el resultado de ninguna institución, ni acá ni en el tablero, con una excepción: una [insignia](#chequee-su-propio-sitio) muestra el resultado de un solo sitio porque lo pidió quien controla su DNS. Ver [Qué se puede afirmar y qué no](#qué-se-puede-afirmar-y-qué-no).

¿Qué criptografía post-cuántica negocian **hoy** los sitios web públicos de bancos, fintech, hospitales, gobiernos y empresas de energía y telecomunicaciones? Q-MONITOR-314 se lo pregunta a cada sitio directamente: abre una conexión TLS, ofrece los intercambios de claves post-cuánticos con ML-KEM junto a los clásicos y anota cuál elige el servidor.

Este repositorio contiene el motor de medición del observatorio y todo lo necesario para **repetir la medición y comprobar las cifras publicadas por tu cuenta**.

**¿Y su propio sitio?** Quien controla su DNS puede [ver qué negocia hoy](https://qmonitor.i-314.com/check/?lang=es). El resultado se le muestra solo a quien lo pidió: no se guarda y no entra en ninguna cifra, salvo que pida una insignia para mostrarlo. Más en [Chequee su propio sitio](#chequee-su-propio-sitio).

## Cómo funciona la medición

<p align="center">
  <img src="assets/como-funciona-la-medicion.svg" width="100%" alt="Animación de la medición. Se envía un saludo TLS al sitio web público de una institución, ofreciendo los grupos post-cuánticos ML-KEM junto a los clásicos. El grupo que elige el servidor es la medición. Un grupo con ML-KEM cuenta como intercambio de claves post-cuántico. La dirección que respondió distingue infraestructura compartida de una dirección no compartida. Solo se publican agregados.">
</p>

La animación se vuelve a dibujar con las cifras publicadas cada vez que cambian; la fecha de corte está arriba a la derecha. El mismo recorrido, paso a paso:

```mermaid
sequenceDiagram
    autonumber
    participant L as Lista de objetivos<br/>(reproduce/targets.csv)
    participant C as Colector<br/>(cliente OpenSSL 3.5)
    participant W as Sitio web público<br/>(puerto 443)
    participant K as Clasificador
    participant A as Agregador

    L->>C: un sitio por vez, cada 3 segundos
    C->>W: ClientHello, TLS 1.2 y 1.3<br/>ofrece los grupos ML-KEM y grupos clásicos
    W->>C: ServerHello con el grupo que eligió,<br/>certificado y firma del saludo
    Note over C,W: una sesión · sin solicitudes web · sin inicio de sesión · sin reintentos
    C->>K: grupo negociado, esquema de firma,<br/>identidad verificada, dirección que respondió
    Note over K: grupo con ML-KEM: intercambio post-cuántico<br/>X25519, P-256, P-384 o TLS 1.2: clásico<br/>sin verificar o sin decodificar: indeterminado
    K->>A: último resultado de cada sitio, últimos 30 días
    Note over A: infraestructura compartida o dirección no compartida<br/>totales por país e industria<br/>los segmentos chicos se retienen
    A->>A: agregados publicados (JSON y CSV)
```

Lo que distingue al método: **no escanea, pregunta una vez**. Un solo saludo, el mismo primer paso que da cualquier navegador, alcanza para saber qué negocia el servidor. Y el resultado se separa según quién lo activó más probablemente, porque un proveedor que enciende el grupo híbrido para todos sus clientes dice poco de cada cliente.

## Qué muestra el tablero

<!-- figures:begin · se reescribe desde reproduce/published/qmonitor-tls-aggregates.json cada vez que se actualiza el tablero -->
Corte del 2027-01-02: 11.766 instituciones, 11.612 sitios web, 69 países, 8 industrias. 9.246 sitios tienen una medición concluyente; los porcentajes son sobre esos.

| Qué negoció el sitio | Sitios | Proporción |
|---|---|---|
| ✳️ Intercambio de claves post-cuántico en una **dirección no compartida**: posiblemente un despliegue propio de la institución | 1.716 | **18,6%** |
| 🔷 Intercambio de claves post-cuántico en **infraestructura compartida**: por lo general lo activó un proveedor para todos sus clientes | 3.664 | **39,6%** |
| Solo intercambio de claves clásico, o sin TLS 1.3 | 3.866 | **41,8%** |
| Autenticación post-cuántica (firma ML-DSA en el saludo) | 0 | 0,0% |
<!-- figures:end -->

El tablero se actualiza todas las noches, y esta tabla con él. Las cifras por país e industria están en [qmonitor.i-314.com](https://qmonitor.i-314.com/?lang=es) y en sus archivos de datos abiertos.

## Chequee su propio sitio

En [qmonitor.i-314.com/check](https://qmonitor.i-314.com/check/?lang=es), quien controla el DNS de un sitio web puede ver qué negocia hoy ese sitio: si el intercambio de claves es post-cuántico, con qué clave prueba su identidad y cómo queda frente a las fechas de transición de NIST. El control se demuestra con un registro TXT en el DNS; sin él, el sitio no se contacta.

La misma página también trabaja sin contactar nada: lee un certificado pegado de un sistema interno, muestra un ejemplo de resultado, dice el próximo paso de cada resultado, imprime un resultado o lo guarda como PDF, y calcula el margen de una migración frente a los plazos oficiales. Todo eso corre en el navegador y no envía nada.

Es un chequeo rápido, aparte de la medición que sostiene las cifras de arriba: lo que negocia un sitio se le muestra a quien lo pidió, no se guarda y no entra en ninguna cifra. El código, sus resguardos y sus pruebas están en [`self-check/`](self-check/) (documentación en inglés).

Quien hizo el chequeo puede además pedir una **insignia**: una imagen chica que nombra el sitio, dice cómo es su intercambio de claves y da el día en que se midió por última vez, para mostrarla en las páginas o el repositorio del propio sitio. Es el único resultado de un sitio individual que se muestra al público. Para una insignia el servicio guarda el nombre del sitio, el valor de su registro TXT y su último resultado, y vuelve a medir el sitio una vez por día mientras el registro esté en su DNS; después de tres días seguidos sin el registro, todo eso se elimina. Una insignia dice «checked», no «verified», y no entra en ninguna cifra.

## Qué se puede afirmar y qué no

- **Un sitio web con PQC no es una organización que migró.** La medición ve la puerta de entrada pública. Los sistemas internos, las API, el correo, las VPN y los datos guardados no se miden.
- **La proporción no compartida es un techo, no un conteo.** «Dirección no compartida» incluye proveedores que el catálogo no puede detectar, así que sobrestima los despliegues propios de las instituciones.
- **Un sitio sin PQC no es inseguro por eso.** TLS 1.3 clásico es hoy la norma. La pregunta que responde el grupo híbrido es por los datos que se graban ahora y se descifran más adelante.
- **Dos claves, un punto de medición, un intento.** Desde el 2 de enero de 2027 (motor 0.9.22) un solo saludo admite TLS 1.2 y 1.3 y nombra seis grupos ML-KEM, híbridos y puros, con claves para X25519MLKEM768 y X25519. Un servidor que pone ML-KEM puro al mismo nivel que un grupo clásico toma la clave clásica y se lee como clásico. Un sitio que negocia TLS 1.2 con certificado válido cuenta como clásico: antes de esa fecha la mayoría de esos sitios quedaba sin resultado, así que la proporción de sitios web con PQC baja unos tres puntos a medida que se los vuelve a medir, sin que ningún sitio haya cambiado. Desde el 3 de enero de 2027 (motor 0.9.23) un dominio cuya dirección nunca abre el puerto 443 se busca en `www.`, siempre en una sola sesión; antes quedaba sin resultado. Los sitios que bloquean la red del cliente, demoran o no pasan la validación del certificado son «sin resultado», no «sin PQC». Una parte importante del catálogo no tiene medición concluyente: el tablero muestra la cobertura de cada segmento.
- **El catálogo es una lista, no una muestra.** Está curado por país e industria y crece todas las noches. Las cifras describen la lista; no estiman la adopción en todas las organizaciones.
- **Solo agregados.** Los segmentos con menos de cinco sitios concluyentes se retienen; un país entra en las cifras publicadas cuando 25 de sus sitios tienen medición concluyente, y una industria que se suma después cuando la tienen 100 (`minimum`, `country_minimum` y `sector_minimum` en el JSON publicado). A las instituciones de un segmento con resultado uniforme ni siquiera se las nombra.

## Reproducir las cifras

La guía completa es **[REPRODUCIR.txt](REPRODUCIR.txt)** ([REPRODUCE.txt](REPRODUCE.txt) en inglés). En resumen:

```bash
git clone https://github.com/314-ia/q-monitor-314.git
cd q-monitor-314
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt

# 1. ¿Está todo? OpenSSL 3.5+, certificados, lista de objetivos
.venv/bin/python reproduce/reproduce.py check

# 2. Medir un país (o --industry BANKING, o sin opción: la lista entera)
.venv/bin/python reproduce/reproduce.py measure --country AR

# 3. Calcular los indicadores con el código que arma el tablero
.venv/bin/python reproduce/reproduce.py aggregate

# 4. Lo tuyo contra las cifras publicadas
.venv/bin/python reproduce/reproduce.py compare
```

- Hace falta Linux, Python 3.11+ y **OpenSSL 3.5 o posterior**. Ninguna cuenta, ninguna clave.
- Un país lleva minutos. La lista entera lleva varias horas, unos seis segundos por sitio: uno por vez, cada tres segundos, nunca dos veces.
- La lista de objetivos y la copia de las cifras publicadas que están en este repositorio se actualizan cada vez que se actualiza el tablero. Corré `git pull` antes de medir.
- Esperá números cercanos, no idénticos: los sitios cambian y el lugar desde donde se mide importa. La guía explica cada fuente de diferencia y cuánto pesa.

Comprobado el 12 de diciembre de 2026: corriendo los dos últimos pasos sobre los registros del propio observatorio para los sitios de la lista, todos los países, industrias y regiones dieron exactamente lo publicado, salvo los que incluyen sitios que no están en la lista de objetivos. La guía explica qué sitios faltan y por qué.

## Contenido

| | |
|---|---|
| [`reproduce/`](reproduce/) | `reproduce.py` (check, measure, aggregate, compare), la lista de objetivos y una copia de los agregados publicados |
| [`qmonitor/`](qmonitor/) | El motor. El colector es [`public_tls_pilot.py`](qmonitor/public_tls_pilot.py); el clasificador, [`native_observation.py`](qmonitor/native_observation.py); la selección del último resultado de cada sitio, [`public_pilot_science.py`](qmonitor/public_pilot_science.py) |
| [`public-edition/`](public-edition/) | [`generate.py`](public-edition/generate.py): cómo se calculan los indicadores publicados (infraestructura compartida, umbrales, qué se retiene). `edge_networks.json`: los rangos de direcciones que publica un operador de red de borde, usados para reconocer infraestructura compartida; su fecha `retrieved`, repetida en el JSON publicado, es cuándo se descargaron esos rangos, no cuándo se midieron los sitios |
| [`tests/`](tests/) | 645 pruebas del motor, sin red o contra un servidor local |
| [`docs/`](docs/) | Notas de diseño de cada módulo, en el orden en que se escribieron |
| [`catalog-growth/`](catalog-growth/) | Cómo crece el catálogo y cómo se renuevan las mediciones dentro de un cupo diario |
| [`scripts/`](scripts/) | Los envoltorios con los que el observatorio corre sus campañas revisadas |
| [`self-check/`](self-check/) | El chequeo del sitio propio: la prueba por DNS, un saludo TLS 1.3 armado a mano que lee el intercambio de claves sin OpenSSL 3.5, el servicio y su página, y la insignia de un sitio |
| [`assets/`](assets/) | La animación de arriba, en los dos idiomas, y el programa que la dibuja a partir de las cifras publicadas |

**No está en este repositorio:** las claves de firma y el historial firmado del observatorio, ningún resultado por sitio, las páginas del tablero público (la del chequeo del sitio propio sí está) ni los programas que operan sus servidores.

### Correr las pruebas

```bash
.venv/bin/python -m unittest discover -s tests
(cd self-check && python3 -B -m unittest -q test_check.py)      # el chequeo del sitio propio: solo biblioteca estándar
```

## Medición responsable

El colector abre una sesión TLS por sitio y no envía nada más. Si repetís la medición, mantené la pausa y la pasada única. Quien opera un sitio y quiere que quede afuera, o que se revise un resultado, puede escribir a **contact@i-314.com** desde una dirección de la institución; un sitio excluido no vuelve a contactarse y sale de las cifras y de las listas.

## Cómo citar

El paper del método, versión 1.1 de enero de 2027. Describe el método del motor 0.9.22 (commit `a450645`); los resultados que informa tienen corte al 14 de diciembre de 2026 (commit `d341dd3`). El PDF también está en [`research/`](research/). Todas las versiones: [doi:10.5281/zenodo.25216930](https://doi.org/10.5281/zenodo.25216930).

```bibtex
@techreport{brana2027qmonitor,
  author      = {Bra{\~n}a, Juan Pablo},
  title       = {{Q-MONITOR-314}: An Open, Reproducible Method for Measuring Post-Quantum Key Exchange on Institutional Websites, and the Effect of Shared Infrastructure},
  institution = {I-314, Research Division},
  type        = {Technical report},
  number      = {Version 1.1},
  year        = {2027},
  publisher   = {Zenodo},
  doi         = {10.5281/zenodo.25885826},
  url         = {https://doi.org/10.5281/zenodo.25885826}
}
```

El software y los datos abiertos:

```bibtex
@misc{i314qmonitor2026,
  author       = {{I-314 S.A. Research Division}},
  title        = {Q-MONITOR-314: Global Post-Quantum Cryptography Observatory},
  year         = {2026},
  howpublished = {Software and open data},
  url          = {https://qmonitor.i-314.com},
  note         = {Code: https://github.com/314-ia/q-monitor-314}
}
```

Los datos abiertos, como copia fechada de los agregados publicados bajo CC BY 4.0: [doi:10.5281/zenodo.25640305](https://doi.org/10.5281/zenodo.25640305) (todas las versiones; el corte del 25 de diciembre de 2026 es [10.5281/zenodo.25640306](https://doi.org/10.5281/zenodo.25640306)).

## Licencia

MIT: ver [LICENSE](LICENSE). La geometría del mapa en `qmonitor/static/` proviene de Natural Earth (dominio público). La lista de objetivos y los agregados publicados se ofrecen tal como están, sin garantía; no son una calificación de ninguna institución.

## Autores

[I-314 S.A.](https://i-314.com) · División de Investigación

## Relacionado

- [¿Qué es la criptografía post-cuántica?](https://i-314.com/post-quantum-cryptography-es.html): guía práctica de la amenaza, los estándares de NIST y los plazos.
- [Q-MONITOR-314 ya es citable](https://i-314.com/article-qmonitor-citable-es.html): datos abiertos, código abierto y un DOI.
- Servicios de I-314 para las organizaciones que quieran actuar sobre estas cifras: [migración post-cuántica](https://i-314.com/pqc-migration-es.html) y [CBOM y pentesting criptográfico](https://i-314.com/cryptographic-security-testing-es.html).
