#!/usr/bin/env python3
"""Q-MONITOR-314 · crecimiento del catálogo (cola de altas).

Recibe propuestas de instituciones nuevas, las valida con las mismas reglas que el motor, garantiza que no
dupliquen nada de lo que ya existe y admite cada día un cupo acotado en una cola. Nunca escribe el catálogo
maestro (examples/institutions.csv): `build-edition` arma la edición siguiente en un archivo aparte, y activarla
es un paso manual, con las campañas detenidas, porque cada medición firmada está atada al hash del catálogo.

Solo biblioteca estándar, compatible con Python 3.9+: corre igual en la estación y en la VM. El motor se importa
únicamente en `index` y `build-edition`, que se ejecutan en la estación.
"""
import argparse
import collections
import contextlib
import csv
import datetime
import fcntl
import hashlib
import io
import ipaddress
import json
import os
import re
import socket
import sys
import unicodedata
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SCHEMA = 'qmonitor-catalog-growth-v1'
MASTER_FIELDS = ['institution_id', 'institution_name', 'country', 'sector', 'ownership', 'domain', 'official_source', 'enabled', 'subsector', 'Region']
FIELDS = ['domain', 'institution_name', 'country', 'sector', 'ownership', 'subsector', 'region', 'evidence_url', 'evidence_note', 'category', 'batch', 'received_on', 'status_on', 'reason', 'detail']
FILES = ('backlog', 'queue', 'held', 'rejected')
ORIGIN = {'queue': 'la cola de altas', 'backlog': 'los pendientes', 'held': 'la lista en revisión'}
# Cómo escribe el maestro los identificadores y las regiones; lo nuevo sigue la misma forma.
ID_LABEL = {'BANKING': 'BANK', 'GOV': 'GOVERNMENT', 'OIL_GAS': 'OILGAS'}
REGION_SPELLING = {'EUROPA': 'Europa', 'ASIA': 'Asia'}
# Industrias cuyo subsector se registra desde la primera alta: una fila del maestro no se corrige después.
DECLARED_SUBSECTORS = {'TECH': ('SOFTWARE', 'CLOUD', 'AI', 'CYBERSECURITY', 'QUANTUM', 'IT_SERVICES', 'HARDWARE', 'PLATFORM')}
OWNERSHIP = ('PUBLIC', 'PRIVATE', 'MIXED')
# Regla de dominio del motor (qmonitor.core.valid_domain), copiada para no depender de él en la VM.
DOMAIN = re.compile(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}')
# Límites del motor para un catálogo, y los de un lote de propuestas.
ENGINE_MAX_BYTES, ENGINE_MAX_ROWS = 4_000_000, 20_000
MAX_BATCH_BYTES, MAX_PROPOSALS = 2_000_000, 300
# Nunca son el sitio propio de una institución.
NOT_OWN_SITE = ('facebook.com', 'instagram.com', 'linkedin.com', 'twitter.com', 'x.com', 'youtube.com', 'tiktok.com', 'wikipedia.org', 'wikidata.org',
                'github.io', 'github.com', 'sites.google.com', 'docs.google.com', 'play.google.com', 'apps.apple.com', 'goo.gl', 'bit.ly', 'linktr.ee',
                'wixsite.com', 'wordpress.com', 'blogspot.com', 'medium.com', 'archive.org', 't.me', 'whatsapp.com')
# Formas societarias que no distinguen una institución de otra; se comparan los nombres sin ellas.
LEGAL = sorted((tuple(x.split()) for x in (
    's a', 'sa', 's a b', 's a s', 'sas', 's l', 'sl', 's l u', 'slu', 's p a', 'spa', 's r l', 'srl', 's a de c v', 'de c v', 'ltda', 'ltd', 'limited', 'inc',
    'incorporated', 'corp', 'corporation', 'co', 'company', 'llc', 'l l c', 'plc', 'n a', 'gmbh', 'ag', 'nv', 'bv', 'eireli', 'cia')), key=len, reverse=True)


def die(message):
    raise SystemExit('ERROR: ' + message)


def today_utc():
    return datetime.datetime.now(datetime.timezone.utc).date().isoformat()


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


# ---- Normalización: lo que hace comparables dos propuestas. ----
def clean_text(value, limit):
    """Una línea, sin caracteres de control, recortada."""
    text = unicodedata.normalize('NFC', value if isinstance(value, str) else '')
    text = ''.join(' ' if unicodedata.category(c)[0] == 'C' else c for c in text)
    return re.sub(r'\s+', ' ', text).strip()[:limit]


def clean_domain(value):
    """Nombre de host en la forma del catálogo (minúsculas, sin «www.», sin ruta) o '' si no es admisible."""
    host = clean_text(value, 600).lower()
    if '://' in host or '/' in host:
        try:
            host = urlsplit(host if '://' in host else '//' + host).hostname or ''
        except ValueError:
            return ''
    host = host.rstrip('.')
    if host.startswith('www.'):
        host = host[4:]
    if not host.isascii():
        try:
            host = host.encode('idna').decode('ascii')
        except UnicodeError:
            return ''
    return host if len(host) <= 253 and DOMAIN.fullmatch(host) else ''


def valid_url(value):
    """La regla del motor (qmonitor.core.valid_url): https, sin credenciales, puerto por defecto."""
    try:
        parts = urlsplit(value)
        return parts.scheme == 'https' and bool(parts.hostname) and not parts.username and not parts.password and parts.port in (None, 443)
    except ValueError:
        return False


def host_in(url, hosts):
    """¿La dirección es de alguno de esos sitios (o de un subdominio suyo)?"""
    host = (urlsplit(url).hostname or '').lower().rstrip('.')
    return any(host == h or host.endswith('.' + h) for h in hosts)


# Una propuesta que viene de una bolsa lleva el mercado al comienzo de su nota: «LISTING:US · …». Así se sabe de qué
# lista salió cada fila sin cambiar las columnas de los archivos de estado.
LISTING_NOTE = re.compile(r'LISTING:([A-Z0-9_]{2,16}) · ')


def listing_of(row):
    match = LISTING_NOTE.match(row.get('evidence_note') or '')
    return match.group(1) if match else ''


def listing_key(market, sector):
    return 'LISTING|%s|%s' % (market, sector)


def name_key(name):
    """Clave para reconocer la misma institución escrita de otra forma: sin acentos, mayúsculas, signos ni forma societaria."""
    folded = ''.join(c for c in unicodedata.normalize('NFKD', name.casefold()) if not unicodedata.combining(c))
    tokens = tuple(re.findall(r'[^\W_]+', folded))
    if len(tokens) > 1 and tokens[0] == 'the':
        tokens = tokens[1:]
    trimmed = True
    while trimmed:
        trimmed = False
        for suffix in LEGAL:
            if len(tokens) > len(suffix) and tokens[-len(suffix):] == suffix:
                tokens, trimmed = tokens[:-len(suffix)], True
                break
    return ' '.join(tokens)


def ancestors(domain):
    """Dominios que contienen a este, hasta dos etiquetas: a.b.c.d → b.c.d, c.d."""
    labels = domain.split('.')
    return ['.'.join(labels[i:]) for i in range(1, len(labels) - 1)]


def cell(row):
    return row['country'] + '|' + row['sector']


# ---- Lo que ya se conoce: catálogo, cola, pendientes y en revisión. ----
class Known:
    def __init__(self, index, state_rows=None):
        self.where, self.over, self.names = {}, {}, {}
        # Dónde figura cada dominio del catálogo (celdas país|industria) y en qué países ya se pidió sumarlo.
        self.listed, self.also = collections.defaultdict(set), collections.defaultdict(set)
        for key, info in index['cells'].items():
            for domain in info['domains']:
                self._add(domain, None, None, 'el catálogo')
                self.listed[domain].add(key)
        for country, keys in index['names'].items():
            for key in keys:
                self.names[(country, key)] = 'el catálogo'
        for name in ('queue', 'backlog', 'held'):
            for row in (state_rows or {}).get(name, ()):
                self.add(row, ORIGIN[name])

    def _add(self, domain, country, key, origin):
        self.where.setdefault(domain, origin)
        for parent in ancestors(domain):
            self.over.setdefault(parent, domain)
        if key:
            self.names.setdefault((country, key), origin)

    def add(self, row, origin):
        self._add(row['domain'], row['country'], name_key(row['institution_name']), origin)
        self.also[row['domain']].add(row['country'])

    def conflict(self, row):
        """None si es nuevo; si no, (archivo de destino, motivo, detalle). Un duplicado nunca llega a la cola.

        Una institución, un dominio: nunca se admite un segundo sitio de la misma institución. Lo que se parece a
        una ya conocida (mismo nombre en el país, dominio emparentado) queda en revisión, y solo entra si alguien
        confirma a mano que es otra institución distinta («release» lo marca DISTINCT)."""
        domain, distinct = row['domain'], row.get('reason') == 'DISTINCT'
        if domain in self.where:
            # El mismo sitio ya figura en el catálogo, pero solo bajo otros países: sumarlo a este no es un duplicado,
            # es asociarlo a un país más. No se decide solo: queda en revisión hasta que alguien lo apruebe («release»).
            abroad = self.listed.get(domain, ())
            if abroad and row['country'] not in {k.split('|')[0] for k in abroad} | self.also[domain]:
                if row.get('reason') == 'ASSOCIATION':
                    return None
                return 'held', 'OTHER_COUNTRY', 'el sitio ya figura en el catálogo en ' + ', '.join(k.replace('|', ' · ') for k in sorted(abroad)) + '; sumarlo a ' + row['country'] + ' lo contaría también allí'
            return 'rejected', 'DUPLICATE_DOMAIN', 'el dominio ya está en ' + self.where[domain]
        above = None if distinct else next((p for p in ancestors(domain) if p in self.where), None)
        if above:
            return 'held', 'RELATED_DOMAIN', 'es un subdominio de ' + above + ', que ya está en ' + self.where[above]
        if domain in self.over and not distinct:
            return 'held', 'RELATED_DOMAIN', 'contiene a ' + self.over[domain] + ', que ya está registrado'
        who = (row['country'], name_key(row['institution_name']))
        if who in self.names and not distinct:
            return 'held', 'SAME_NAME', 'ya hay una institución con ese nombre en ' + row['country'] + ', en ' + self.names[who] + ' (una institución, un dominio)'
        return None


def normalize(proposal, index, plan, batch, day):
    """Una propuesta → (fila de la cola, None) o (lo que se pudo leer, (motivo, detalle)). No consulta la red."""
    row = dict.fromkeys(FIELDS, '')
    row.update(batch=batch, received_on=day, status_on=day)
    if not isinstance(proposal, dict):
        return row, ('FORMAT', 'la propuesta no es un objeto')
    text = lambda key, limit: clean_text(proposal.get(key, ''), limit)
    row.update(domain=text('domain', 253), institution_name=text('institution_name', 200), country=text('country', 8).upper(), sector=text('sector', 20).upper(),
               ownership=text('ownership', 20).upper(), evidence_url=text('evidence_url', 600), evidence_note=text('evidence_note', 300), category=text('subsector', 100).upper())
    vocab = index['vocab']
    domain = clean_domain(proposal.get('domain', ''))
    if not domain:
        return row, ('DOMAIN', 'no es un nombre de host admisible')
    row['domain'] = domain
    blocked = next((h for h in NOT_OWN_SITE if domain == h or domain.endswith('.' + h)), None)
    if blocked:
        return row, ('NOT_OWN_SITE', blocked + ' no es el sitio propio de una institución')
    if row['country'] not in vocab['countries']:
        return row, ('COUNTRY', 'código de país desconocido')
    if row['sector'] not in vocab['sectors']:
        return row, ('SECTOR', 'sector fuera de la lista del motor')
    region = index['country_region'].get(row['country']) or plan['new_countries'].get(row['country']) or plan['listing_regions'].get(row['country'])
    if region not in vocab['regions']:
        return row, ('REGION', 'el país no tiene región en el catálogo ni en el plan')
    row['region'] = region
    if row['sector'] == 'GOV':
        row['ownership'] = 'PUBLIC'
    if row['ownership'] not in OWNERSHIP:
        return row, ('OWNERSHIP', 'debe ser ' + ', '.join(OWNERSHIP))
    allowed = index['subsectors'].get(row['sector'], [])
    if allowed:
        if row['category'] not in allowed:
            return row, ('SUBSECTOR', 'debe ser uno de ' + ', '.join(allowed))
        row['subsector'] = row['category']
    raw_name = clean_text(proposal.get('institution_name', ''), 400)
    name = re.sub(r'\s+', ' ', raw_name.replace('"', '').replace(',', ' ')).strip()
    if not 1 <= len(name) <= 200 or not name_key(name) or name[0] in '=+-@' or 'DEMO-' in name or 'SYNTHETIC://' in name:
        return row, ('NAME', 'nombre vacío, demasiado largo o con caracteres no admitidos')
    row['institution_name'] = name
    if len(row['evidence_url']) > 500 or not valid_url(row['evidence_url']):
        return row, ('EVIDENCE', 'falta la dirección https de la fuente oficial')
    market = clean_text(proposal.get('listing', ''), 20).upper() or listing_of(proposal)
    if market:
        # Una empresa de una bolsa: el mercado tiene que existir en el plan, cubrir ese país y esa industria, y la fuente
        # tiene que ser una página oficial de ese mercado (bolsa, regulador o proveedor del índice), no cualquier sitio.
        listing = plan['listings_by_id'].get(market)
        if listing is None:
            return row, ('LISTING', 'mercado desconocido: ' + market)
        if row['country'] not in listing['countries'] or row['sector'] not in listing['sectors']:
            return row, ('LISTING', 'el mercado %s no cubre %s · %s' % (market, row['country'], row['sector']))
        if not host_in(row['evidence_url'], listing['evidence_hosts']):
            return row, ('EVIDENCE', 'la fuente de una empresa de %s tiene que ser una página de %s' % (market, ', '.join(listing['evidence_hosts'])))
        note = LISTING_NOTE.sub('', row['evidence_note'])
        row['evidence_note'] = ('LISTING:%s · %s' % (market, note))[:300]
    return row, None


# ---- Estado en disco: cuatro CSV con la misma cabecera, escritos de forma atómica. ----
def read(state, name):
    path = state / (name + '.csv')
    if not path.exists():
        return []
    with path.open(newline='', encoding='utf-8') as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != FIELDS:
            die(str(path) + ': cabecera inesperada')
        return list(reader)


def write_file(path, text):
    temporary = path.with_name(path.name + '.tmp')
    with open(temporary, 'w', newline='', encoding='utf-8', opener=lambda p, f: os.open(p, f, 0o600)) as handle:
        handle.write(text)
    os.replace(temporary, path)


def write(state, name, rows):
    buffer = io.StringIO(newline='')
    writer = csv.DictWriter(buffer, FIELDS, lineterminator='\n')
    writer.writeheader()
    writer.writerows(rows)
    write_file(state / (name + '.csv'), buffer.getvalue())


def read_json(path, default=None):
    if not path.exists():
        if default is None:
            die('falta ' + str(path))
        return default
    return json.loads(path.read_text(encoding='utf-8'))


@contextlib.contextmanager
def locked(state):
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    with open(state / '.lock', 'w') as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            die('otro proceso está usando la cola; reintentar al terminar')
        yield


def load_index(state):
    index = read_json(state / 'index.json')
    if index.get('schema') != SCHEMA:
        die('index.json de otra versión; regenerar con «index» en la estación')
    return index


def load_plan(path):
    plan = read_json(Path(path))
    numbers = ('daily_min', 'daily_max', 'cells_per_night', 'ask_per_cell', 'cell_target', 'rest_days')
    if any(type(plan.get(k)) is not int or plan[k] < 1 for k in numbers) or plan['daily_min'] > plan['daily_max'] or plan['daily_max'] > 2000:
        die('plan.json: valores fuera de rango')
    # Opcionales: cuántas celdas lleva cada consulta al agente, y las industrias que se están sumando al catálogo
    # (industria → instituciones por país que se buscan antes de tratarla como a las demás).
    plan.setdefault('cells_per_call', plan['cells_per_night'])
    plan.setdefault('new_sectors', {})
    # Opcional: sumar sin esperar una decisión los sitios ya catalogados en otros países, dentro de la misma industria.
    plan.setdefault('auto_association', False)
    if type(plan['auto_association']) is not bool:
        die('plan.json: auto_association debe ser true o false')
    if type(plan['cells_per_call']) is not int or plan['cells_per_call'] < 1:
        die('plan.json: cells_per_call fuera de rango')
    if not isinstance(plan['new_sectors'], dict) or any(not re.fullmatch('[A-Z_]{2,20}', s) or type(n) is not int or n < 1 for s, n in plan['new_sectors'].items()):
        die('plan.json: new_sectors debe asociar industria → instituciones por país')
    if not isinstance(plan.get('new_countries'), dict) or any(not re.fullmatch('[A-Z]{2}', c) or not isinstance(r, str) for c, r in plan['new_countries'].items()):
        die('plan.json: new_countries debe asociar país → región')
    # Opcional: bolsas cuyas empresas se suman al catálogo (pedido del usuario del 12 de diciembre de 2026). Cada una
    # dice qué países cubre (país de la sede → región), qué industrias y qué sitios valen como fuente oficial.
    plan.setdefault('listings', [])
    if not isinstance(plan['listings'], list):
        die('plan.json: listings debe ser una lista')
    plan['listings_by_id'], plan['listing_regions'] = {}, {}
    for listing in plan['listings']:
        ok = isinstance(listing, dict) and isinstance(listing.get('id'), str) and re.fullmatch('[A-Z0-9_]{2,16}', listing['id']) \
            and isinstance(listing.get('name'), str) and 0 < len(listing['name']) <= 120 and isinstance(listing.get('order'), str) and len(listing['order']) <= 400 \
            and isinstance(listing.get('countries'), dict) and listing['countries'] \
            and all(re.fullmatch('[A-Z]{2}', c) and isinstance(r, str) for c, r in listing['countries'].items()) \
            and isinstance(listing.get('sectors'), list) and listing['sectors'] and all(isinstance(x, str) and re.fullmatch('[A-Z_]{2,20}', x) for x in listing['sectors']) \
            and isinstance(listing.get('evidence_hosts'), list) and listing['evidence_hosts'] \
            and all(isinstance(h, str) and DOMAIN.fullmatch(h) for h in listing['evidence_hosts'])
        if not ok or listing['id'] in plan['listings_by_id']:
            die('plan.json: cada bolsa necesita id único, name, order, countries (país → región), sectors y evidence_hosts')
        plan['listings_by_id'][listing['id']] = listing
        for country, region in listing['countries'].items():
            if plan['listing_regions'].setdefault(country, region) != region:
                die('plan.json: %s tiene dos regiones distintas en listings' % country)
    # Celdas de la noche que se dejan para los registros oficiales (gobierno, hospitales, bancos centrales…) cuando hay bolsas.
    plan.setdefault('register_cells', plan['cells_per_night'] if not plan['listings'] else max(1, plan['cells_per_night'] // 4))
    if type(plan['register_cells']) is not int or not 0 <= plan['register_cells'] <= plan['cells_per_night']:
        die('plan.json: register_cells fuera de rango')
    # Celdas del agente de bolsas cuando corre aparte del de registros (nightly.sh, dos carriles en paralelo).
    plan.setdefault('listing_cells', plan['cells_per_night'])
    # Países urgentes (13 de diciembre de 2026): sus altas se admiten primero, sus celdas van primero y los agentes los
    # buscan aunque la cola tenga pendientes para varios días.
    plan.setdefault('priority_countries', [])
    if not isinstance(plan['priority_countries'], list) or len(plan['priority_countries']) > 10 \
            or any(not isinstance(c, str) or not re.fullmatch('[A-Z]{2}', c) for c in plan['priority_countries']):
        die('plan.json: priority_countries debe ser una lista de hasta 10 códigos de país')
    # Reparto de la búsqueda (28 de diciembre de 2026): de las celdas de la noche, cuántas van a los países que ya están en
    # el catálogo (ESTABLISHED_MIN sitios o más) y siguen bajo su objetivo; el resto, a los países nuevos. Con 0, todo va
    # primero a los nuevos, como antes. growth_first: países que abren cada vuelta de esa parte.
    plan.setdefault('growth_cells', 0)
    plan.setdefault('growth_first', [])
    if type(plan['growth_cells']) is not int or not 0 <= plan['growth_cells'] <= plan['cells_per_night']:
        die('plan.json: growth_cells fuera de rango')
    if not isinstance(plan['growth_first'], list) or len(plan['growth_first']) > 10 \
            or any(not isinstance(c, str) or not re.fullmatch('[A-Z]{2}', c) for c in plan['growth_first']):
        die('plan.json: growth_first debe ser una lista de hasta 10 códigos de país')
    if type(plan['listing_cells']) is not int or not 1 <= plan['listing_cells'] <= 60:
        die('plan.json: listing_cells fuera de rango')
    # Foco (desde el 14 de diciembre de 2026): un país e industria que se busca a fondo, con una celda por
    # tema (ministerios, regiones, municipios...), cada noche, aunque la celda pase su objetivo o la cola esté llena.
    plan.setdefault('focus', [])
    def bad_focus(f):
        return not isinstance(f, dict) or not re.fullmatch('[A-Z]{2}', str(f.get('country'))) or not re.fullmatch('[A-Z_]{2,20}', str(f.get('sector'))) \
            or type(f.get('ask')) is not int or not 1 <= f['ask'] <= 40 or not isinstance(f.get('themes'), list) or not 1 <= len(f['themes']) <= 12 \
            or any(not isinstance(t, str) or not 10 <= len(t) <= 400 or any(ord(ch) < 32 for ch in t) for t in f['themes'])
    if not isinstance(plan['focus'], list) or len(plan['focus']) > 10 or any(bad_focus(f) for f in plan['focus']):
        die('plan.json: focus debe ser una lista de hasta 10 {country, sector, ask (1-40), themes (1-12 textos)}')
    return plan


def cell_counts(index, *groups):
    counts = collections.Counter({key: info['rows'] for key, info in index['cells'].items()})
    for rows in groups:
        counts.update(cell(r) for r in rows)
    return counts


def not_yet_merged(index, queue):
    """Las altas de la cola que todavía no están en el catálogo. Tras activar una edición, las ya incorporadas no se cuentan dos veces."""
    merged = {(d, key) for key, info in index['cells'].items() for d in info['domains']}
    return [r for r in queue if (r['domain'], cell(r)) not in merged]


# ---- Catálogo maestro: solo lectura. ----
def parse_master(raw):
    reader = csv.DictReader(io.StringIO(raw.decode('utf-8-sig'), newline=''))
    if reader.fieldnames != MASTER_FIELDS:
        die('el catálogo maestro cambió de cabecera; revisar antes de continuar')
    return list(reader)


def engine():
    sys.path.insert(0, str(ROOT))
    try:
        from qmonitor import campaign, core
    except ImportError:
        die('este comando necesita el motor: ejecutarlo en la estación, con .venv/bin/python')
    return core, campaign


def build_index(rows, vocab, catalog_sha256):
    cells, names, regions, subsectors = {}, collections.defaultdict(set), {}, collections.defaultdict(set)
    for r in rows:
        info = cells.setdefault(cell(r), {'rows': 0, 'domains': set()})
        info['rows'] += 1
        info['domains'].add(r['domain'].lower().rstrip('.'))
        names[r['country']].add(name_key(r['institution_name']))
        regions[r['country']] = r['Region'].upper()
        if r['subsector']:
            subsectors[r['sector']].add(r['subsector'])
    for sector, declared in DECLARED_SUBSECTORS.items():
        if sector in vocab['sectors']:
            subsectors[sector].update(declared)
    return {'schema': SCHEMA, 'catalog_sha256': catalog_sha256, 'catalog_rows': len(rows), 'vocab': vocab, 'country_region': dict(sorted(regions.items())),
            'subsectors': {k: sorted(v) for k, v in sorted(subsectors.items())}, 'names': {k: sorted(v) for k, v in sorted(names.items())},
            'cells': {k: {'rows': v['rows'], 'domains': sorted(v['domains'])} for k, v in sorted(cells.items())}}


def engine_vocab(core):
    return {'sectors': list(core.SECTORS), 'regions': sorted(core.REGIONS), 'countries': sorted(core.ISO_COUNTRIES)}


# ---- Propuestas: de un archivo propio o de la respuesta de `claude -p --output-format json`. ----
def proposals_from(raw):
    if len(raw) > MAX_BATCH_BYTES:
        raise ValueError('lote demasiado grande')
    data = json.loads(raw.decode('utf-8'))
    if isinstance(data, dict) and 'proposals' not in data:
        if data.get('is_error'):
            # El agente puede terminar «bien» y aun así no haber trabajado: sin sesión iniciada, sin saldo, tope de gasto.
            raise ValueError('el agente informó un error: ' + clean_text(str(data.get('result', '')), 160))
        inner = data.get('structured_output')
        if not isinstance(inner, dict) and isinstance(data.get('result'), str):
            text = data['result']
            start, end = text.find('{'), text.rfind('}')
            if start < 0 or end <= start:
                raise ValueError('la respuesta no trae un objeto JSON')
            inner = json.loads(text[start:end + 1])
        data = inner
    items = data.get('proposals') if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError('falta la lista «proposals»')
    if len(items) > MAX_PROPOSALS:
        raise ValueError('más de %d propuestas en un lote' % MAX_PROPOSALS)
    return items


def resolves(domain):
    """El nombre resuelve a alguna dirección pública. Es la única consulta de red de esta herramienta."""
    try:
        found = socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return False
    return any(ipaddress.ip_address(item[4][0].split('%')[0]).is_global for item in found)


DNS_CONTROL = ('i-314.com', 'example.com')


def dns_works():
    """Control antes de descartar un candidato por DNS: si tampoco resuelve un nombre conocido, lo que falla es la red de esta máquina."""
    return any(resolves(name) for name in DNS_CONTROL)


# ---- Comandos. ----
def cmd_index(a):
    core, _ = engine()
    raw = Path(a.catalog).read_bytes()
    index = build_index(parse_master(raw), engine_vocab(core), sha256(raw))
    with locked(a.state):
        write_file(a.state / 'index.json', json.dumps(index, ensure_ascii=False, separators=(',', ':')) + '\n')
    print('Índice del catálogo: %d filas, %d dominios, %d celdas país × industria · catálogo %s' % (
        index['catalog_rows'], len({d for c in index['cells'].values() for d in c['domains']}), len(index['cells']), index['catalog_sha256'][:12]))


FOCUS_REST_DAYS = 7
ESTABLISHED_MIN = 50     # sitios en el catálogo (más la cola) desde los que un país deja de contar como nuevo
GROWTH_EVERY_DAYS = 5    # una celda de esos países no se repite antes de estos días mientras queden otras por pedir


def growth_order(candidates, counts, stats, plan, day, limit):
    """Hasta limit celdas de los países que ya están, por turnos: primero las que no se pidieron en los últimos días y,
    entre ellas, las de growth_first; después, el país y la industria con menos celdas esta noche, la que hace más tiempo
    que no se pide y la más chica. Así la búsqueda recorre todos los países y no vuelve cada noche sobre los mismos."""
    today, countries, sectors, picked = datetime.date.fromisoformat(day), collections.Counter(), collections.Counter(), []

    def key(x):
        last = stats.get(x[0] + '|' + x[1], {}).get('last_asked') or ''
        recent = bool(last) and (today - datetime.date.fromisoformat(last)).days < GROWTH_EVERY_DAYS
        return (recent, x[0] not in plan['growth_first'], countries[x[0]], last, sectors[x[1]], counts[x[0] + '|' + x[1]], x)

    rest = list(candidates)
    while rest and len(picked) < limit:
        item = min(rest, key=key)
        rest.remove(item)
        picked.append(item)
        countries[item[0]] += 1
        sectors[item[1]] += 1
    return picked


def targets(index, plan, rows, stats, day, lane='all'):
    """Las celdas a investigar esta noche, con todas las industrias representadas: primero las de los países nuevos
    y las de las industrias nuevas (en todos los países) hasta su objetivo; después, la celda más chica de cada
    industria en todo el catálogo.

    lane: «all», una sola noche con bolsas y registros (register_cells para los registros); «registers», solo las celdas
    de siempre (el agente de los registros oficiales); «listings», solo las celdas de bolsa (el agente de bolsas,
    listing_cells celdas). Los dos últimos corren en paralelo desde el 13 de diciembre de 2026."""
    if lane == 'registers':
        plan = dict(plan, listings=[], register_cells=plan['cells_per_night'])
    elif lane == 'listings':
        plan = dict(plan, cells_per_night=plan['listing_cells'], register_cells=0)
    counts = cell_counts(index, not_yet_merged(index, rows['queue']), rows['backlog'])
    urgent = set(plan['priority_countries'])
    full = len(rows['backlog']) >= 2 * plan['daily_max']
    focus = [f for f in plan['focus'] if f['sector'] in index['vocab']['sectors']] if lane != 'listings' else []
    if full and not urgent and not focus:
        return {'date': day, 'phase': 'backlog', 'cells': [], 'note': 'hay pendientes para más de dos días: no se piden propuestas nuevas'}
    if full:
        # Con la cola llena se busca solo en los países urgentes: sus bolsas, y sus celdas de los registros oficiales.
        plan = dict(plan, listings=[l for l in plan['listings'] if urgent & set(l['countries'])], new_countries={c: '' for c in plan['priority_countries']}, new_sectors={})
    sectors, fresh = index['vocab']['sectors'], list(plan['new_countries'])
    everywhere = sorted(set(index['country_region']) | set(fresh))
    pool = [(c, s) for c in fresh for s in sectors if counts[c + '|' + s] < plan['cell_target'] or (full and c in urgent)]
    # Una industria que se está sumando se busca en todos los países, no solo en los nuevos.
    pool += [(c, s) for s, goal in sorted(plan.get('new_sectors', {}).items()) if s in sectors
             for c in everywhere if (c, s) not in pool and counts[c + '|' + s] < goal]
    phase = 'new-countries' if pool else 'growth'
    if not pool:
        pool = [(c, s) for c in everywhere for s in sectors]

    def resting(key):
        seen = stats.get(key, {})
        if seen.get('empty_streak', 0) < 2 or not seen.get('last_asked'):
            return False
        return (datetime.date.fromisoformat(day) - datetime.date.fromisoformat(seen['last_asked'])).days < plan['rest_days']

    # Empresas de las bolsas del plan: celdas bolsa × país × industria, la que menos altas lleva primero; dentro de cada
    # una, el agente va de la más grande a la más chica. Dejan register_cells lugares para las celdas de siempre.
    listed_cells = listing_targets(index, plan, rows, counts, resting)
    if lane == 'listings':
        return {'date': day, 'phase': 'listings', 'cells': listed_cells, 'note': '' if listed_cells else 'ninguna bolsa en el plan o todas sus celdas descansan'}
    if listed_cells:
        phase = 'listings' if phase == 'growth' else phase + '+listings'
    if full:
        phase = 'priority'
    # El foco va antes que todo: una celda por tema, sin objetivo. Desde el 27 de diciembre de 2026 una industria del foco
    # que ya no da nada descansa FOCUS_REST_DAYS días (antes, ninguno): un foco agotado seguía ocupando cada noche lugares
    # de otros países. Pasado el descanso se vuelve a preguntar; si sigue vacía, descansa otra vez. Las industrias del
    # foco que todavía rinden siguen cada noche.
    def focus_resting(f):
        seen = stats.get(f['country'] + '|' + f['sector'], {})
        if seen.get('empty_streak', 0) < 2 or not seen.get('last_asked'):
            return False
        return (datetime.date.fromisoformat(day) - datetime.date.fromisoformat(seen['last_asked'])).days < FOCUS_REST_DAYS

    focused = [(f['country'], f['sector'], theme, f['ask']) for f in focus if not focus_resting(f) for theme in f['themes']]
    focused = focused[:max(0, plan['cells_per_night'] - len(listed_cells))]
    if focused:
        phase = 'focus+' + phase
    room = plan['cells_per_night'] - len(listed_cells) - len(focused)
    # Las celdas de siempre no repiten esta noche un país e industria que ya recorre una bolsa.
    taken = {(country, c['sector']) for c in listed_cells for country in c['countries']}
    # Lo que ya recorre el foco tampoco entra aquí: antes ocupaba lugares que después se descartaban (16 de diciembre de 2026).
    focus_pairs = {(f['country'], f['sector']) for f in focus}
    pool = sorted((x for x in pool if not resting(x[0] + '|' + x[1]) and x not in taken and x not in focus_pairs), key=lambda x: (x[0] not in urgent, counts[x[0] + '|' + x[1]]))
    # Parte de la noche para los países que ya están: sin esto, las celdas de los países nuevos, siempre más chicas, se
    # llevaban toda la búsqueda y volvían vacías en su mayoría (121 de 202 el 27 de diciembre de 2026).
    growth = []
    if plan['growth_cells'] and not full:
        total = collections.Counter()
        for (c, s) in ((c, s) for c in everywhere for s in sectors):
            total[c] += counts[c + '|' + s]
        candidates = [(c, s) for c in everywhere if total[c] >= ESTABLISHED_MIN for s in sectors
                      if counts[c + '|' + s] < plan['cell_target'] and not resting(c + '|' + s) and (c, s) not in taken and (c, s) not in focus_pairs]
        fresh_pool = [x for x in pool if total[x[0]] < ESTABLISHED_MIN or x[0] in urgent]
        # Si a una de las dos partes le faltan celdas, sus lugares los usa la otra.
        share = max(min(plan['growth_cells'], room), room - len(fresh_pool))
        growth = growth_order(candidates, counts, stats, plan, day, share)
        if growth:
            pool = [x for x in fresh_pool if x not in growth]
            room -= len(growth)
    # Una celda por industria (la que menos tiene); si quedan lugares, las siguientes más chicas. Ninguna noche es de una sola industria.
    # Antes, todas las celdas de los países urgentes.
    chosen = [item for item in pool if item[0] in urgent][:room]
    seen = {s for _, s in chosen} if not chosen else set(sectors)
    for item in pool:
        if item[1] not in seen and item not in chosen:
            chosen.append(item)
            seen.add(item[1])
    # Los lugares que quedan se reparten entre países: a igual cantidad, primero el país con menos celdas esta noche, así
    # varios países nuevos avanzan juntos y no uno por noche (16 de diciembre de 2026).
    tonight = collections.Counter(c for c, _ in chosen)
    rest = [x for x in pool if x not in chosen]
    while rest and len(chosen) < room:
        item = min(rest, key=lambda x: (x[0] not in urgent, counts[x[0] + '|' + x[1]], tonight[x[0]]))
        rest.remove(item)
        chosen.append(item)
        tonight[item[0]] += 1
    chosen = growth + chosen[:room]
    cells = list(listed_cells)
    for country, sector, theme, ask in focused + [(c, s, '', plan['ask_per_cell']) for c, s in chosen if (c, s) not in {(f['country'], f['sector']) for f in focus}]:
        key = country + '|' + sector
        mine = [r for name in ('queue', 'backlog', 'held') for r in rows[name] if cell(r) == key]
        # Los nombres conocidos son los de todo el país, en cualquier industria: una institución no se propone dos veces
        # con otro sitio ni bajo otra industria.
        cells.append(dict({'country': country, 'sector': sector, 'have': counts[key], 'ask': ask,
                      'known_domains': sorted(set(index['cells'].get(key, {}).get('domains', [])) | {r['domain'] for r in mine}),
                      'known_names': sorted({r['institution_name'] for name in ('queue', 'backlog', 'held') for r in rows[name] if r['country'] == country})},
                      **({'focus': theme} if theme else {})))
    return {'date': day, 'phase': phase, 'cells': cells, 'note': ''}


def listing_targets(index, plan, rows, counts, resting):
    """Celdas bolsa × industria. El agente recorre la lista de la bolsa de la empresa más grande a la más chica y a cada
    una le pone el país de su sede: así una bolsa de muchos países (STOXX Europe 600) no se parte en celdas vacías."""
    if not plan['listings']:
        return []
    sectors = index['vocab']['sectors']
    done = collections.Counter(listing_key(listing_of(r), r['sector']) for name in ('queue', 'backlog', 'held') for r in rows[name] if listing_of(r))
    queues = []
    urgent = set(plan.get('priority_countries', []))
    for listing in sorted(plan['listings'], key=lambda l: not urgent & set(l['countries'])):
        mine = [s for s in listing['sectors'] if s in sectors and not resting(listing_key(listing['id'], s))]
        # Dentro de cada bolsa, la industria con menos altas primero; a igualdad, la que menos tiene en el catálogo.
        mine.sort(key=lambda s: (done[listing_key(listing['id'], s)], sum(counts[c + '|' + s] for c in listing['countries']), sectors.index(s)))
        queues.append((listing, mine))
    # Una ronda por bolsa, en el orden del plan, hasta llenar los lugares de la noche: ninguna bolsa se queda sin turno.
    chosen, limit = [], plan['cells_per_night'] - plan['register_cells']
    while len(chosen) < limit and any(mine for _, mine in queues):
        for listing, mine in queues:
            if mine and len(chosen) < limit:
                chosen.append((listing, mine.pop(0)))
    cells = []
    for listing, sector in chosen:
        countries = sorted(listing['countries'])
        mine = [r for name in ('queue', 'backlog', 'held') for r in rows[name] if r['country'] in listing['countries'] and r['sector'] == sector]
        cells.append({'country': listing['id'], 'countries': countries, 'sector': sector, 'have': sum(counts[c + '|' + sector] for c in countries),
                      'ask': plan['ask_per_cell'], 'listing': listing['id'], 'market': listing['name'], 'order': listing['order'],
                      'evidence_hosts': listing['evidence_hosts'], 'listed': done[listing_key(listing['id'], sector)],
                      'known_domains': sorted({d for c in countries for d in index['cells'].get(c + '|' + sector, {}).get('domains', [])} | {r['domain'] for r in mine}),
                      'known_names': sorted({r['institution_name'] for name in ('queue', 'backlog', 'held') for r in rows[name] if r['country'] in listing['countries']})})
    return cells


def cmd_targets(a):
    index, plan = load_index(a.state), load_plan(a.plan)
    rows = {name: read(a.state, name) for name in FILES}
    result = targets(index, plan, rows, read_json(a.state / 'cells.json', {}), a.date or today_utc(), a.lane)
    if a.json:
        print(json.dumps(result, ensure_ascii=False, indent=1))
    else:
        print('Fase: %s%s' % (result['phase'], ' · ' + result['note'] if result['note'] else ''))
        for c in result['cells']:
            print('  %s · %-8s tiene %3d · pedir %d%s' % (c['country'], c['sector'], c['have'], c['ask'], ' · bolsa (%d ya propuestas, %d países)' % (c['listed'], len(c['countries'])) if c.get('listing') else (' · foco: ' + c['focus'][:60]) if c.get('focus') else ''))
    return 0 if result['cells'] else 3


def cmd_parts(a):
    """Reparte las celdas de la noche en varios pedidos: una sola consulta con todas no rinde ni termina a tiempo.
    Las celdas de un mismo país van juntas, para que cada consulta trabaje sobre los mismos registros."""
    plan, asked = load_plan(a.plan), read_json(Path(a.targets))
    cells = asked.get('cells') or []
    if not cells:
        return 3
    order = {c: i for i, c in enumerate(dict.fromkeys(x['country'] for x in cells))}
    cells = sorted(cells, key=lambda x: order[x['country']])
    size = plan['cells_per_call']
    for n, start in enumerate(range(0, len(cells), size), 1):
        path = '%s.%02d.targets.json' % (a.prefix, n)
        write_file(Path(path), json.dumps(dict(asked, cells=cells[start:start + size]), ensure_ascii=False, indent=1) + '\n')
        print(path)
    return 0


def cmd_prompt(a):
    index = load_index(a.state)
    asked = read_json(Path(a.targets))
    if not asked.get('cells'):
        return 3
    blocks = []
    for c in asked['cells']:
        if c.get('listing'):
            lines = ['### LISTED %s · %s — propose up to %d' % (c['listing'], c['sector'], c['ask']),
                     'Companies listed on %s, of sector %s, with headquarters in one of: %s. %s Set "listing": "%s" and "country" to the country of the headquarters. evidence_url must be a page on one of: %s.'
                     % (c['market'], c['sector'], ', '.join(c['countries']), c['order'], c['listing'], ', '.join(c['evidence_hosts']))]
        else:
            lines = ['### %s · %s — propose up to %d' % (c['country'], c['sector'], c['ask'])]
            if c.get('focus'):
                lines.append('Focus of this cell: %s Several cells of tonight share this country and sector, each with its own focus: propose here only bodies of this focus, and cover it as completely as the official directory allows, largest or highest-ranking first.' % c['focus'])
        lines.append('Already known domains (do not propose): ' + (', '.join(c['known_domains']) or 'none yet'))
        if c['known_names']:
            lines.append('Institutions of %s already known, in any sector (do not propose them again, under any name or website): ' % ('these countries' if c.get('listing') else 'this country') + '; '.join(c['known_names']))
        blocks.append('\n'.join(lines))
    text = (HERE / 'discovery_prompt.md').read_text(encoding='utf-8')
    text = text.replace('{{TARGETS}}', '\n\n'.join(blocks)).replace('{{FINTECH_SUBSECTORS}}', ', '.join(index['subsectors'].get('FINTECH', [])))
    text = text.replace('{{TECH_SUBSECTORS}}', ', '.join(index['subsectors'].get('TECH', [])) or ', '.join(DECLARED_SUBSECTORS['TECH']))
    sys.stdout.write(text)
    return 0


def cmd_intake(a):
    day = a.date or today_utc()
    with locked(a.state):
        index, plan = load_index(a.state), load_plan(a.plan)
        raw = Path(a.file).read_bytes()
        digest = sha256(raw)
        done = read_json(a.state / 'batches.json', {})
        if digest in done:
            print('Lote ya procesado el %s: no se repite.' % done[digest])
            return 0
        try:
            items = proposals_from(raw)
        except (ValueError, UnicodeError) as error:
            die('lote ilegible: %s' % error)
        rows = {name: read(a.state, name) for name in FILES}
        known, batch, tally = Known(index, rows), digest[:12], collections.Counter()
        valid_by_cell = collections.Counter()
        for proposal in items:
            row, bad = normalize(proposal, index, plan, batch, day)
            target, reason, detail = ('rejected',) + bad if bad else known.conflict(row) or ('backlog', '', '')
            if reason == 'OTHER_COUNTRY' and plan['auto_association'] and row['sector'] in {k.split('|')[1] for k in known.listed.get(row['domain'], ())}:
                # Aprobación permanente (plan.json: auto_association): el mismo sitio, en la misma industria, se suma a un
                # país más sin esperar a nadie. Si la industria no coincide con ninguna de las que ya tiene, sigue en revisión.
                target, reason, detail = 'backlog', 'ASSOCIATION', detail + ' · asociación automática (plan.json: auto_association)'
            row.update(reason=reason, detail=detail)
            rows[target].append(row)
            tally[(target, reason)] += 1
            if target != 'rejected':
                known.add(row, ORIGIN[target])
            if target == 'backlog':
                valid_by_cell[cell(row)] += 1
                if listing_of(row):
                    valid_by_cell[listing_key(listing_of(row), row['sector'])] += 1
        for name in ('backlog', 'held', 'rejected'):
            write(a.state, name, rows[name])
        if a.targets:
            stats = read_json(a.state / 'cells.json', {})
            for c in read_json(Path(a.targets)).get('cells', []):
                key = listing_key(c['listing'], c['sector']) if c.get('listing') else c['country'] + '|' + c['sector']
                seen = stats.setdefault(key, {'asked': 0, 'empty_streak': 0})
                seen.update(asked=seen['asked'] + 1, last_asked=day, empty_streak=0 if valid_by_cell[key] else seen['empty_streak'] + 1)
            write_file(a.state / 'cells.json', json.dumps(stats, indent=1, sort_keys=True) + '\n')
        done[digest] = day
        write_file(a.state / 'batches.json', json.dumps(done, indent=1, sort_keys=True) + '\n')
    print('Lote %s: %d propuestas → %d válidas, %d en revisión, %d rechazadas' % (
        batch, len(items), sum(n for (t, _), n in tally.items() if t == 'backlog'), sum(n for (t, _), n in tally.items() if t == 'held'), sum(n for (t, _), n in tally.items() if t == 'rejected')))
    for (target, reason), n in sorted(tally.items()):
        if reason:
            print('  %-9s %-17s %d' % (target, reason, n))
    return 0


def cmd_admit(a):
    day = a.date or today_utc()
    with locked(a.state):
        index, plan = load_index(a.state), load_plan(a.plan)
        rows = {name: read(a.state, name) for name in FILES}
        counts = cell_counts(index, not_yet_merged(index, rows['queue']))
        room = max(0, plan['daily_max'] - sum(1 for r in rows['queue'] if r['status_on'] == day))
        pending, admitted, unresolved = list(rows['backlog']), [], []
        network = None      # se comprueba recién ante el primer dominio que no resuelve
        while pending and len(admitted) < room:
            # La celda con menos instituciones primero; dentro de la celda, por orden de llegada.
            # Los países urgentes del plan, antes que todo.
            position = min(range(len(pending)), key=lambda i: (pending[i]['country'] not in plan['priority_countries'], counts[cell(pending[i])], i))
            row = pending[position]
            reachable = a.no_dns or resolves(row['domain'])
            with_www = not reachable and resolves('www.' + row['domain'])
            if not reachable and not with_www:
                network = dns_works() if network is None else network
                if not network:
                    break       # sin DNS en esta máquina no se descarta a nadie: todo sigue pendiente
            pending.pop(position)
            row['status_on'] = day
            if with_www:
                # Hay sitios que solo existen con «www.»: se guarda ese nombre, que es el que se podrá medir.
                row['domain'], reachable = 'www.' + row['domain'], True
            if reachable:
                admitted.append(row)
                counts[cell(row)] += 1
            else:
                row.update(reason='DNS', detail='el dominio no resuelve a una dirección pública')
                unresolved.append(row)
        write(a.state, 'queue', rows['queue'] + admitted)
        write(a.state, 'rejected', rows['rejected'] + unresolved)
        write(a.state, 'backlog', pending)
        today_total = sum(1 for r in rows['queue'] if r['status_on'] == day) + len(admitted)
        lines = ['# Catálogo · altas del %s' % day, '']
        if a.note:
            lines += [a.note, '']
        lines += ['- Admitidas hoy: **%d** (cupo diario %d–%d)%s' % (today_total, plan['daily_min'], plan['daily_max'], '' if today_total >= plan['daily_min'] else ' — **por debajo del mínimo**'),
                  '- Cola de altas para la próxima edición: %d' % (len(not_yet_merged(index, rows['queue'])) + len(admitted)),
                  '- Pendientes para los próximos días: %d · en revisión: %d · rechazadas (acumulado): %d' % (len(pending), len(rows['held']), len(rows['rejected']) + len(unresolved)),
                  '- Sin resolución DNS hoy: %d' % len(unresolved), '']
        associated = sum(1 for r in admitted if r['reason'] == 'ASSOCIATION')
        if associated:
            lines[-1:] = ['- Sitios ya monitoreados en otros países que hoy se suman a un país más: %d' % associated, '']
        if network is False:
            lines[-1:] = ['- **Esta máquina no pudo resolver nombres**: no se descartó ningún candidato y lo pendiente se admite en la próxima corrida.', '']
        by_cell = collections.Counter(cell(r) for r in admitted)
        if by_cell:
            lines += ['| País | Industria | Altas de hoy | Total con el catálogo |', '|---|---|---:|---:|']
            lines += ['| %s | %s | %d | %d |' % (*key.split('|'), n, counts[key]) for key, n in sorted(by_cell.items())]
            lines.append('')
        (a.state / 'reports').mkdir(exist_ok=True, mode=0o700)
        write_file(a.state / 'reports' / (day + '.md'), '\n'.join(lines))
    print('\n'.join(lines))
    return 0


def cmd_status(a):
    index, plan = load_index(a.state), load_plan(a.plan)
    rows = {name: read(a.state, name) for name in FILES}
    waiting = not_yet_merged(index, rows['queue'])
    counts = cell_counts(index, waiting)
    print('Catálogo %s · %d filas · cola de altas %d (más %d ya incorporadas) · pendientes %d · en revisión %d · rechazadas %d' % (
        index['catalog_sha256'][:12], index['catalog_rows'], len(waiting), len(rows['queue']) - len(waiting), len(rows['backlog']), len(rows['held']), len(rows['rejected'])))
    days = collections.Counter(r['status_on'] for r in rows['queue'])
    if days:
        print('Altas por día: ' + ' · '.join('%s %d' % kv for kv in sorted(days.items())[-10:]))
    sectors = index['vocab']['sectors']
    print('Países nuevos (catálogo + cola; objetivo %d por celda):' % plan['cell_target'])
    print('      ' + ' '.join('%8s' % s for s in sectors))
    for country in plan['new_countries']:
        print('  %s  ' % country + ' '.join('%8d' % counts[country + '|' + s] for s in sectors))
    for sector, goal in sorted(plan['new_sectors'].items()):
        if sector in sectors:
            have = [counts[c + '|' + sector] for c in sorted(set(index['country_region']) | set(plan['new_countries']))]
            print('Industria nueva %s (catálogo + cola; objetivo %d por país): %d instituciones · %d de %d países con el objetivo cumplido' % (
                sector, goal, sum(have), sum(n >= goal for n in have), len(have)))
    reasons = collections.Counter(r['reason'] for r in rows['held'] + rows['rejected'])
    if reasons:
        print('No admitidas, por motivo: ' + ' · '.join('%s %d' % kv for kv in reasons.most_common()))
    return 0


def cmd_review(a):
    """Decisión manual sobre lo que quedó en revisión: «release» lo pasa a pendientes, «drop» lo descarta."""
    with locked(a.state):
        rows = {name: read(a.state, name) for name in FILES}
        wanted = {clean_domain(d) for d in a.domains}
        source = 'held' if a.command == 'release' else None
        moved = 0
        for name in (['held'] if source else ['held', 'backlog', 'queue']):
            keep = []
            for row in rows[name]:
                if row['domain'] in wanted:
                    moved += 1
                    if a.command == 'release':
                        # La aprobación deja constancia de qué se decidió: sumar a otro país un sitio que ya figuraba
                        # (ASSOCIATION) o confirmar que, pese al parecido, es otra institución (DISTINCT).
                        row.update(reason={'OTHER_COUNTRY': 'ASSOCIATION', 'ASSOCIATION': 'ASSOCIATION'}.get(row['reason'], 'DISTINCT'), status_on=today_utc())
                        rows['backlog'].append(row)
                    else:
                        row.update(reason='MANUAL', detail='descartada a mano (estaba en %s)' % name, status_on=today_utc())
                        rows['rejected'].append(row)
                else:
                    keep.append(row)
            rows[name] = keep
        for name in FILES:
            write(a.state, name, rows[name])
    print('%d fila(s) %s' % (moved, 'pasadas a pendientes' if a.command == 'release' else 'descartadas'))
    return 0 if moved else 1


def page_check(state):
    """El tablero no se genera si el nombre, el dominio o el identificador de una institución del catálogo aparece como
    término completo en lo que publica (public-edition/generate.py, audit). Una institución nueva con un nombre así
    frenaría la publicación de la noche: no entra en la edición y queda en la cola con el motivo NAME_IN_PAGE, hasta
    que se cambie la palabra de la página. Devuelve None si el tablero (generador y página) no está en esta máquina."""
    edition = ROOT / 'public-edition'
    if not (edition / 'generate.py').is_file() or not (edition / 'assets' / 'index.html').is_file():
        return None
    sys.path.insert(0, str(edition))
    import generate
    texts = {f: (edition / 'assets' / f).read_text(encoding='utf-8') for f in ('index.html', 'style.css', 'app.js')}
    published = state / 'publicado.txt'
    release = Path(published.read_text(encoding='utf-8').splitlines()[0]) if published.is_file() else None
    if release and release.is_dir():
        for f in ('data.js', 'qmonitor-tls-aggregates.csv', 'qmonitor-tls-aggregates.json', *generate.segment_pages.PAGES):
            if (release / f).is_file():
                texts[f] = (release / f).read_text(encoding='utf-8')
    texts = {k: generate.CODE_LINK.sub('', v) for k, v in texts.items()}
    return lambda row: generate.audit(texts, [row])


def cmd_build(a):
    """Arma la edición siguiente del catálogo: el maestro, byte a byte, más las altas de la cola. No toca el maestro."""
    core, campaign = engine()
    master, output = Path(a.catalog).resolve(), Path(a.output).resolve()
    if output.exists() or output.parent == master.parent:
        die('la edición se escribe en un archivo nuevo, fuera de la carpeta del catálogo maestro')
    raw = master.read_bytes()
    if not raw.endswith(b'\r\n'):
        die('el maestro no termina en salto de línea CRLF: formato inesperado')
    rows, plan = parse_master(raw), load_plan(a.plan)
    index = build_index(rows, engine_vocab(core), sha256(raw))
    known, taken, last = Known(index), {r['institution_id'] for r in rows}, collections.Counter()
    for r in rows:
        match = re.fullmatch(r'[A-Z]{2}-[A-Z_]+-(\d+)', r['institution_id'])
        if match:
            last[cell(r)] = max(last[cell(r)], int(match.group(1)))
    in_master = collections.defaultdict(set)
    for r in rows:
        in_master[r['domain'].lower().rstrip('.')].add(cell(r))
    added, skipped, merged, deferred, per_sector = [], [], 0, 0, collections.Counter()
    try:
        pending = json.loads(a.pending or '{}')
    except ValueError:
        pending = None
    if not isinstance(pending, dict) or any(not isinstance(k, str) or type(v) is not int or v < 0 for k, v in pending.items()):
        die('--pending debe ser un objeto JSON {industria: sitios que esperan su primera medición}')
    in_page = page_check(a.state)
    # Los países urgentes del plan entran primero en la edición (el resto conserva el orden de la cola).
    for queued in sorted(read(a.state, 'queue'), key=lambda r: r['country'] not in plan['priority_countries']):
        if cell(queued) in in_master.get(queued['domain'], ()):
            merged += 1                                    # entró en una edición anterior
            continue
        # Se valida todo de nuevo contra el maestro real: el índice de la VM pudo quedar atrás.
        row, bad = normalize(dict(queued, subsector=queued['subsector'] or queued['category']), index, plan, queued['batch'], queued['received_on'])
        row['reason'] = queued['reason'] if queued['reason'] in ('ASSOCIATION', 'DISTINCT') else ''
        # Una asociación aprobada suma a otro país el sitio que ya está en el catálogo, con el nombre que tiene allí: si la
        # cola lo trae con «www.» quedaba frenada como subdominio de ese mismo sitio (tres casos, del 13 al 20 de diciembre
        # de 2026, destrabados a mano el 1 de enero de 2027).
        if queued['domain'] == 'www.' + row['domain'] and not (row['reason'] == 'ASSOCIATION' and row['domain'] in in_master):
            row['domain'] = queued['domain']               # admitido con «www.» porque el nombre sin él no resuelve
        problem = bad or (known.conflict(row) or (None, None, None))[1:]
        if problem[0]:
            skipped.append((queued['domain'], problem[0], problem[1]))
            continue
        hits = in_page({'institution_name': row['institution_name'], 'domain': row['domain']}) if in_page else []
        if hits:
            skipped.append((queued['domain'], 'NAME_IN_PAGE', 'su %s «%s» aparece en %s: cambiar esa palabra de la página para que entre' % (hits[0][1], hits[0][2], hits[0][0])))
            continue
        # El tope por industria descuenta los sitios que ya esperan su primera medición (--pending): entre los dos nunca
        # superan lo que la autorización permanente deja medir por industria y corrida (15 de diciembre de 2026).
        if (a.max and len(added) >= a.max) or (a.max_per_sector and per_sector[row['sector']] >= a.max_per_sector - pending.get(row['sector'], 0)):
            deferred += 1                                  # no se pierde: sigue en la cola y entra en la edición siguiente
            continue
        per_sector[row['sector']] += 1
        known.add(row, 'esta edición')
        key = cell(row)
        while True:
            last[key] += 1
            identifier = '%s-%s-%03d' % (row['country'], ID_LABEL.get(row['sector'], row['sector']), last[key])
            if identifier not in taken:
                break
        taken.add(identifier)
        added.append([identifier, row['institution_name'], row['country'], row['sector'], row['ownership'], row['domain'], 'https://%s/' % row['domain'], 'true',
                      row['subsector'], REGION_SPELLING.get(row['region'], row['region'])])
    if not added:
        die('la cola no tiene altas admisibles: no hay edición que armar')
    buffer = io.StringIO(newline='')
    csv.writer(buffer, lineterminator='\r\n').writerows(added)
    edition = raw + buffer.getvalue().encode('utf-8')
    if len(edition) > ENGINE_MAX_BYTES or len(rows) + len(added) > ENGINE_MAX_ROWS:
        die('la edición supera los límites del motor (4 MB, 20.000 filas)')
    # El motor es quien decide: debe aceptar la edición y dejar intacto todo lo que ya estaba medido.
    before, after = campaign.catalogue(raw), campaign.catalogue(edition)
    if after['records'] != len(rows) + len(added):
        die('el motor no ve la edición como «maestro + altas»: no se escribe nada')
    approved = {r[0] for r in added if r[5] in before['groups']}          # sitios existentes sumados a otro país, aprobados a mano
    for domain, group in before['groups'].items():
        now = after['groups'].get(domain, [])
        extra = [x for x in now if x not in group]
        if len(now) != len(group) + len(extra) or any(x['id'] not in approved for x in extra):
            die('la edición altera las asociaciones de %s, que ya estaba en el catálogo: no se escribe nada' % domain)
    if set(after['groups']) - set(before['groups']) != {r[5] for r in added if r[5] not in before['groups']}:
        die('los dominios nuevos no coinciden con las altas: no se escribe nada')
    # ¿Siguen valiendo, con esta edición, las mediciones firmadas bajo el maestro actual? Lo decide el motor
    # (desde la 0.9.21: un catálogo que solo crece por el final conserva sus registros).
    keeps = hasattr(campaign, 'bound') and edition.startswith(raw) and all(campaign.bound(after, before['source_sha256'], d) for d in before['groups'])
    with open(output, 'xb', opener=lambda p, f: os.open(p, f, 0o600)) as handle:
        handle.write(edition)
    by_cell = collections.Counter(r[2] + ' · ' + r[3] for r in added)
    print('Edición escrita: %s' % output)
    if approved:
        print('  asociaciones aprobadas de sitios que ya estaban en otro país: %d' % len(approved))
    print('  filas: %d → %d (+%d) · omitidas por conflicto: %d · ya incorporadas en ediciones anteriores: %d' % (len(rows), len(rows) + len(added), len(added), len(skipped), merged))
    if deferred:
        print('  quedan en la cola para la edición siguiente (tope por edición): %d' % deferred)
    print('  SHA-256 maestro actual: %s' % sha256(raw))
    print('  SHA-256 de la edición:  %s' % sha256(edition))
    print('  altas por celda: ' + ' · '.join('%s %d' % kv for kv in sorted(by_cell.items())))
    for domain, reason, detail in skipped:
        print('  omitida %s: %s (%s)' % (domain, reason, detail))
    if keeps:
        print('El motor conserva con esta edición las mediciones de los %d sitios del maestro actual: al activarla solo quedan por medir los sitios nuevos.' % len(before['groups']))
        print('Activarla es un paso manual (README, «Activar una edición»).')
    else:
        print('NO ACTIVAR con este motor (README, «Activar una edición»): al reemplazar el maestro, los sitios ya medidos')
        print('dejarían de contar y el motor no los volvería a medir. Hace falta el motor 0.9.21 o posterior.')
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description='Q-MONITOR-314 · crecimiento del catálogo')
    parser.add_argument('--state', type=Path, default=HERE / 'state', help='carpeta de estado (cola, pendientes, índice)')
    parser.add_argument('--plan', default=str(HERE / 'plan.json'))
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('index', help='[estación] índice del catálogo maestro para detectar duplicados')
    p.add_argument('--catalog', default=str(ROOT / 'examples' / 'institutions.csv'))
    p.set_defaults(run=cmd_index)
    p = sub.add_parser('targets', help='celdas a investigar esta noche')
    p.add_argument('--json', action='store_true')
    p.add_argument('--lane', choices=('all', 'registers', 'listings'), default='all', help='all: bolsas y registros juntos; registers / listings: cada agente por separado')
    p.add_argument('--date')
    p.set_defaults(run=cmd_targets)
    p = sub.add_parser('parts', help='reparte las celdas de la noche en varios pedidos al agente')
    p.add_argument('--targets', required=True)
    p.add_argument('--prefix', required=True, help='los pedidos se escriben como PREFIJO.NN.targets.json')
    p.set_defaults(run=cmd_parts)
    p = sub.add_parser('prompt', help='pedido para el agente de descubrimiento')
    p.add_argument('--targets', required=True)
    p.set_defaults(run=cmd_prompt)
    p = sub.add_parser('intake', help='valida un lote de propuestas y descarta duplicados')
    p.add_argument('file')
    p.add_argument('--targets')
    p.add_argument('--date')
    p.set_defaults(run=cmd_intake)
    p = sub.add_parser('admit', help='admite el cupo del día en la cola de altas')
    p.add_argument('--date')
    p.add_argument('--no-dns', action='store_true', help='no comprobar la resolución DNS (pruebas)')
    p.add_argument('--note', default='')
    p.set_defaults(run=cmd_admit)
    p = sub.add_parser('status', help='estado de la cola')
    p.set_defaults(run=cmd_status)
    for name, text in (('release', 'pasa a pendientes lo que estaba en revisión'), ('drop', 'descarta dominios de la cola, los pendientes o la revisión')):
        p = sub.add_parser(name, help=text)
        p.add_argument('domains', nargs='+')
        p.set_defaults(run=cmd_review)
    p = sub.add_parser('build-edition', help='[estación] arma la edición siguiente del catálogo en un archivo aparte')
    p.add_argument('--catalog', default=str(ROOT / 'examples' / 'institutions.csv'))
    p.add_argument('--output', required=True)
    p.add_argument('--max', type=int, default=0, help='altas como máximo en esta edición (0: todas); el resto queda en la cola')
    p.add_argument('--max-per-sector', type=int, default=0, help='altas como máximo por industria en esta edición (0: sin tope)')
    p.add_argument('--pending', default='', help='JSON {industria: sitios que ya esperan su primera medición}: se descuentan del tope por industria')
    p.set_defaults(run=cmd_build)
    a = parser.parse_args(argv)
    return a.run(a) or 0


if __name__ == '__main__':
    sys.exit(main())
