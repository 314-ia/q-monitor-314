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
    region = index['country_region'].get(row['country']) or plan['new_countries'].get(row['country'])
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
    if any(type(plan.get(k)) is not int or plan[k] < 1 for k in numbers) or plan['daily_min'] > plan['daily_max'] or plan['daily_max'] > 200:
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


def targets(index, plan, rows, stats, day):
    """Las celdas a investigar esta noche, con todas las industrias representadas: primero las de los países nuevos
    y las de las industrias nuevas (en todos los países) hasta su objetivo; después, la celda más chica de cada
    industria en todo el catálogo."""
    counts = cell_counts(index, not_yet_merged(index, rows['queue']), rows['backlog'])
    if len(rows['backlog']) >= 2 * plan['daily_max']:
        return {'date': day, 'phase': 'backlog', 'cells': [], 'note': 'hay pendientes para más de dos días: no se piden propuestas nuevas'}
    sectors, fresh = index['vocab']['sectors'], list(plan['new_countries'])
    everywhere = sorted(set(index['country_region']) | set(fresh))
    pool = [(c, s) for c in fresh for s in sectors if counts[c + '|' + s] < plan['cell_target']]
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

    pool = sorted((x for x in pool if not resting(x[0] + '|' + x[1])), key=lambda x: counts[x[0] + '|' + x[1]])
    # Una celda por industria (la que menos tiene); si quedan lugares, las siguientes más chicas. Ninguna noche es de una sola industria.
    chosen, seen = [], set()
    for item in pool:
        if item[1] not in seen:
            chosen.append(item)
            seen.add(item[1])
    chosen = chosen[:plan['cells_per_night']]
    chosen += [item for item in pool if item not in chosen][:plan['cells_per_night'] - len(chosen)]
    cells = []
    for country, sector in chosen:
        key = country + '|' + sector
        mine = [r for name in ('queue', 'backlog', 'held') for r in rows[name] if cell(r) == key]
        # Los nombres conocidos son los de todo el país, en cualquier industria: una institución no se propone dos veces
        # con otro sitio ni bajo otra industria.
        cells.append({'country': country, 'sector': sector, 'have': counts[key], 'ask': plan['ask_per_cell'],
                      'known_domains': sorted(set(index['cells'].get(key, {}).get('domains', [])) | {r['domain'] for r in mine}),
                      'known_names': sorted({r['institution_name'] for name in ('queue', 'backlog', 'held') for r in rows[name] if r['country'] == country})})
    return {'date': day, 'phase': phase, 'cells': cells, 'note': ''}


def cmd_targets(a):
    index, plan = load_index(a.state), load_plan(a.plan)
    rows = {name: read(a.state, name) for name in FILES}
    result = targets(index, plan, rows, read_json(a.state / 'cells.json', {}), a.date or today_utc())
    if a.json:
        print(json.dumps(result, ensure_ascii=False, indent=1))
    else:
        print('Fase: %s%s' % (result['phase'], ' · ' + result['note'] if result['note'] else ''))
        for c in result['cells']:
            print('  %s · %-8s tiene %3d · pedir %d' % (c['country'], c['sector'], c['have'], c['ask']))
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
        lines = ['### %s · %s — propose up to %d' % (c['country'], c['sector'], c['ask'])]
        lines.append('Already known domains (do not propose): ' + (', '.join(c['known_domains']) or 'none yet'))
        if c['known_names']:
            lines.append('Institutions of this country already known, in any sector (do not propose them again, under any name or website): ' + '; '.join(c['known_names']))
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
        for name in ('backlog', 'held', 'rejected'):
            write(a.state, name, rows[name])
        if a.targets:
            stats = read_json(a.state / 'cells.json', {})
            for c in read_json(Path(a.targets)).get('cells', []):
                key = c['country'] + '|' + c['sector']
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
            position = min(range(len(pending)), key=lambda i: (counts[cell(pending[i])], i))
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
    for queued in read(a.state, 'queue'):
        if cell(queued) in in_master.get(queued['domain'], ()):
            merged += 1                                    # entró en una edición anterior
            continue
        # Se valida todo de nuevo contra el maestro real: el índice de la VM pudo quedar atrás.
        row, bad = normalize(dict(queued, subsector=queued['subsector'] or queued['category']), index, plan, queued['batch'], queued['received_on'])
        row['reason'] = queued['reason'] if queued['reason'] in ('ASSOCIATION', 'DISTINCT') else ''
        if queued['domain'] == 'www.' + row['domain']:
            row['domain'] = queued['domain']               # admitido con «www.» porque el nombre sin él no resuelve
        problem = bad or (known.conflict(row) or (None, None, None))[1:]
        if problem[0]:
            skipped.append((queued['domain'], problem[0], problem[1]))
            continue
        if (a.max and len(added) >= a.max) or (a.max_per_sector and per_sector[row['sector']] >= a.max_per_sector):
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
    p.set_defaults(run=cmd_build)
    a = parser.parse_args(argv)
    return a.run(a) or 0


if __name__ == '__main__':
    sys.exit(main())
