#!/usr/bin/env python3
"""Q-MONITOR-314 · «News & deadlines»: the news of the section.

The news live in news.json, in the three languages of the page, and are drawn into assets/index.html between two marks,
newest first and fifteen to a page. Since 1 January 2027 (operator's request) an agent looks every night for what
governments and the standards bodies NIST and IETF published about post-quantum cryptography, and proposes notes. The
agent only proposes: a note enters the page when this program, which reads no instructions from anyone, finds that

  - its address is a page of an official host (OFFICIAL_HOSTS), not yet cited in the section;
  - the page itself, loaded here, prints the date of the note, speaks of the subject and contains, word for word,
    the passages the agent quoted from it;
  - its three texts have the expected shape and name no institution of the catalogue and no vendor (the guard of the page).

What does not pass waits in news-held.json for a person, with the reason. After adding notes the tests of the page
are run, and if one fails the page and the list go back to what they were: a night without news never stops an edition.

    python public-edition/news.py render          draw news.json into the page
    python public-edition/news.py check FILE      say what would hold each proposed note; changes nothing
    python public-edition/news.py merge FILE      add the notes of FILE that pass every check ({"items":[…]})
    python public-edition/news.py nightly         ask the agent, then merge (run before the night's cycle)
"""
import argparse, datetime, html, json, os, pathlib, re, shutil, subprocess, sys, tempfile, unicodedata, urllib.parse

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
NEWS, HELD, PAGE, PROMPT = HERE / 'news.json', HERE / 'news-held.json', HERE / 'assets' / 'index.html', HERE / 'news_prompt.md'
LOG = ROOT / 'logs' / 'noticias'
SCHEMA = 'qmonitor-news-v1'
LANGS = ('en', 'es', 'pt')
PER_PAGE = 15          # notes to a page (operator's request, 1 January 2027)
NIGHT_MAX = 3          # notes that one night may add
WINDOW = 14            # days back that a night's note may be dated
# One run by hand may look further back and add more (the first one, 1 January 2027, to bring the section up to date).
try: NIGHT_MAX, WINDOW = min(12, max(1, int(os.environ.get('QMONITOR_NEWS_MAX', NIGHT_MAX)))), min(120, max(1, int(os.environ.get('QMONITOR_NEWS_WINDOW', WINDOW))))
except ValueError: pass
BEGIN, END = '<!-- news:begin -->', '<!-- news:end -->'
# Hosts whose pages may be cited. Operator's instruction (1 January 2027): sites of the highest trust, of the United States
# and of Europe. Here that means governments, their agencies and the institutions of the European Union, plus the two
# standards bodies the page already names (NIST, IETF): no media and no companies, which the page may not name. ETSI, the
# European standards body, was added by the operator's decision the same day. A host matches itself and its subdomains.
OFFICIAL_HOSTS = ('nsa.gov', 'cisa.gov', 'nist.gov', 'whitehouse.gov', 'federalregister.gov', 'defense.gov', 'war.gov', 'dni.gov', 'gao.gov', 'congress.gov',
                  'ietf.org', 'rfc-editor.org', 'etsi.org',
                  'europa.eu', 'ncsc.gov.uk', 'gov.uk', 'bsi.bund.de', 'cyber.gouv.fr', 'ncsc.nl', 'aivd.nl', 'ccn.cni.es', 'ccn-cert.cni.es', 'incibe.es',
                  'acn.gov.it', 'ncsc.admin.ch')
# Listing pages of official sites that refuse the agent's own reader (nsa.gov answers it 403): the program loads them
# with the browser and hands the agent the text of what they list about the subject.
PRELOAD = ('https://www.nsa.gov/Press-Room/Press-Releases-Statements/',)
SUBJECT = re.compile(r'quantum|pqc|cryptograph|cnsa', re.I)
# Words the page may not use about itself (test_page_does_not_present_itself_as_a_draft): a note says it another way.
RESERVED = re.compile(r'\b(?:local|locales|locally|localmente|preview|preliminary|preliminar|preliminares|provisional|snapshot|draft|borrador|rascunho)\b', re.I)
MONTHS = {'en': ('January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'),
          'es': ('enero', 'febrero', 'marzo', 'abril', 'mayo', 'junio', 'julio', 'agosto', 'septiembre', 'octubre', 'noviembre', 'diciembre'),
          'pt': ('janeiro', 'fevereiro', 'março', 'abril', 'maio', 'junho', 'julho', 'agosto', 'setembro', 'outubro', 'novembro', 'dezembro'),
          'fr': ('janvier', 'février', 'mars', 'avril', 'mai', 'juin', 'juillet', 'août', 'septembre', 'octobre', 'novembre', 'décembre'),
          'de': ('Januar', 'Februar', 'März', 'April', 'Mai', 'Juni', 'Juli', 'August', 'September', 'Oktober', 'November', 'Dezember'),
          'it': ('gennaio', 'febbraio', 'marzo', 'aprile', 'maggio', 'giugno', 'luglio', 'agosto', 'settembre', 'ottobre', 'novembre', 'dicembre'),
          'nl': ('januari', 'februari', 'maart', 'april', 'mei', 'juni', 'juli', 'augustus', 'september', 'oktober', 'november', 'december')}
WORDS = {'source': {'en': 'Source', 'es': 'Fuente', 'pt': 'Fonte'},
         'newer': {'en': 'Newer', 'es': 'Más recientes', 'pt': 'Mais recentes'},
         'older': {'en': 'Older', 'es': 'Anteriores', 'pt': 'Anteriores'},
         'note': {'en': 'Looked for every night in official sources. Last search: %s.', 'es': 'Se buscan cada noche en fuentes oficiales. Última búsqueda: %s.',
                  'pt': 'Buscadas toda noite em fontes oficiais. Última busca: %s.'}}
LIMITS = {'title': (20, 120), 'text': (120, 640), 'place': (3, 40)}
BAD = re.compile(r'[<>\x00-\x1f\x7f]|https?:|www\.', re.I)
URL = re.compile(r"https://[A-Za-z0-9._~:/?=%+,;@()!-]{8,280}")
TOPIC = re.compile(r'post-?quantum|quantum[- ](?:resistant|safe|secure|vulnerable)|\bpqc\b|\bcnsa\b|ml-kem|ml-dsa|cu[aá]ntic|quantique|quanten|qu[aâ]ntic')
UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36'
FIELDS = ('date', 'place', 'title', 'text', 'source', 'url')


def today_utc(): return datetime.datetime.now(datetime.timezone.utc).date().isoformat()


def load(path=None):
    data = json.loads((path or NEWS).read_text(encoding='utf-8'))
    if not isinstance(data, dict) or data.get('schema') != SCHEMA or not isinstance(data.get('items'), list): raise ValueError('news.json: no tiene el esquema %s' % SCHEMA)
    datetime.date.fromisoformat(data['checked'])
    return data


def official(url):
    """An address that may be cited: https, nothing but a path (and a plain query) on an official host."""
    if not isinstance(url, str) or not URL.fullmatch(url): return False
    p = urllib.parse.urlsplit(url); host = p.hostname or ''
    return p.scheme == 'https' and p.port is None and not p.username and not p.fragment and any(host == h or host.endswith('.' + h) for h in OFFICIAL_HOSTS)


def urls(path=None):
    """The addresses the news cite, for the name guard of the page (generate.OFFICIAL). Each must be official."""
    out = [item['url'] for item in load(path)['items']]
    bad = [u for u in out if not official(u)]
    if bad or len(set(out)) != len(out): raise ValueError('news.json: dirección repetida o no oficial: %s' % (bad or 'repetida'))
    return out


def day(date, lang):
    y, m, d = map(int, date.split('-'))
    return '%d %s %d' % (d, MONTHS[lang][m - 1], y) if lang == 'en' else '%d de %s de %d' % (d, MONTHS[lang][m - 1], y)


def article(item, lang):
    e = lambda s: html.escape(s, quote=False)
    return ('<article><p class="when"><time datetime="%s">%s · %s</time></p><h4>%s</h4><p>%s</p><p class="src">%s: <a href="%s" target="_blank" rel="noopener noreferrer">%s</a></p></article>'
            % (item['date'], day(item['date'], lang), e(item['place'][lang]), e(item['title'][lang]), e(item['text'][lang]), WORDS['source'][lang], item['url'], e(item['source'])))


def render(data):
    """The part of the page between the two marks: when the sources were last searched and, per language, every note,
    newest first. With more notes than fit a page, a pager that the page's script brings to life; without the script all
    of them stay in sight."""
    items = sorted(data['items'], key=lambda i: i['date'], reverse=True)
    out = [BEGIN, ''.join('<p class="muted newsnote" lang="%s">%s</p>' % (l, WORDS['note'][l] % day(data['checked'], l)) for l in LANGS)]
    for lang in LANGS:
        out.append('<div class="news" lang="%s">' % lang)
        out += [article(i, lang) for i in items]
        if len(items) > PER_PAGE:
            out.append('<p class="newspager" data-per="%d" hidden><button type="button" data-go="-1">%s</button><b></b><button type="button" data-go="1">%s</button></p>' % (PER_PAGE, WORDS['newer'][lang], WORDS['older'][lang]))
        out.append('</div>')
    return '\n'.join(out + [END])


def draw(data, page):
    if page.count(BEGIN) != 1 or page.count(END) != 1 or page.index(BEGIN) > page.index(END): raise ValueError('index.html: faltan las marcas de las noticias')
    return page[:page.index(BEGIN)] + render(data) + page[page.index(END) + len(END):]


def put(path, text):
    tmp = path.with_name(path.name + '.new'); tmp.write_text(text, encoding='utf-8'); os.replace(tmp, path)


def dump(data): return json.dumps(data, ensure_ascii=False, indent=1) + '\n'


# ---- What holds a proposed note ------------------------------------------------------------------------------------

def shape(item, known, today, window=WINDOW):
    """Reasons of form: fields, lengths, date, address. `known`: addresses already cited. Empty list: none."""
    if not isinstance(item, dict): return ['FORMA: no es un objeto']
    why = []
    for f in ('title', 'text', 'place'):
        v = item.get(f)
        if not isinstance(v, dict) or set(v) != set(LANGS): why.append('FORMA: %s no trae en, es y pt' % f); continue
        for lang in LANGS:
            s = v[lang]
            if not isinstance(s, str) or not LIMITS[f][0] <= len(s) <= LIMITS[f][1] or s != s.strip() or BAD.search(s):
                why.append('FORMA: %s.%s (de %d a %d caracteres, sin marcas ni direcciones)' % (f, lang, *LIMITS[f]))
    s = item.get('source')
    if not isinstance(s, str) or not 2 <= len(s) <= 40 or s != s.strip() or BAD.search(s): why.append('FORMA: source')
    try:
        d = datetime.date.fromisoformat(item.get('date')); now = datetime.date.fromisoformat(today)
        if d > now: why.append('FECHA: es posterior a hoy')
        elif window is not None and (now - d).days > window: why.append('FECHA: tiene más de %d días' % window)
    except (TypeError, ValueError): why.append('FORMA: date')
    if not official(item.get('url')): why.append('FUENTE: la dirección no es de un sitio oficial admitido')
    elif item['url'] in known: why.append('REPETIDA: esa página ya está citada')
    q = item.get('quotes')
    if not isinstance(q, list) or not 1 <= len(q) <= 4 or not all(isinstance(x, str) and 30 <= len(x) <= 400 for x in q): why.append('FORMA: quotes (de 1 a 4 pasajes textuales de 30 a 400 caracteres)')
    return why


def named(item):
    """Terms the texts of the note may not put in the page: names of the catalogue or of vendors (the guard of generate.py)
    and the words the page does not use about itself."""
    import generate
    text = '\n'.join([item['source']] + [item[f][l] for f in ('place', 'title', 'text') for l in LANGS])
    return sorted({term for _, _, term in generate.audit({'noticia': text}, generate.catalogue_rows(), [m['label'] for m in generate.load_networks().values()])} | {w.lower() for w in RESERVED.findall(text)})


def norm(s):
    s = unicodedata.normalize('NFKC', s).translate({0x2018: "'", 0x2019: "'", 0x201c: '"', 0x201d: '"', 0x2010: '-', 0x2011: '-', 0x2012: '-', 0x2013: '-', 0x2014: '-', 0x2212: '-', 0xa0: ' ', 0xad: None, 0x200b: None, 0xfeff: None})
    return re.sub(r'\s+', ' ', s).strip().casefold()


def plain(markup):
    """The text a reader sees in a loaded page, as written."""
    markup = re.sub(r'<(script|style|noscript|template)\b.*?</\1\s*>|<!--.*?-->', ' ', markup, flags=re.S | re.I)
    return re.sub(r'\s+', ' ', html.unescape(re.sub(r'<[^>]+>', ' ', markup))).strip()


def visible(markup): return norm(plain(markup))


def dom(url, tmp, timeout=90):
    browser = next((b for b in ('/usr/bin/chromium', 'chromium', 'google-chrome') if shutil.which(b)), None)
    if not browser: raise RuntimeError('no hay navegador para leer la página')
    return subprocess.run([browser, '--headless=new', '--no-sandbox', '--disable-gpu', '--user-data-dir=' + tmp, '--user-agent=' + UA, '--virtual-time-budget=9000', '--dump-dom', url],
                          capture_output=True, timeout=timeout).stdout.decode('utf-8', 'replace')


def fetch(url, timeout=90):
    """The text of an official page, loaded as a browser would; of a PDF, what pdftotext reads in it. Raises on failure."""
    with tempfile.TemporaryDirectory(prefix='qmonitor-news-') as tmp:
        if urllib.parse.urlsplit(url).path.lower().endswith('.pdf'):
            if not shutil.which('pdftotext') or not shutil.which('curl'): raise RuntimeError('no hay con qué leer un PDF')
            pdf = os.path.join(tmp, 'doc.pdf')
            subprocess.run(['curl', '-sS', '-L', '--proto', '=https', '--max-time', str(timeout), '--max-filesize', '30000000', '-A', UA, '-o', pdf, url], check=True, capture_output=True, timeout=timeout + 10)
            return re.sub(r'\s+', ' ', subprocess.run(['pdftotext', '-q', pdf, '-'], check=True, capture_output=True, timeout=60).stdout.decode('utf-8', 'replace'))
        return plain(dom(url, tmp, timeout))


def dated(date, text):
    """Whether the page prints that day, in one of the usual ways of writing it."""
    y, m, d = map(int, date.split('-')); ways = {date, '%d/%d/%d' % (d, m, y), '%02d/%02d/%d' % (d, m, y), '%d/%d/%d' % (m, d, y), '%02d/%02d/%d' % (m, d, y), '%02d.%02d.%d' % (d, m, y), '%d.%d.%d' % (d, m, y)}
    for names in MONTHS.values():
        name = names[m - 1]
        for n in {name, name[:3], name[:3] + '.', name[:4], name[:4] + '.'}:
            ways |= {'%d %s %d' % (d, n, y), '%02d %s %d' % (d, n, y), '%s %d, %d' % (n, d, y), '%s %02d, %d' % (n, d, y), '%d de %s de %d' % (d, n, y), '%d. %s %d' % (d, n, y), '%der %s %d' % (d, n, y)}
    return any(norm(w) in text for w in ways)


def evidence(item, read=fetch):
    """Reasons found in the source itself: the page must load, print the date, speak of the subject and contain the quotes."""
    try: text = norm(read(item['url']))
    except Exception as e: return ['PÁGINA: no se pudo leer (%s)' % (str(e)[:80] or type(e).__name__)]
    if len(text) < 400: return ['PÁGINA: llegó vacía o bloqueada (%d caracteres)' % len(text)]
    why = []
    if not TOPIC.search(text): why.append('TEMA: la página no habla de criptografía poscuántica')
    if not dated(item['date'], text): why.append('FECHA: la página no muestra el %s' % item['date'])
    missing = [q for q in item['quotes'] if norm(q).strip(' .,;:"\'') not in text]
    if missing: why.append('CITA: %d de %d pasajes no están en la página («%s…»)' % (len(missing), len(item['quotes']), missing[0][:60]))
    return why


def problems(item, known, today, window=WINDOW, read=fetch):
    why = shape(item, known, today, window)
    if not why:
        terms = named(item)
        if terms: why.append('NOMBRES O PALABRAS RESERVADAS: ' + ', '.join('«%s»' % t for t in terms[:12]))
    if not why and read: why = evidence(item, read)
    return why


# ---- Adding notes --------------------------------------------------------------------------------------------------

def tests_pass():
    done = subprocess.run([sys.executable, '-B', '-m', 'unittest', '-q', 'test_public_edition.py'], cwd=HERE, capture_output=True, timeout=600)
    return done.returncode == 0, done.stderr.decode('utf-8', 'replace')[-1500:]


def merge(candidates, today=None, window=WINDOW, read=fetch, limit=NIGHT_MAX, searched=False, verify=tests_pass):
    """Adds the candidates that pass; the others wait in news-held.json. Returns (added, held, message). With `searched`
    the day of the last search moves to today even if nothing is added."""
    today = today or today_utc(); data = load(); before = (NEWS.read_text(encoding='utf-8'), PAGE.read_text(encoding='utf-8'))
    import generate
    known = {i['url'] for i in data['items']} | set(generate.OFFICIAL_FIXED)
    added, held = [], []
    for item in (candidates if isinstance(candidates, list) else [])[:12]:
        why = problems(item, known, today, window, read)
        if not why and len(added) >= limit: why = ['TOPE: ya entraron %d esta noche' % limit]
        if why: held.append({'on': today, 'why': why, 'item': item}); continue
        added.append({**{f: item[f] for f in FIELDS}, 'added': today}); known.add(item['url'])
    try: waiting = json.loads(HELD.read_text(encoding='utf-8'))
    except (OSError, ValueError): waiting = []
    if not isinstance(waiting, list): waiting = []
    if held: put(HELD, dump(waiting + held))
    if not added and not searched: return added, held, 'sin cambios'
    # One note at a time: each is drawn and the tests of the page are run; the one that breaks them is taken back and waits.
    kept, said = [], 'página al día'
    def apply(notes, move):
        now = json.loads(before[0]); now['items'] = sorted(notes + now['items'], key=lambda i: i['date'], reverse=True)     # newest first; of one day, the new ones first
        if move: now['checked'] = today
        put(NEWS, dump(now)); put(PAGE, draw(now, before[1])); return verify()
    if searched and not apply([], True)[0]:
        put(NEWS, before[0]); put(PAGE, before[1]); searched = False; said = 'las pruebas de la página ya fallaban antes de sumar nada: no se tocó nada'
        held += [{'on': today, 'why': ['PRUEBAS: las pruebas de la página ya fallaban; la nota no se probó'], 'item': n} for n in added]; added = []
    for note in added:
        ok, _ = apply([note] + kept, searched)
        if ok: kept.insert(0, note)
        else: held.append({'on': today, 'why': ['PRUEBAS: con esta nota fallan las pruebas de la página'], 'item': note})
    kept.reverse()      # in the order they were proposed: the most important first
    if kept or searched: apply(kept, searched)
    else: put(NEWS, before[0]); put(PAGE, before[1])
    if held: put(HELD, dump(waiting + held))
    return kept, held, said


# ---- The agent -----------------------------------------------------------------------------------------------------

def preload(known, each=4, size=9000, read=fetch, listing_reader=None):
    """[(address, text)] of what the PRELOAD listings show about the subject and is not cited yet, loaded here."""
    out = []
    for page in PRELOAD:
        try:
            with tempfile.TemporaryDirectory(prefix='qmonitor-news-') as tmp: markup = (listing_reader or dom)(page, tmp)
        except Exception: continue
        found = 0
        for href, label in re.findall(r'<a\b[^>]*\bhref="([^"]+)"[^>]*>(.*?)</a>', markup, re.S | re.I):
            url = urllib.parse.urljoin(page, html.unescape(href)).split('#')[0]
            if found >= each: break
            if url in known or url.rstrip('/') == page.rstrip('/') or any(url == u for u, _ in out) or not official(url) or not SUBJECT.search(url + ' ' + label): continue
            try: text = read(url)
            except Exception: continue
            if TOPIC.search(norm(text)): out.append((url, text[:size])); found += 1
    return out


def answer_items(raw):
    """The proposals in what the agent printed: the envelope of `claude -p --output-format json`, then a JSON object in its text."""
    try: text = json.loads(raw).get('result', '')
    except (ValueError, AttributeError): text = raw
    start, end = text.find('{'), text.rfind('}')
    try: items = json.loads(text[start:end + 1]).get('items')
    except (ValueError, AttributeError): return None
    return items if isinstance(items, list) else None


def ask(prompt, tools, stamp, name, minutes):
    LOG.mkdir(parents=True, exist_ok=True)
    work = tempfile.mkdtemp(prefix='qmonitor-news-agent-')      # an empty folder: the agent has nothing to read but the web
    cmd = [os.environ.get('QMONITOR_CLAUDE', 'claude'), '-p', '--model', os.environ.get('QMONITOR_NEWS_MODEL', 'opus'), '--tools', tools, '--allowedTools', tools,
           '--strict-mcp-config', '--no-session-persistence', '--max-budget-usd', os.environ.get('QMONITOR_NEWS_BUDGET_USD', '5'), '--output-format', 'json']
    try:
        done = subprocess.run(cmd, input=prompt.encode(), capture_output=True, timeout=60 * minutes, cwd=work)
        (LOG / ('%s.%s.json' % (stamp, name))).write_bytes(done.stdout); (LOG / ('%s.%s.log' % (stamp, name))).write_bytes(done.stderr)
        return done.stdout.decode('utf-8', 'replace') if done.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired) as e:
        (LOG / ('%s.%s.log' % (stamp, name))).write_text(repr(e)); return None
    finally: shutil.rmtree(work, ignore_errors=True)


def nightly():
    today = today_utc(); stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ'); data = load()
    # A cycle that was cut and is resumed the same night starts this again: one search a day is enough.
    if data['checked'] == today and not os.environ.get('QMONITOR_NEWS_WINDOW'): return 'Noticias: ya se buscó hoy (%s); la página queda como está' % today
    import generate
    known = [i['url'] for i in data['items']] + list(generate.OFFICIAL_FIXED)
    try: known += [h['item']['url'] for h in json.loads(HELD.read_text(encoding='utf-8')) if isinstance(h.get('item', {}).get('url'), str)]
    except (OSError, ValueError, AttributeError, TypeError): pass
    since = (datetime.date.fromisoformat(today) - datetime.timedelta(days=WINDOW)).isoformat()
    prompt = (PROMPT.read_text(encoding='utf-8').replace('{today}', today).replace('{since}', since).replace('{hosts}', ', '.join(OFFICIAL_HOSTS))
              .replace('{known}', '\n'.join('- ' + u for u in dict.fromkeys(known))).replace('{max}', str(NIGHT_MAX))
              .replace('{preloaded}', '\n\n'.join('### %s\n\n%s' % page for page in preload(set(known))) or '(none tonight)'))
    raw = ask(prompt, 'WebSearch,WebFetch', stamp, 'busqueda', 20)
    items = answer_items(raw) if raw else None
    if items is None: return 'Noticias: el agente no respondió o no se entendió su respuesta; la página queda como estaba (logs/noticias/%s.*)' % stamp
    # A word of a text may be the name of a catalogued institution: the agent gets one chance to say it another way.
    clash = {}
    for n, item in enumerate(items[:12]):
        if not shape(item, set(known), today):
            terms = named(item)
            if terms: clash[n] = terms
    if clash:
        again = ask('Rewrite the "place", "title" and "text" fields (en, es, pt) and "source" of these notes so that none of the listed terms appears in them as a whole word, in any language '
                    '(for a document that is not final say "proposal", "consultation version" or "version for comment", and the same idea in Spanish and Portuguese); '
                    'keep the meaning, the facts, the lengths and every other field unchanged. Reply with one JSON object {"items":[…]} holding the notes in the same order, and nothing else.\n\n'
                    + json.dumps([{'avoid': clash[n], 'note': items[n]} for n in clash], ensure_ascii=False), '', stamp, 'nombres', 5)
        fixed = answer_items(again) if again else None
        if fixed and len(fixed) == len(clash):
            for n, new in zip(clash, fixed):
                if isinstance(new, dict): items[n] = {**items[n], **{f: new[f] for f in ('place', 'title', 'text', 'source') if f in new}}
    added, held, said = merge(items, today, searched=True)
    return 'Noticias del %s: %d propuestas · %d publicadas · %d en espera · %s%s' % (today, len(items), len(added), len(held), said.splitlines()[0], ''.join('\n  en espera: %s · %s' % (h['item'].get('url') if isinstance(h['item'], dict) else '?', '; '.join(h['why'])) for h in held))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split('\n')[0]); sub = p.add_subparsers(dest='command', required=True)
    sub.add_parser('render'); sub.add_parser('nightly')
    for name in ('check', 'merge'):
        q = sub.add_parser(name); q.add_argument('file'); q.add_argument('--any-date', action='store_true', help='admite notas de más de %d días' % WINDOW)
    a = p.parse_args(argv)
    sys.path.insert(0, str(HERE))
    if a.command == 'render':
        page = PAGE.read_text(encoding='utf-8'); new = draw(load(), page)
        if new != page: put(PAGE, new)
        print('Noticias dibujadas: %d%s' % (len(load()['items']), '' if new != page else ' (la página ya estaba al día)')); return 0
    if a.command == 'nightly':
        try: said = nightly()
        except Exception as e: said = 'Noticias: no se pudo completar la búsqueda (%s: %s); la página queda como estaba' % (type(e).__name__, str(e)[:200])
        print(said); LOG.mkdir(parents=True, exist_ok=True)
        with open(LOG.parent / 'noticias.log', 'a', encoding='utf-8') as f: f.write(datetime.datetime.now().astimezone().isoformat(timespec='seconds') + ' ' + said + '\n')
        return 0
    items = json.loads(pathlib.Path(a.file).read_text(encoding='utf-8')).get('items'); window = None if a.any_date else WINDOW
    if a.command == 'check':
        import generate
        known = {i['url'] for i in load()['items']} | set(generate.OFFICIAL_FIXED)
        for item in items: print(json.dumps({'url': item.get('url') if isinstance(item, dict) else None, 'why': problems(item, known, today_utc(), window)}, ensure_ascii=False))
        return 0
    added, held, said = merge(items, window=window)
    print('%d publicadas · %d en espera · %s' % (len(added), len(held), said))
    for h in held: print('  en espera: %s · %s' % (h['item'].get('url') if isinstance(h['item'], dict) else '?', '; '.join(h['why'])))
    return 0


if __name__ == '__main__': sys.exit(main())
