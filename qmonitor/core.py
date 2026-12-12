"""Deterministic registry, evidence ledger and metrics. No networking."""
import csv, io, json, sqlite3, hashlib, re
from datetime import date, datetime, timezone, timedelta
from contextlib import closing, contextmanager
from pathlib import Path
from urllib.parse import urlsplit

COUNTRIES = {'AR':'Argentina','UY':'Uruguay','CL':'Chile','PY':'Paraguay','CO':'Colombia','PE':'Perú','MX':'México','ES':'España'}
_CATALOG = json.loads((Path(__file__).with_name('country_catalog.json')).read_text(encoding='utf-8'))
ISO_COUNTRIES = _CATALOG['countries']
REGION_DEFAULTS = _CATALOG['defaults']
REGIONS = ('LATAM','EUROPA','ASIA','NORTH_AMERICA','AFRICA','OCEANIA')
SECTORS = {'BANKING':'Banca','FINTECH':'Fintech','HEALTH':'Salud','ENERGY':'Energía','OIL_GAS':'Oil & Gas','GOV':'Gobierno','TELECOM':'Telecomunicaciones','TECH':'Tecnología'}
OWNERS = {'PUBLIC','PRIVATE','MIXED','UNKNOWN'}
REG_FIELDS = ['institution_id','institution_name','country','sector','ownership','domain','official_source','enabled','subsector']
EV_FIELDS = ['institution_id','service','function','algorithm','claim','attribution','observed_on','source_type','source_ref','excerpt','license_ref','scope']
ALGORITHMS = {'X25519MLKEM768':'HYBRID','SecP256r1MLKEM768':'HYBRID','SecP384r1MLKEM1024':'HYBRID', **{f'ML-KEM-{n}':'PQC_KEM' for n in (512,768,1024)}, **{f'ML-DSA-{n}':'PQC_SIG' for n in (44,65,87)}, **{f'SLH-DSA-{f}-{n}{s}':'PQC_SIG' for f in ('SHA2','SHAKE') for n in (128,192,256) for s in ('s','f')}, 'X25519Kyber768Draft00':'EXPERIMENTAL','RSA':'CLASSICAL','RSA-PSS':'CLASSICAL','ECDSA':'CLASSICAL','ECDHE':'CLASSICAL','X25519':'CLASSICAL','Ed25519':'CLASSICAL','AES-256-GCM':'SYMMETRIC','AES-128-GCM':'SYMMETRIC','ChaCha20-Poly1305':'SYMMETRIC','SHA-256':'HASH','SHA-384':'HASH','TLS1.3':'PROTOCOL','TLS1.2':'PROTOCOL','DNSSEC':'CONTEXT','HSTS':'CONTEXT','NONE':'NONE'}
ALGORITHMS['PQC_UNSPECIFIED']='DOCUMENTARY_UNSPECIFIED'
FUNCTIONS={'UNSPECIFIED','KEY_ESTABLISHMENT','AUTHENTICATION','CERTIFICATE','SIGNATURE','TRANSPORT','SYMMETRIC','HASH','DNS','WEB_POLICY','GOVERNANCE'}
CLAIMS={'NEGOTIATED','SUPPORTED','DEPLOYMENT_REPORTED','PILOT','PLANNED','RESEARCH_PARTICIPATION','NOT_OBSERVED','CERT_ISSUED','CONTEXT'}
ATTRIBUTIONS={'THIRD_PARTY','INSTITUTIONAL','UNKNOWN'}
SOURCES={'LICENSED_DATASET','PUBLIC_CERT_LOG','OFFICIAL_DOCUMENT','ACADEMIC_DATASET','VOLUNTARY_SUBMISSION','PUBLIC_RECORD'}
BUCKETS={'institutional':'Institucional atribuida','third_party':'Perímetro de terceros','unattributed':'Atribución indeterminada','not_observed':'PQC no observado (alcance limitado)','unknown':'Sin evidencia concluyente'}
METHOD='0.1.0'; TECH_DAYS=90; DOC_DAYS=365

def connect(path):
    db=sqlite3.connect(path); db.row_factory=sqlite3.Row; db.execute('PRAGMA foreign_keys=ON'); return db

@contextmanager
def managed_connect(path):
    """Commit or roll back at scope exit, then always close the connection."""
    with closing(connect(path)) as db, db:
        yield db

def init(db):
    db.executescript('''CREATE TABLE IF NOT EXISTS institutions(id TEXT PRIMARY KEY,name TEXT NOT NULL,country TEXT NOT NULL,sector TEXT NOT NULL,ownership TEXT NOT NULL,domain TEXT NOT NULL,official_source TEXT NOT NULL,enabled INTEGER NOT NULL,subsector TEXT NOT NULL,region TEXT NOT NULL DEFAULT '');
    CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY, institution_id TEXT NOT NULL REFERENCES institutions(id), service TEXT NOT NULL, function TEXT NOT NULL, algorithm TEXT NOT NULL, claim TEXT NOT NULL, attribution TEXT NOT NULL, observed_on TEXT NOT NULL, source_type TEXT NOT NULL, source_ref TEXT NOT NULL, excerpt TEXT NOT NULL, license_ref TEXT NOT NULL, scope TEXT NOT NULL, digest TEXT UNIQUE NOT NULL, imported_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS reviews(id INTEGER PRIMARY KEY,evidence_id INTEGER NOT NULL REFERENCES evidence(id),decision TEXT NOT NULL,reviewer TEXT NOT NULL,reason TEXT NOT NULL,reviewed_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS snapshots(id INTEGER PRIMARY KEY,created_at TEXT NOT NULL,as_of TEXT NOT NULL,method TEXT NOT NULL,payload TEXT NOT NULL,digest TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS evidence_institution ON evidence(institution_id,observed_on); CREATE INDEX IF NOT EXISTS reviews_evidence ON reviews(evidence_id,id);''')
    # Additive migration: never rewrite signed snapshots, evidence or reviews.
    if 'region' not in {r[1] for r in db.execute('PRAGMA table_info(institutions)')}:
        db.execute("ALTER TABLE institutions ADD COLUMN region TEXT NOT NULL DEFAULT ''")
    for country,region in REGION_DEFAULTS.items():
        db.execute("UPDATE institutions SET region=? WHERE country=? AND region=''",(region,country))
    db.commit()

def utc_day():
    """Canonical UTC calendar date for day-level evidence and policy cutoffs."""
    return datetime.now(timezone.utc).date()

def utc(): return datetime.now(timezone.utc).isoformat(timespec='seconds')
def digest(obj): return hashlib.sha256(json.dumps(obj,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()
def rows_csv(raw, fields):
    if len(raw)>4_000_000: raise ValueError('CSV supera 4 MB')
    reader=csv.DictReader(io.StringIO(raw.decode('utf-8-sig'),newline=''))
    if fields == REG_FIELDS and reader.fieldnames:
        reader.fieldnames=['region' if k in ('Region','region') else k for k in reader.fieldnames]
    allowed=[set(fields)] + ([set(fields)|{'region'}] if fields==REG_FIELDS else [])
    if not reader.fieldnames or len(set(reader.fieldnames))!=len(reader.fieldnames) or set(reader.fieldnames) not in allowed: raise ValueError('Cabecera CSV incorrecta: '+','.join(fields)+(' [,Region]' if fields==REG_FIELDS else ''))
    for i,r in enumerate(reader,2):
        if i>20001: raise ValueError('Máximo 20.000 filas por importación')
        if None in r or any(v is None for v in r.values()): raise ValueError(f'Fila {i}: columnas incorrectas')
        yield i,{k:v.strip() for k,v in r.items()}

def valid_url(s):
    try:
        p=urlsplit(s); return p.scheme=='https' and bool(p.hostname) and not p.username and not p.password and p.port in (None,443)
    except ValueError: return False

def valid_domain(s):
    return len(s)<=253 and bool(re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}',s))

def import_registry(db,raw):
    count=0; seen=set()
    assignments=dict(REGION_DEFAULTS)
    for c,reg in db.execute("SELECT DISTINCT country,region FROM institutions WHERE region<>''"):
        if c in assignments and assignments[c]!=reg: raise ValueError('Región inconsistente en catálogo existente')
        assignments[c]=reg
    with db:
        for i,r in rows_csv(raw,REG_FIELDS):
            k=r['institution_id']; domain=r['domain'].lower().rstrip('.')
            region=r.get('region', '').upper() or assignments.get(r['country'],'')
            if region not in REGIONS or (r['country'] in assignments and assignments[r['country']]!=region): raise ValueError(f'Fila {i}: región ausente o incompatible con el país')
            assignments[r['country']]=region
            if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}',k) or k in seen or not 1<=len(r['institution_name'])<=200 or r['country'] not in ISO_COUNTRIES or r['sector'] not in SECTORS or r['ownership'] not in OWNERS or not valid_domain(domain) or r['enabled'].lower() not in ('true','false') or (r['official_source'] and not valid_url(r['official_source'])) or len(r['subsector'])>100: raise ValueError(f'Fila {i}: institución inválida o ID duplicado')
            seen.add(k)
            prev=db.execute('SELECT * FROM institutions WHERE id=?',(k,)).fetchone()
            if prev and any(prev[x]!=r[y] for x,y in [('country','country'),('sector','sector')]): raise ValueError(f'Fila {i}: país/sector de ID existente es inmutable; requiere revisión')
            if prev and prev['domain']!=domain and db.execute('SELECT 1 FROM evidence WHERE institution_id=?',(k,)).fetchone(): raise ValueError(f'Fila {i}: dominio con evidencias previas; requiere revisión manual')
            db.execute('''INSERT INTO institutions(id,name,country,sector,ownership,domain,official_source,enabled,subsector,region) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,ownership=excluded.ownership,domain=excluded.domain,official_source=excluded.official_source,enabled=excluded.enabled,subsector=excluded.subsector,region=excluded.region''',(k,r['institution_name'],r['country'],r['sector'],r['ownership'],domain,r['official_source'],int(r['enabled'].lower()=='true'),r['subsector'],region)); count+=1
    return count

def import_evidence(db,raw):
    count=0; duplicate=0
    with db:
        for i,r in rows_csv(raw,EV_FIELDS):
            if not db.execute('SELECT 1 FROM institutions WHERE id=?',(r['institution_id'],)).fetchone(): raise ValueError(f'Fila {i}: institución inexistente')
            try: observed=date.fromisoformat(r['observed_on'])
            except ValueError: raise ValueError(f'Fila {i}: fecha ISO inválida') from None
            if observed>utc_day() or observed.isoformat()!=r['observed_on'] or r['function'] not in FUNCTIONS or r['algorithm'] not in ALGORITHMS or r['claim'] not in CLAIMS or r['attribution'] not in ATTRIBUTIONS or r['source_type'] not in SOURCES: raise ValueError(f'Fila {i}: clasificación o fecha inválida')
            if any(not r[k] or len(r[k])>lim for k,lim in [('service',200),('source_ref',500),('excerpt',2000),('license_ref',500),('scope',500)]): raise ValueError(f'Fila {i}: evidencia, licencia y alcance obligatorios')
            a=ALGORITHMS[r['algorithm']]; c=r['claim']; f=r['function']; s=r['source_type']
            if a in ('HYBRID','PQC_KEM') and f!='KEY_ESTABLISHMENT' or a=='PQC_SIG' and f not in ('AUTHENTICATION','CERTIFICATE','SIGNATURE'): raise ValueError(f'Fila {i}: función incompatible con algoritmo')
            if (r['algorithm']=='PQC_UNSPECIFIED' or f=='UNSPECIFIED') and not (r['algorithm']=='PQC_UNSPECIFIED' and f=='UNSPECIFIED' and c in ('DEPLOYMENT_REPORTED','PILOT','PLANNED','RESEARCH_PARTICIPATION') and r['attribution']=='UNKNOWN'):
                raise ValueError(f'Fila {i}: PQC_UNSPECIFIED solo para declaraciones documentales sin atribución')
            if c=='RESEARCH_PARTICIPATION' and (r['algorithm']!='PQC_UNSPECIFIED' or f!='UNSPECIFIED' or r['attribution']!='UNKNOWN'): raise ValueError(f'Fila {i}: participación en investigación no acredita uso de algoritmo')
            if c=='NEGOTIATED' and (s not in ('LICENSED_DATASET','ACADEMIC_DATASET') or f not in ('KEY_ESTABLISHMENT','AUTHENTICATION')): raise ValueError(f'Fila {i}: negociación requiere dataset de medición')
            if c in ('SUPPORTED','NOT_OBSERVED') and (s not in ('LICENSED_DATASET','ACADEMIC_DATASET') or f not in ('KEY_ESTABLISHMENT','AUTHENTICATION')): raise ValueError(f'Fila {i}: observación requiere dataset técnico')
            if c=='NOT_OBSERVED' and r['algorithm']!='NONE' or r['algorithm']=='NONE' and c!='NOT_OBSERVED': raise ValueError(f'Fila {i}: NONE solo para NOT_OBSERVED')
            if c=='CERT_ISSUED' and (s!='PUBLIC_CERT_LOG' or f!='CERTIFICATE'): raise ValueError(f'Fila {i}: certificado emitido exige CT')
            if c in ('DEPLOYMENT_REPORTED','PILOT','PLANNED','RESEARCH_PARTICIPATION') and s not in ('OFFICIAL_DOCUMENT','VOLUNTARY_SUBMISSION','PUBLIC_RECORD'): raise ValueError(f'Fila {i}: declaración requiere fuente documental')
            d=digest(r); cur=db.execute('INSERT OR IGNORE INTO evidence('+','.join(EV_FIELDS)+',digest,imported_at) VALUES('+','.join('?' for _ in range(len(EV_FIELDS)+2))+')',(*[r[k] for k in EV_FIELDS],d,utc())); count+=cur.rowcount; duplicate+=1-cur.rowcount
    return count,duplicate

def review(db,eid,decision,reviewer,reason):
    if decision not in ('APPROVED','REJECTED') or not reviewer.strip() or not reason.strip() or len(reason)>1000: raise ValueError('Decisión y justificación obligatorias')
    if not db.execute('SELECT 1 FROM evidence WHERE id=?',(eid,)).fetchone(): raise ValueError('Evidencia inexistente')
    with db: db.execute('INSERT INTO reviews(evidence_id,decision,reviewer,reason,reviewed_at) VALUES(?,?,?,?,?)',(eid,decision,reviewer,reason,utc()))

def metrics(db,country='',sector='',as_of=None,region=''):
    cutoff=date.fromisoformat(as_of) if as_of else utc_day(); conditions=['enabled=1']; args=[]
    for k,v in [('country',country),('sector',sector),('region',region)]:
        if v: conditions.append(k+'=?'); args.append(v)
    inst=[dict(x) for x in db.execute('SELECT * FROM institutions WHERE '+' AND '.join(conditions)+' ORDER BY country,sector,name',args)]
    ev={x['id']:[] for x in inst}
    for e in db.execute('''SELECT e.*,r.decision FROM evidence e JOIN reviews r ON r.id=(SELECT max(id) FROM reviews WHERE evidence_id=e.id AND substr(reviewed_at,1,10)<=?) WHERE r.decision='APPROVED' AND e.observed_on<=? AND substr(e.imported_at,1,10)<=? ORDER BY e.observed_on DESC,e.id DESC''',(cutoff.isoformat(),)*3):
        if e['institution_id'] in ev:
            age=(cutoff-date.fromisoformat(e['observed_on'])).days
            if age <= (DOC_DAYS if e['claim'] in ('DEPLOYMENT_REPORTED','PILOT','PLANNED','RESEARCH_PARTICIPATION') else TECH_DAYS): ev[e['institution_id']].append(dict(e))
    # A later dated technical observation replaces older ones for same service/function; simultaneous contradictions are unresolved.
    for item in inst:
        es=ev[item['id']]; latest={}
        for e in es:
            if e['claim'] in ('NEGOTIATED','SUPPORTED','NOT_OBSERVED'):
                key=(e['service'],e['function']); latest.setdefault(key,e['observed_on'])
        tech=[e for e in es if e['claim'] in ('NEGOTIATED','SUPPORTED','NOT_OBSERVED') and latest[(e['service'],e['function'])]==e['observed_on']]
        conflicts={(e['service'],e['function']) for e in tech if e['claim']=='NOT_OBSERVED'} & {(e['service'],e['function']) for e in tech if e['claim'] in ('NEGOTIATED','SUPPORTED') and ALGORITHMS[e['algorithm']] in ('HYBRID','PQC_KEM','PQC_SIG')}
        pos=[e for e in tech if e['claim']=='NEGOTIATED' and ALGORITHMS[e['algorithm']] in ('HYBRID','PQC_KEM','PQC_SIG') and (e['service'],e['function']) not in conflicts]
        support=[e for e in tech if e['claim']=='SUPPORTED' and ALGORITHMS[e['algorithm']] in ('HYBRID','PQC_KEM','PQC_SIG') and (e['service'],e['function']) not in conflicts]
        attrs={e['attribution'] for e in pos}; bucket='unknown'
        if pos: bucket='institutional' if attrs=={'INSTITUTIONAL'} else 'third_party' if attrs=={'THIRD_PARTY'} else 'unattributed'
        elif tech and not support and not conflicts and any(e['claim']=='NOT_OBSERVED' for e in tech): bucket='not_observed'
        item.update(bucket=bucket,reported=any(e['claim']=='DEPLOYMENT_REPORTED' and ALGORITHMS[e['algorithm']] in ('HYBRID','PQC_KEM','PQC_SIG') for e in es),pilot=any(e['claim']=='PILOT' for e in es),planned=any(e['claim']=='PLANNED' for e in es),supported=bool(support or pos),auth=any(e['function']=='AUTHENTICATION' for e in pos),key=any(e['function']=='KEY_ESTABLISHMENT' for e in pos),evidence_count=len(es),conflict=bool(conflicts))
    def summary(items):
        n=len(items); b={k:sum(x['bucket']==k for x in items) for k in BUCKETS}; p=b['institutional']+b['third_party']+b['unattributed']; return {'n':n,'positive':p,'rate':round(100*p/n,1) if n else None,'buckets':b, **{k:sum(bool(x[k]) for x in items) for k in ('reported','pilot','planned','supported','auth','key','conflict')}}
    from collections import defaultdict, Counter
    by_country=defaultdict(list); by_region=defaultdict(list); by_sector=defaultdict(list); by_cs=defaultdict(list); by_rs=defaultdict(list)
    for x in inst:
        c,r,s=x['country'],x['region'],x['sector']; by_country[c].append(x); by_region[r].append(x); by_sector[s].append(x); by_cs[c,s].append(x); by_rs[r,s].append(x)
    cc=sorted(by_country); rr=[r for r in REGIONS if r in by_region]
    if '' in by_region: rr.append('')
    domains=Counter(x['domain'] for x in inst)
    return {'as_of':cutoff.isoformat(),'method':METHOD,'summary':summary(inst),'countries':{k:summary(by_country[k]) for k in cc},'regions':{k:summary(by_region[k]) for k in rr},'sectors':{k:summary(by_sector[k]) for k in SECTORS},'matrix':{c:{s:summary(by_cs[c,s]) for s in SECTORS} for c in cc},'region_matrix':{r:{s:summary(by_rs[r,s]) for s in SECTORS} for r in rr},'unique_domains':len(domains),'shared_domains':sum(n>1 for n in domains.values()),'domain_repetitions':sum(n-1 for n in domains.values()),'institutions':inst}

def snapshot(db):
    obj=metrics(db); obj.pop('institutions'); h=digest(obj)
    with db: db.execute('INSERT INTO snapshots(created_at,as_of,method,payload,digest) VALUES(?,?,?,?,?)',(utc(),obj['as_of'],METHOD,json.dumps(obj,ensure_ascii=False,sort_keys=True),h))
    return h

def export_aggregate(db):
    """Conservative draft only, disjoint cells. Not approval for public release."""
    m=metrics(db); out=io.StringIO(); w=csv.writer(out); w.writerow(['country','sector','as_of','method','status','n','positive','rate_percent'])
    for c,ss in m['matrix'].items():
        for s,g in ss.items():
            n,p=g['n'],g['positive']; ok=n>=10 and p>=3 and n-p>=3
            w.writerow([c,s,m['as_of'],METHOD,'REVIEW_REQUIRED' if ok else 'SUPPRESSED',n if ok else '',p if ok else '',g['rate'] if ok else ''])
    return out.getvalue()
