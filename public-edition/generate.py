#!/usr/bin/env python3
"""Private builder. Only the static files of a release (FILES) may be deployed."""
import argparse, collections, csv, hashlib, io, ipaddress, json, os, pathlib, re, shutil, sys, tempfile, datetime, unicodedata, zipfile
from urllib.parse import urlsplit
ROOT=pathlib.Path(__file__).resolve().parent.parent
HERE=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import segment_pages   # adoption by country and by industry, each at an address of its own (2026-12-25)
import news
# Disclosure thresholds, in conclusive domains.
MIN=5           # a segment (cell, country, industry or region) below this is withheld
MIN_GROUP=10    # global breakdowns (algorithm categories, reason classes, edge networks) pool or drop groups below this
COUNTRY_MIN=25  # a country joins the published figures once this many of its sites have a conclusive result
assert COUNTRY_MIN>=MIN
SECTOR_MIN=100   # an industry added after the first publication joins the figures once this many of its sites have a conclusive result
assert SECTOR_MIN>=MIN
# The data file carries the Spanish country names. The engine has them in Spanish only for the countries of the
# first catalogue; a country added later needs its Spanish name here, or nothing is generated.
FIRST_COUNTRIES=frozenset('AE AR AT CL CN CO DE DK ES FI FR GB IN IT KR MX MY PE PT QA RU SE UY'.split())
COUNTRY_ES={'BR':'Brasil','CA':'Canadá','US':'Estados Unidos',
            # Countries of the stock-exchange listings (2026-12-12): STOXX Europe 600, Nikkei 225, Hong Kong.
            'BE':'Bélgica','CH':'Suiza','HK':'Hong Kong','IE':'Irlanda','JP':'Japón','LU':'Luxemburgo','NL':'Países Bajos','NO':'Noruega','PL':'Polonia',
            'PY':'Paraguay',   # added 2026-12-13 at the operator's request
            'BO':'Bolivia',    # added 2026-12-19 at the operator's request
            # Europe and Asia, added 2026-12-13 at the operator's request.
            'CZ':'República Checa','GR':'Grecia','HU':'Hungría','RO':'Rumania','TR':'Turquía',
            'ID':'Indonesia','IL':'Israel','PH':'Filipinas','SA':'Arabia Saudita','SG':'Singapur','TH':'Tailandia','TW':'Taiwán','VN':'Vietnam',
            # Africa and Oceania, added 2026-12-16 at the operator's request.
            'AO':'Angola','CD':'República Democrática del Congo','CI':'Costa de Marfil','CM':'Camerún','DZ':'Argelia','EG':'Egipto','ET':'Etiopía',
            'GH':'Ghana','KE':'Kenia','MA':'Marruecos','NG':'Nigeria','TN':'Túnez','TZ':'Tanzania','UG':'Uganda','ZA':'Sudáfrica',
            'AU':'Australia','NZ':'Nueva Zelanda',
            # The rest of Latin America, the Caribbean and Africa, added 2026-12-25 at the operator's request.
            'EC':'Ecuador', 'VE':'Venezuela', 'CR':'Costa Rica', 'PA':'Panamá', 'GT':'Guatemala', 'HN':'Honduras',
            'SV':'El Salvador', 'NI':'Nicaragua', 'DO':'República Dominicana', 'CU':'Cuba', 'HT':'Haití', 'JM':'Jamaica',
            'TT':'Trinidad y Tobago', 'BS':'Bahamas', 'BB':'Barbados', 'BZ':'Belice', 'GY':'Guyana', 'SR':'Surinam',
            'AG':'Antigua y Barbuda', 'DM':'Dominica', 'GD':'Granada', 'KN':'San Cristóbal y Nieves', 'LC':'Santa Lucía', 'VC':'San Vicente y las Granadinas',
            'BJ':'Benín', 'BF':'Burkina Faso', 'BI':'Burundi', 'BW':'Botsuana', 'CV':'Cabo Verde', 'CF':'República Centroafricana',
            'TD':'Chad', 'KM':'Comoras', 'CG':'República del Congo', 'DJ':'Yibuti', 'GQ':'Guinea Ecuatorial', 'ER':'Eritrea',
            'SZ':'Esuatini', 'GA':'Gabón', 'GM':'Gambia', 'GN':'Guinea', 'GW':'Guinea-Bisáu', 'LS':'Lesoto',
            'LR':'Liberia', 'LY':'Libia', 'MG':'Madagascar', 'MW':'Malaui', 'ML':'Malí', 'MR':'Mauritania',
            'MU':'Mauricio', 'MZ':'Mozambique', 'NA':'Namibia', 'NE':'Níger', 'RW':'Ruanda', 'ST':'Santo Tomé y Príncipe',
            'SN':'Senegal', 'SC':'Seychelles', 'SL':'Sierra Leona', 'SO':'Somalia', 'SS':'Sudán del Sur', 'SD':'Sudán',
            'TG':'Togo', 'ZM':'Zambia', 'ZW':'Zimbabue'}
def spanish_names(names,codes):
    unnamed=sorted(c for c in codes if c not in FIRST_COUNTRIES and c not in COUNTRY_ES)
    if unnamed: raise ValueError('Falta el nombre en español de '+', '.join(unnamed)+': agregarlo a COUNTRY_ES en generate.py. No se genera publicación.')
    return {**names,**COUNTRY_ES}
EDITION='0.9.20'
# What makes a result count as post-quantum: the negotiated parameter must itself be a NIST standard.
# Key exchange: a group that includes ML-KEM (FIPS 203), hybrid or, since the engine offers it (0.9.22), alone.
# Authentication: an ML-DSA handshake signature (FIPS 204). TLS 1.3 with classical parameters only is never counted as PQC.
NIST_KEM_GROUPS=frozenset({'X25519MLKEM768','SecP256r1MLKEM768','SecP384r1MLKEM1024','MLKEM512','MLKEM768','MLKEM1024'})
NIST_SIGNATURES=frozenset({'ML-DSA-44','ML-DSA-65','ML-DSA-87'})
def without_standard(selected,params):
    """Conclusive domains classified as post-quantum whose recorded parameter is not a NIST standard. Must be empty."""
    bad=[]
    for d,(kx,au) in sorted(selected.items()):
        if kx not in (CLASSIC,HYBRID) or au not in (CLASSIC,AUTH): continue
        group,signature,_=params.get(d,(None,None,None))
        if (kx==HYBRID and group not in NIST_KEM_GROUPS) or (au==AUTH and signature not in NIST_SIGNATURES): bad.append(d)
    return bad
SCHEMA='qmonitor-public-aggregate-v4'
# Shared infrastructure. One operator's configuration covers every institution it serves, so a result seen there
# says little about each of them. A conclusive domain is on shared infrastructure when its observed address
# belongs to a listed edge network, or lies in an address block in which at least SHARED_MIN catalogue domains
# were last observed. Blocks are counted over distinct domains, so an institution listed in several countries
# counts once. The address is used for these two tests only and is never exported.
SHARED_MIN=5
SHARED_PREFIX={4:24,6:48}
# Global evidence table: non-edge domains by how many catalogue domains share their block (at least, at most).
SHARED_BANDS=((20,None),(SHARED_MIN,19),(2,SHARED_MIN-1),(1,1))
# Other thresholds published beside SHARED_MIN, to show how far the split depends on that choice.
SHARED_ALTERNATIVES=(3,10)
# Presentation rule only: segments below this conclusive coverage are shown but flagged as not comparable.
LOW_COVERAGE_PCT=40
# Open data: the aggregates the page draws, as files to download. Nothing in them that the page does not show.
DATA_JSON='qmonitor-tls-aggregates.json';DATA_CSV='qmonitor-tls-aggregates.csv'
# The institutions of the catalogue, by name: a separate file, with no result of any of them (see listing()).
LIST_FILE='qmonitor-institutions.csv'
# Research section (2026-12-18): papers published as they were handed in, from the project's research/ folder. Each one is
# pinned by its SHA-256, so a different file under the same name is refused until this list is changed on purpose.
RESEARCH={'litterio-2026-pqc-white-paper.pdf':('research/Q-MONITOR-314_White_Paper_final.pdf','68a00468ae6bf546020efc578c13782449ff7659c05a4d86f31f1cb1a7e6cde6'),
          # The method paper as published on Zenodo (version 1.1, doi:10.5281/zenodo.25885826), 2027-01-02.
          'qmonitor-methodology-v1.1.pdf':('research/Q-MONITOR-314_Methodology_v1.1.pdf','b09f63b6d5a0d002103da44ef593c79a9d49fcb5f5045d638b0e72a38f754fa5')}
FILES=('index.html','style.css','app.js','map.js','data.js',DATA_JSON,DATA_CSV,LIST_FILE,*RESEARCH,*segment_pages.PAGES,'MANIFEST.sha256')
LIST_MIN=5      # new names of a country × industry join the list in groups of at least this many
LIST_SAME=0.8   # a group is not named while this share of its sites, or more, was measured without PQC, nor while all of them have it
LIST_STATE=HERE/'listing-state'                          # private: per cell, the figures published when its names were last added
PUBLISHED=ROOT/'catalog-growth'/'state'/'publicado.txt'  # the local release that is in production
CSV_COLUMNS=('cut_utc','level','region','country','industry','status','catalog_domains','conclusive_domains','coverage_pct','low_coverage',
    'pqc_basic_or_higher','pqc_basic_non_shared_address','pqc_basic_shared_infrastructure','pqc_advanced_ml_dsa','classical_only',
    'pqc_basic_or_higher_pct','pqc_basic_non_shared_address_pct','pqc_basic_shared_infrastructure_pct')
SECTORS=('FINTECH','BANKING','HEALTH','OIL_GAS','GOV','ENERGY','TELECOM','TECH')
ADDED_SECTORS=('TECH',)   # industries added to the catalogue after the first publication
REGIONS=('LATAM','EUROPA','ASIA','NORTH_AMERICA','AFRICA','OCEANIA')
CLASSIC='CLASSICAL_OBSERVED'; HYBRID='HYBRID_PQC_OBSERVED'; AUTH='ML_DSA_OBSERVED'
# Fixed classes for the latest non-conclusive observation of a domain. Never raw client text.
REASONS=('DNS','TIMEOUT','TLS13_REJECTED','HANDSHAKE_FAILURE','CERTIFICATE','GROUP_UNRECOGNIZED','CONNECTION','DECODE','CONFLICT','OTHER')
# Cumulative sensitivity scenarios: classes that are added to the denominator as "no PQC", in this order.
SENSITIVITY=('TLS13_REJECTED','GROUP_UNRECOGNIZED','HANDSHAKE_FAILURE')
CERT_HINTS={'CERTIFICATE_VERIFY_FAILED','HOSTNAME_MISMATCH','CERTIFICATE_EXPIRED','ISSUER_UNAVAILABLE'}
CONN_HINTS={'CONNECTION_REFUSED','CONNECTION_RESET','UNEXPECTED_EOF','NETWORK_UNREACHABLE','ALERT_ACCESS_DENIED','NO_PEER_CERTIFICATE'}
EDGE_FILE=HERE/'edge_networks.json'
# No company may be named in the public files: neither a catalogue institution nor a third party.
# This list covers infrastructure, certificate and browser vendors; the catalogue is checked in full.
CODE_URL='https://github.com/314-ia/q-monitor-314'   # public repository: code, target list and guide to reproduce the figures
CODE_LINK=re.compile(r'<a class="dl repo" href="'+re.escape(CODE_URL)+r'"[^>]*>.*?</a>',re.S)   # its link in the page: mark, name and address of the host
# Official sources of «News & deadlines» (2026-12-31): government pages, cited by their exact address. Their addresses may
# contain the host of a catalogued source (gov.uk, for one); only the opening tag of a link to exactly one of these pages
# is left out of the name guard. The text of the link and everything around it are still checked.
# Since 1 January 2027 the news are kept in news.json (news.py): their addresses come from there, each on an official host.
# The pages cited by the deadlines and the standards are fixed here.
OFFICIAL_FIXED=('https://csrc.nist.gov/projects/crypto-transitions/timelines',
                'https://www.ncsc.gov.uk/guidance/pqc-migration-timelines',
                'https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography',
                'https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001',
                'https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization',
                'https://datatracker.ietf.org/wg/tls/documents/')
OFFICIAL=tuple(news.urls())+OFFICIAL_FIXED
OFFICIAL_LINK=re.compile(r'<a href="(?:'+'|'.join(map(re.escape,OFFICIAL))+r')" target="_blank" rel="noopener noreferrer">')
VENDORS=('Cloudflare','Akamai','Fastly','Amazon','AWS','CloudFront','Google','Microsoft','Azure','DigiCert','Sectigo','GlobalSign','GoDaddy','Entrust',"Let's Encrypt",'LetsEncrypt','Imperva','Incapsula','Oracle','IBM','Cisco','Apple','Verisign','Comodo','Mozilla','Chrome','Firefox','Safari','Huawei','Alibaba','Tencent')
EDGE_SCHEMA='qmonitor-edge-networks-v1'

def reason(record):
    """Class of the latest non-conclusive observation. Client hints are hints, not proven remote causes."""
    if record is None: return 'CONFLICT'
    if record.get('state')=='DNS_INDETERMINATE': return 'DNS'
    d=record.get('failure_diagnostic')
    if not isinstance(d,dict): return 'OTHER'
    hints=set(h for h in (d.get('client_hints') or ()) if isinstance(h,str)); code=d.get('code')
    if d.get('stage')=='DNS': return 'DNS'
    # Since engine 0.9.22 the hello admits TLS 1.2: a verified session in which the server chose it is a site without
    # TLS 1.3, the same class as the one that answers a TLS 1.3 hello with the protocol-version alert.
    if code=='TLS12_NEGOTIATED' and d.get('stage')=='TLS_DECODE' and d.get('process_returncode')==0 and not hints: return 'TLS13_REJECTED'
    if 'ALERT_PROTOCOL_VERSION' in hints: return 'TLS13_REJECTED'
    if hints & CERT_HINTS: return 'CERTIFICATE'
    if 'ALERT_HANDSHAKE_FAILURE' in hints: return 'HANDSHAKE_FAILURE'
    if code=='PROCESS_TIMEOUT' or 'CONNECTION_TIMEOUT' in hints: return 'TIMEOUT'
    if code=='TLS_GROUP_FORMAT_UNRECOGNIZED': return 'GROUP_UNRECOGNIZED'
    if hints & CONN_HINTS: return 'CONNECTION'
    if isinstance(code,str) and code.startswith(('TLS_','CERT_')) and code!='TLS_PROCESS_FAILED': return 'DECODE'
    return 'OTHER'

def fold(text): return ''.join(c for c in unicodedata.normalize('NFKD',text.casefold()) if not unicodedata.combining(c))

def catalogue_rows():
    """Raw private catalogue rows, used only to prove that none of their identifiers is published."""
    return list(csv.DictReader(io.StringIO((ROOT/'examples/institutions.csv').read_bytes().decode('utf-8-sig'))))

def audit(texts,rows,extra=()):
    """Company references found in the public files: institution names, domains, identifiers and source
    hosts of the catalogue, plus third-party vendors. An empty list means none. Whole-term match, case and
    accents ignored."""
    terms={}
    for r in rows:
        for field,kind in (('institution_name','institución'),('domain','dominio'),('institution_id','identificador')):
            v=(r.get(field) or '').strip()
            if v: terms[fold(v)]=kind
        host=urlsplit((r.get('official_source') or '').strip()).hostname
        if host: terms[fold(host)]='fuente'
    for v in tuple(VENDORS)+tuple(extra): terms[fold(v)]='proveedor'
    found=set()
    for name,text in texts.items():
        t=fold(text)
        for term,kind in terms.items():
            if term in t and re.search(r'(?<![\w-])'+re.escape(term)+r'(?![\w-])',t): found.add((name,kind,term))
    return sorted(found)

def dataset_csv(data):
    """The published aggregates as a table: one row per segment of the page (global, regions, countries, industries
    and country × industry). It is computed from the published object alone, so it cannot carry anything else: a
    withheld segment is a row without figures, and the two parts of basic PQC are blank when the split is not published."""
    out=io.StringIO();w=csv.writer(out,lineterminator='\n');w.writerow(CSV_COLUMNS)
    def row(level,region,country,industry,v):
        head=[data['cut_utc'],level,region,country,industry]
        if v is None: w.writerow(head+['withheld']+['']*(len(CSV_COLUMNS)-6));return
        pct=lambda k:'' if k is None or not v['valid'] else f"{100*k/v['valid']:.1f}"
        shared=v.get('hybrid_shared');own=None if shared is None else v['hybrid']-v['both']-shared
        cover=100*v['valid']/v['scope'] if v['scope'] else 0
        w.writerow(head+['published',v['scope'],v['valid'],f'{cover:.1f}','yes' if cover<data['low_coverage_pct'] else 'no',
            v['pqc'],'' if own is None else own,'' if shared is None else shared,v['auth'],v['classic'],pct(v['pqc']),pct(own),pct(shared)])
    row('global','','','',data['overall'])
    for k in sorted(data['region']): row('region',k,'','',data['region'][k])
    for k in sorted(data['country']): row('country',data['country_regions'].get(k,''),k,'',data['country'][k])
    for k in sorted(data['sector']): row('industry','','',k,data['sector'][k])
    for c in sorted(data['matrix']):
        for s in sorted(data['matrix'][c]): row('country_industry',data['country_regions'].get(c,''),c,s,data['matrix'][c][s])
    return out.getvalue()

def safe_name(name):
    """A catalogue name as a spreadsheet cell: one that a spreadsheet would read as a formula gets a leading apostrophe."""
    name=' '.join(name.split());return "'"+name if name[:1] in '=+-@' else name

def uniform(scope,pqc,classic):
    """Whether the figures of a group of sites give away the result of each one: nearly all measured without PQC, or all with it."""
    return scope>0 and (classic>=LIST_SAME*scope or pqc>=scope)

def listing(members,data,listed=None,baseline=None):
    """The institutions that can be named next to the published figures, and the state to keep for the next edition.

    The list carries no result, but its reader also has the figures, of this edition and of earlier ones. Two rules
    keep the result of a named institution from following from them. A segment whose published figures are uniform
    (see uniform()) is not named at all: a cell, or every cell of a country, industry or region in that situation.
    And the names that enter a country × industry after its first listing wait until at least LIST_MIN of them have
    gathered and the change in the cell's figures since names were last added is not uniform either: otherwise
    comparing two editions would show what the newcomers negotiated. `members` are (name, country, industry) rows;
    `listed` the rows already public (None: nothing was ever listed, so everything enters at once and no earlier
    edition can be compared); `baseline` maps 'CC|INDUSTRY' to the (catalogue, PQC, no PQC) figures of the cell when
    names were last added to it, or to None if the cell was withheld then."""
    figures=lambda v:None if v is None else (v['scope'],v['pqc'],v['classic'])
    told=lambda v:v is not None and uniform(*figures(v))
    hidden=lambda c,s:told(data['overall']) or told(data['region'].get(data['country_regions'].get(c))) or told(data['country'].get(c)) or told(data['sector'].get(s)) or told((data['matrix'].get(c) or {}).get(s))
    cells=collections.defaultdict(set)
    for row in members: cells[row[1],row[2]].add(tuple(row))
    names=set();state={};waiting=0;withheld=0
    for (c,s),rows in cells.items():
        key=c+'|'+s;now=figures((data['matrix'].get(c) or {}).get(s))
        if hidden(c,s): state[key]=[0,0,0];withheld+=len(rows);continue
        have=rows if listed is None else rows&listed;new=rows-have
        if new:
            known=baseline is not None and key in baseline
            before=baseline[key] if known else None if have else [0,0,0]
            if now is None or before is None: ready=len(new)>=LIST_MIN
            else:
                n=max(now[0]-before[0],len(new));ready=len(new)>=LIST_MIN and not uniform(n,now[1]-before[1],now[2]-before[2])
            if not ready:
                names|=have;waiting+=len(new);state[key]=before if known or not have else None;continue
        names|=rows;state[key]=None if now is None else list(now)
    return sorted(names,key=lambda r:(r[1],r[2],r[0].casefold(),r[0])),state,{'named':len(names),'waiting':waiting,'withheld':withheld}

def listing_csv(names):
    out=io.StringIO();w=csv.writer(out,lineterminator='\n');w.writerow(('institution','country','industry'));w.writerows(names);return out.getvalue()

def previous_listing():
    """What the release in production already names and, per cell, the figures of the edition that last added names to it."""
    try: rel=pathlib.Path(PUBLISHED.read_text().splitlines()[0]);raw=(rel/LIST_FILE).read_text()
    except (OSError,IndexError): return None,None
    listed={tuple(r) for r in list(csv.reader(io.StringIO(raw)))[1:]}
    try: cells=json.loads((LIST_STATE/(rel.name+'.json')).read_text())['cells']
    except (OSError,ValueError,KeyError,TypeError): cells=None
    return listed,cells

def segments(data,style='style.css'):
    """The pages by country and by industry, from the same aggregates, names and icon as the dashboard."""
    icon=re.search(r'<link rel="icon"[^>]*>',(HERE/'assets/index.html').read_text(encoding='utf-8'))
    if not icon: raise ValueError('index.html: falta el icono')
    return segment_pages.render(data,(HERE/'assets/app.js').read_text(encoding='utf-8'),icon.group(0),style)

def public_texts(data):
    """Everything a reader can receive except map geometry and the list of institutions, which is made of their names."""
    return {**{f:(HERE/'assets'/f).read_text() for f in ('index.html','style.css','app.js')},'data.js':encode(data),DATA_CSV:dataset_csv(data),**segments(data)}

def require_clean(texts):
    # The link to the observatory's own code repository (asked for by the operator with the host's name and mark) is the
    # one place where the page names an outside service. It is not a reference to a company in the sense of this guard,
    # and must not stop an edition if that host is ever cataloged. Only those link elements are left out of the check.
    texts={name:OFFICIAL_LINK.sub('',CODE_LINK.sub('',text)) for name,text in texts.items()}
    found=audit(texts,catalogue_rows(),[m['label'] for m in load_networks().values()])
    if found: raise ValueError('Referencias a empresas en la edición pública; no se genera ni exporta: '+'; '.join(f'{f}: {kind} «{term}»' for f,kind,term in found[:20]))

def load_networks(path=None):
    """Optional local list of address ranges published by edge-network operators.
    Without the file there is no edge analysis. Key, label and sources stay private: operators are never named
    in the publication, which only receives counts and the date the ranges were consulted."""
    path=EDGE_FILE if path is None else path
    if not path.exists(): return {}
    raw=path.read_bytes()
    if len(raw)>262144: raise ValueError('Lista de redes de borde demasiado grande')
    doc=json.loads(raw)
    if not isinstance(doc,dict) or doc.get('schema')!=EDGE_SCHEMA or not isinstance(doc.get('networks'),list) or len(doc['networks'])>16: raise ValueError('Lista de redes de borde no válida')
    out={}
    for n in doc['networks']:
        if not isinstance(n,dict) or set(n)!={'key','label','sources','retrieved','cidrs'}: raise ValueError('Red de borde no válida')
        key,label,sources,retrieved,cidrs=(n[k] for k in ('key','label','sources','retrieved','cidrs'))
        if (not isinstance(key,str) or not re.fullmatch(r'[A-Z][A-Z0-9_]{1,23}',key) or key in out or key in ('REST',)
            or not isinstance(label,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 .&-]{1,39}',label)
            or not isinstance(sources,list) or not 1<=len(sources)<=4 or any(not isinstance(s,str) or not re.fullmatch(r'https://[a-z0-9.-]{4,60}/[A-Za-z0-9._/-]{0,60}',s) for s in sources)
            or not isinstance(retrieved,str) or not isinstance(cidrs,list) or not 1<=len(cidrs)<=512): raise ValueError('Red de borde no válida')
        datetime.date.fromisoformat(retrieved)
        nets=[]
        for c in cidrs:
            if not isinstance(c,str): raise ValueError('Rango no válido')
            net=ipaddress.ip_network(c,strict=True)
            # Refuse private space and implausibly broad prefixes: a typo must not swallow the Internet.
            if not net.is_global or net.prefixlen<(8 if net.version==4 else 20): raise ValueError('Rango no admisible: '+c)
            nets.append(net)
        out[key]={'label':label,'sources':list(sources),'retrieved':retrieved,'nets':nets}
    return out

def network_of(address,networks):
    """Key of the published range that contains the observed address, or None. The address is never exported."""
    try: ip=ipaddress.ip_address(address)
    except (ValueError,TypeError): return None
    for key,meta in networks.items():
        if any(ip.version==net.version and ip in net for net in meta['nets']): return key
    return None

def address_block(address):
    """Block that stands for 'the same infrastructure' of an observed address, or None. Never exported."""
    try: ip=ipaddress.ip_address(address)
    except (ValueError,TypeError): return None
    return ipaddress.ip_network(f'{ip}/{SHARED_PREFIX[ip.version]}',strict=False)

def block_sizes(addresses):
    """For each domain, how many catalogue domains were last observed in its address block, itself included.
    Keys are domains, so a domain counts once however many catalogue rows point at it."""
    blocks={d:address_block(a) for d,a in addresses.items()}
    size=collections.Counter(b for b in blocks.values() if b is not None)
    return {d:size[b] for d,b in blocks.items() if b is not None}

def cell(ds,selected,params,certs,minimum=MIN,shared=None):
    pairs={d:selected[d] for d in ds if d in selected and selected[d][0] in (CLASSIC,HYBRID) and selected[d][1] in (CLASSIC,AUTH)}
    n=len(pairs)
    if n<minimum: return None
    pq=sum(x==HYBRID or y==AUTH for x,y in pairs.values())
    hy=sum(x==HYBRID for x,y in pairs.values()); au=sum(y==AUTH for x,y in pairs.values())
    # hybrid_shared: hybrid key exchange with classical authentication observed on shared infrastructure (ladder
    # level 2). None when nothing is known about the infrastructure.
    return dict(scope=len(ds),valid=n,pqc=pq,classic=n-pq,hybrid=hy,auth=au,both=sum(x==HYBRID and y==AUTH for x,y in pairs.values()),hybrid_shared=None if shared is None else sum(x==HYBRID and y!=AUTH and d in shared for d,(x,y) in pairs.items()))

def distribution(values, allowed):
    counts=collections.Counter(v if v in allowed else 'No identificado' for v in values)
    if sum(counts.values())<MIN_GROUP: return None
    # Pool rare labels with the smallest eligible class if necessary, rather than hiding everything.
    small=sum(v for v in counts.values() if v<MIN_GROUP)
    visible={k:v for k,v in sorted(counts.items()) if v>=MIN_GROUP}
    if 0<small<MIN_GROUP:
        k=min(visible,key=lambda k:(visible[k],k));small+=visible.pop(k)
    return {**visible,**({'Otros / no divulgados':small} if small else {})}

def published_universe(cat,selected,minimum=COUNTRY_MIN):
    """The catalogue restricted to the countries already in the published figures, and the codes of those still being added.

    The catalogue grows a few sites at a time, so a new country starts with a handful of measurements. A percentage
    over so few would mislead, and withholding the country inside a published regional total would let it be derived
    by subtraction. Until the country reaches the minimum, its sites are therefore in no published total at all;
    a site that also belongs to a published country stays, through that association.
    """
    conclusive=lambda d: d in selected and selected[d][0] in (CLASSIC,HYBRID) and selected[d][1] in (CLASSIC,AUTH)
    sites=collections.defaultdict(set)
    for a in cat['enabled']: sites[a['country']].add(a['domain'])
    incoming=sorted(c for c,ds in sites.items() if sum(map(conclusive,ds))<minimum)
    return {**cat,'enabled':[a for a in cat['enabled'] if a['country'] not in incoming]},incoming

def published_industries(cat,selected,minimum=SECTOR_MIN,added=ADDED_SECTORS):
    """The catalogue without the industries that are still being added, and their codes.

    The same rule as for a new country: an industry added after the first publication starts with few measurements,
    so until enough of its sites have a conclusive result its associations are in no published total. A site that
    also belongs to a published industry stays, through that association. Applied before the country rule, so a
    country never joins on the strength of sites that are not shown.
    """
    conclusive=lambda d: d in selected and selected[d][0] in (CLASSIC,HYBRID) and selected[d][1] in (CLASSIC,AUTH)
    sites=collections.defaultdict(set)
    for a in cat['enabled']:
        if a['sector'] in added: sites[a['sector']].add(a['domain'])
    incoming=sorted(s for s,ds in sites.items() if sum(map(conclusive,ds))<minimum)
    return {**cat,'enabled':[a for a in cat['enabled'] if a['sector'] not in incoming]},incoming

def aggregate(cat,selected,params,certs,cut,country_names,allowed, *, excluded=(), provenance=None, reasons=None, refused=(), networks=None, edge_meta=None, sharing=None, incoming=(), incoming_sectors=()):
    # No raw string from a record is exported. Only code allowlists and integer counts.
    assoc=cat['enabled']; countries=sorted({a['country'] for a in assoc}); sectors=[s for s in SECTORS if any(a['sector']==s for a in assoc)]; regions=[r for r in REGIONS if any(a['region']==r for a in assoc)]
    if any(c not in country_names for c in countries) or any(a['sector'] not in SECTORS or a['region'] not in REGIONS for a in assoc): raise ValueError('Segmento fuera del catálogo permitido')
    def hosts(**filters): return {a['domain'] for a in assoc if all(a[k]==v for k,v in filters.items())}
    all_hosts=hosts()
    valid={d for d in all_hosts if d in selected and selected[d][0] in (CLASSIC,HYBRID) and selected[d][1] in (CLASSIC,AUTH)}
    is_pqc=lambda d: selected[d][0]==HYBRID or selected[d][1]==AUTH
    tally=lambda ds: {'valid':len(ds),'pqc':sum(map(is_pqc,ds))}
    # Concentration in published edge-network ranges: global counts, no institution, no address.
    edge=None; edge_keys=set()
    if networks is not None and edge_meta and len(valid)>=MIN:
        inside=collections.Counter(); pq=collections.Counter()
        for d in valid:
            k=networks.get(d)
            if k in edge_meta:
                inside[k]+=1; pq[k]+=is_pqc(d)
        # A network below the minimum is not listed: it stays inside the remainder.
        # Anonymous on purpose: counts only, largest first. No key, label or source of the operator is exported.
        keys={k for k in edge_meta if inside[k]>=MIN_GROUP}
        listed=sorted(({'valid':inside[k],'pqc':pq[k]} for k in keys),key=lambda n:(-n['valid'],-n['pqc']))
        rest={'valid':len(valid)-sum(n['valid'] for n in listed),'pqc':tally(valid)['pqc']-sum(n['pqc'] for n in listed)}
        if listed and rest['valid']>=MIN_GROUP: edge={'networks':listed,'rest':rest,'retrieved':max(edge_meta[k]['retrieved'] for k in edge_meta)}; edge_keys=keys
    # Shared infrastructure: a listed edge network, or an address block shared by SHARED_MIN catalogue domains.
    # Nothing is split unless both sides hold at least a publishable group.
    at_edge={d for d in valid if networks.get(d) in edge_keys} if edge_keys else set()
    shared_at=lambda least: at_edge|{d for d in valid if (sharing or {}).get(d,0)>=least}
    shared=shared_at(SHARED_MIN) if sharing is not None or edge_keys else None
    if shared is not None and min(len(shared),len(valid-shared))<MIN_GROUP: shared=None
    measure=lambda ds: cell(ds,selected,params,certs,shared=shared)
    overall=measure(all_hosts)
    by_country={c:measure(hosts(country=c)) for c in countries}
    by_sector={s:measure(hosts(sector=s)) for s in sectors}
    by_region={r:measure(hosts(region=r)) for r in regions}
    # Suppress a complementary marginal row if exactly one withheld margin has something to protect.
    # A margin with no observed domain at all (for instance an industry not yet acquired) holds no result:
    # it neither needs a complement nor provides cover for another withheld margin. No claim of anonymity.
    def protectable(table,field): return [k for k,v in table.items() if v is None and any(d in selected for d in hosts(**{field:k}))]
    def complement(table,field):
        if len(protectable(table,field))==1 and any(v is not None for v in table.values()):
            k=min((k for k,v in table.items() if v is not None),key=lambda k:table[k]['valid']);table[k]=None
    for table,field in ((by_country,'country'),(by_sector,'sector'),(by_region,'region')): complement(table,field)
    # A regional total must not expose a suppressed country by subtraction.
    for c in countries:
        if by_country[c] is None:
            for a in assoc:
                if a['country']==c: by_region[a['region']]=None
    complement(by_region,'region')
    matrix={c:{s:measure(hosts(country=c,sector=s)) for s in sectors} for c in countries}
    # Local complementary suppression, not wholesale suppression of rows or matrix.
    # This is a heuristic, not a proof against reconstruction (especially overlapping domains).
    primary=sum(v is None for row in matrix.values() for v in row.values())
    changed=True
    while changed:
        changed=False
        for keys in ([[(c,s) for s in sectors] for c in countries]+[[(c,s) for c in countries] for s in sectors]):
            hidden=[(c,s) for c,s in keys if matrix[c][s] is None]
            visible=[(c,s) for c,s in keys if matrix[c][s] is not None]
            if len(hidden)==1 and visible:
                c,s=min(visible,key=lambda k:(matrix[k[0]][k[1]]['valid'],k))
                matrix[c][s]=None;changed=True
    suppressed=sum(v is None for row in matrix.values() for v in row.values())
    # Algorithms come from the sessions that negotiated: a site that rejected TLS 1.3 negotiated none.
    negotiated=valid-set(refused)
    algs={k:distribution([params.get(d,(None,None,None))[i] for d in negotiated],allowed[k]) for i,k in enumerate(('group','signature','cipher'))}
    for i,k in enumerate(('certificate_key','certificate_signature')):
        algs[k]=distribution([certs.get(d,(None,None))[i] for d in negotiated],allowed[k])
    excluded_count=len(all_hosts & set(excluded))
    recent=len(all_hosts & selected.keys())
    if all_hosts & set(excluded) & selected.keys(): raise ValueError('Exclusiones presentes en selección')
    science={'recent':recent,'conclusive':len(valid),'indeterminate_recent':recent-len(valid),'excluded':excluded_count,'no_recent':len(all_hosts)-recent-excluded_count,'matrix_total':len(countries)*len(sectors),'matrix_visible':len(countries)*len(sectors)-suppressed,'matrix_primary':primary,'matrix_complementary':suppressed-primary}
    if provenance is not None:
        science.update({k:provenance[k] for k in ('verified_records','eligible_records','rejected_records_or_batches','conflicting_latest_domains','unique_certificates','dns_indeterminate','tls_indeterminate','other_indeterminate')})
    # Why the latest observation was not conclusive: global counts of fixed classes, rare ones pooled
    # by the same rule as the algorithm distributions. Classes missing from the visible set add no scenario.
    science['indeterminate_reasons']=None; science['indeterminate_by_country']=None; science['sensitivity']=[]
    if reasons is not None:
        pending=sorted(d for d in all_hosts & selected.keys() if d not in valid)
        visible=distribution([reasons.get(d,'OTHER') for d in pending],set(REASONS))
        science['indeterminate_reasons']=visible
        # The same classes by published country (added on 2026-12-15): where coverage is lost, so the search for domains can
        # improve there. Counts of non-conclusive sites only, pooled by the same rule; no result of any site.
        science['indeterminate_by_country']={c:{'missing':len(ds),'reasons':distribution([reasons.get(d,'OTHER') for d in ds],set(REASONS))}
            for c in countries if by_country[c] for ds in [sorted(d for d in hosts(country=c) & selected.keys() if d not in valid)]}
        if visible and overall:
            base=overall['valid']
            for k in SENSITIVITY:
                if k in visible:
                    base+=visible[k]; science['sensitivity'].append({'adds':k,'pqc':overall['pqc'],'base':base})
    # Evidence behind the split, global only: how often PQC appears as more catalogue domains share a block, and
    # how the two sides move under other thresholds. Bands below the group minimum are pooled by side.
    infra=None
    if shared is not None and sharing is not None and overall:
        band={k:set() for k in SHARED_BANDS}
        for d in valid-at_edge: band[next(k for k in SHARED_BANDS if sharing.get(d,1)>=k[0])].add(d)
        if any(0<len(ds)<MIN_GROUP for ds in band.values()):
            band={(SHARED_MIN,None):(valid-at_edge)&shared,(1,SHARED_MIN-1):valid-shared}
        if not any(0<len(ds)<MIN_GROUP for ds in band.values()):
            alternatives=[]
            for least in sorted({SHARED_MIN,*SHARED_ALTERNATIVES}):
                side=shared_at(least)
                if min(len(side),len(valid-side))>=MIN_GROUP: alternatives.append({'minimum':least,'shared':tally(side),'other':tally(valid-side)})
            infra={'groups':[{'least':k[0],'most':k[1],**tally(ds)} for k,ds in band.items() if ds],'shared':tally(shared),'other':tally(valid-shared),'alternatives':alternatives}
    # Adoption ladder. Every conclusive domain stands on exactly one level, so levels 1 to 4 add up to the base:
    # 1 classical key exchange and authentication; 2 hybrid on shared infrastructure; 3 hybrid on a non-shared
    # address; 4 ML-DSA authentication. Levels 1 to 4 of a segment come from its own cell. Level 0 (TLS 1.3
    # rejected, no PQC possible) is inside the base since 2026-12-12 and split from level 1 for the global total only;
    # in a segment those sites stay in level 1. Levels 0 to 4 add up to the base.
    ladder=None
    if overall:
        au={d for d in valid if selected[d][1]==AUTH}; hy={d for d in valid if selected[d][0]==HYBRID}-au
        on_shared=None if shared is None else len(hy&shared)
        zero=len(valid&set(refused))
        if zero and zero<MIN_GROUP: zero=0   # a level 0 below the group minimum stays inside level 1
        ladder={'base':len(valid),'auth':len(au),'hybrid_shared':on_shared,'hybrid_other':len(hy)-(on_shared or 0),'classic':len(valid)-len(au)-len(hy)-zero,'no_tls13':zero or None}
        if (ladder['base'],ladder['auth'],ladder['classic']+zero,len(hy),on_shared)!=(overall['valid'],overall['auth'],overall['classic'],overall['hybrid']-overall['both'],overall['hybrid_shared']): raise ValueError('Escalera inconsistente con el total')
    return {'science':science,'schema':SCHEMA,'edition':EDITION,'low_coverage_pct':LOW_COVERAGE_PCT,'edge':edge,'infra':infra,'shared_minimum':SHARED_MIN,'ladder':ladder,'cut_utc':cut.isoformat(),'window_days':30,'minimum':MIN,'country_minimum':COUNTRY_MIN,'incoming':{c:country_names[c] for c in incoming},'sector_minimum':SECTOR_MIN,'incoming_sectors':[s for s in SECTORS if s in incoming_sectors],'scope':{'institutions':len(assoc),'domains':len(all_hosts),'countries':len(countries),'sectors':len(sectors),'regions':len(regions)},'overall':overall,'countries':{c:country_names[c] for c in countries},'country_regions':{c:next(a['region'] for a in assoc if a['country']==c) for c in countries},'country':by_country,'sector':by_sector,'region':by_region,'matrix':matrix,'algorithms':algs}

def panel(cat,rows,cut,refused_reason=None,gap_days=7):
    """The same sites over time (added on 2026-12-15): domains of the published catalogue with two conclusive observations at
    least `gap_days` apart, the latest one and the latest one before it by that gap. Separates real change from catalogue
    growth: a new country or industry moves the totals without any site changing. Global counts only, withheld below MIN_GROUP."""
    from qmonitor import campaign,public_tls_pilot
    domains={a['domain'] for a in cat['enabled']}; seen=collections.defaultdict(list)
    for r in rows:
        d=r['hostname']
        if d not in domains or not campaign.bound(cat,r['catalogue_sha256'],d): continue
        t=public_tls_pilot.utc(r['finished_at'])
        if t>cut: continue
        p=r.get('parameters') or {}
        if r['state']=='CLASSIFIED' and p.get('verified_handshake') is True and p.get('key_exchange') in (CLASSIC,HYBRID) and p.get('authentication') in (CLASSIC,AUTH):
            seen[d].append((t,p.get('key_exchange')==HYBRID or p.get('authentication')==AUTH))
        elif (refused_reason or reason)(r)=='TLS13_REJECTED':
            seen[d].append((t,False))
    n=before=after=gained=lost=0
    for d,obs in seen.items():
        obs.sort(key=lambda o:o[0]); last=obs[-1]
        prior=[o for o in obs if (last[0]-o[0]).days>=gap_days]
        if not prior: continue
        first=prior[-1]; n+=1; before+=first[1]; after+=last[1]; gained+=(not first[1]) and last[1]; lost+=first[1] and not last[1]
    if n<MIN_GROUP: return None
    return {'sites':n,'before':before,'after':after,'gained':gained,'lost':lost,'gap_days':gap_days}

def compute(cat,rows,cut,*,excluded=(),rejected=0,networks_file=None):
    """The published figures, from a catalogue and observation records of any origin: the signed history (build) or records
    gathered by someone who repeats the measurement (reproduce/reproduce.py). A record needs hostname, catalogue_sha256,
    finished_at, state, parameters, inspection, certificate_sha256, selected_address and, when it failed, failure_diagnostic.
    Returns the figures and the catalogue they describe: without the countries and industries still being added."""
    from qmonitor import campaign,public_tls_pilot,public_pilot_science,core,algorithm_intelligence as ai,certificate_intelligence as ci
    rows=[r for r in rows if r['hostname'] not in excluded]
    selected,params,quality=public_pilot_science._select(cat,rows,cut,30)
    # Countries still being added stay out of every figure, and so do the records of sites that belong only to them.
    names=spanish_names(core.ISO_COUNTRIES,{a['country'] for a in cat['enabled']})
    cat,incoming_sectors=published_industries(cat,selected)
    cat,incoming=published_universe(cat,selected)
    if incoming or incoming_sectors:
        listed={a['domain'] for a in cat['enabled']}; rows=[r for r in rows if r['hostname'] in listed]
        selected,params,quality=public_pilot_science._select(cat,rows,cut,30)
    missing=without_standard(selected,params)
    if missing: raise ValueError(f'{len(missing)} dominios clasificados como PQC sin un estándar NIST (ML-KEM o ML-DSA) en el parámetro negociado. No se genera publicación.')
    newest={}
    for r in rows:
        d=r['hostname']; t=public_tls_pilot.utc(r['finished_at'])
        if d not in selected or not campaign.bound(cat,r['catalogue_sha256'],d) or not cut-datetime.timedelta(days=30)<=t<=cut:continue
        if d not in newest or t>newest[d][0]: newest[d]=(t,r)
        elif t==newest[d][0] and newest[d][1]!=r: newest[d]=(t,None)
    certs={}
    for d,(_,r) in newest.items():
        if r and r['state']=='CLASSIFIED':
            i=r['inspection'];certs[d]=((i.get('subject_public_key') or {}).get('algorithm'),(i.get('issuer_signature_algorithm') or {}).get('algorithm'))
    allowed={'group':ai.GROUPS|set(ai.GROUP_ALIASES.values()),'signature':ai.CLASSICAL_SIG|set(ai.SIG_ALIASES.values()),'cipher':ai.CIPHERS,'certificate_key':set(ci.SUBJECT.values()),'certificate_signature':set(ci.SIGNATURE.values())}
    # A server that rejects TLS 1.3 cannot negotiate ML-KEM or ML-DSA, which exist only in TLS 1.3: its site has no PQC
    # in the public session, which is a conclusive result. Since 2026-12-12 those sites count in the base as classical
    # (level 0 of the ladder, inside n); before, they stayed outside the base among the non-conclusive ones.
    refused={d for d,(_,r) in newest.items() if r is not None and not (selected[d][0] in (CLASSIC,HYBRID) and selected[d][1] in (CLASSIC,AUTH)) and reason(r)=='TLS13_REJECTED'}
    selected={**selected,**{d:(CLASSIC,CLASSIC) for d in refused}}
    unique_certificates=len({r['certificate_sha256'] for d,(_,r) in newest.items() if r and r['state']=='CLASSIFIED' and selected[d][0] in (CLASSIC,HYBRID) and selected[d][1] in (CLASSIC,AUTH) and r.get('certificate_sha256')})
    indeterminate=[r for d,(_,r) in newest.items() if selected[d][0] not in (CLASSIC,HYBRID) or selected[d][1] not in (CLASSIC,AUTH)]
    dns=sum(r is not None and r['state']=='DNS_INDETERMINATE' for r in indeterminate);tls=sum(r is not None and r['state']=='TLS_INDETERMINATE' for r in indeterminate)
    conclusive=lambda d: selected[d][0] in (CLASSIC,HYBRID) and selected[d][1] in (CLASSIC,AUTH)
    reasons={d:reason(r) for d,(_,r) in newest.items() if not conclusive(d)}
    edge_meta=load_networks(networks_file)
    # The observed address is used only for two tests, membership in published ranges and how many catalogue
    # domains were last observed in its block; it is not exported.
    sharing=block_sizes({d:r.get('selected_address') for d,(_,r) in newest.items() if r})
    networks={d:network_of(r.get('selected_address'),edge_meta) for d,(_,r) in newest.items() if r and (r['state']=='CLASSIFIED' or d in refused) and conclusive(d)} if edge_meta else None
    result=aggregate(cat,selected,params,certs,cut,names,allowed,incoming=incoming,incoming_sectors=incoming_sectors,excluded=excluded,reasons=reasons,refused=refused,networks=networks,edge_meta=edge_meta,sharing=sharing,provenance={'verified_records':len(rows),'eligible_records':quality['eligible_records'],'rejected_records_or_batches':rejected,'conflicting_latest_domains':quality['conflicting_latest_domains'],'unique_certificates':unique_certificates,'dns_indeterminate':dns,'tls_indeterminate':tls,'other_indeterminate':len(indeterminate)-dns-tls})
    result['panel']=panel(cat,rows,cut)
    return result,cat
def build(full=False):
    from qmonitor import campaign,attestation,public_tls_pilot
    cut=datetime.datetime.now(datetime.timezone.utc)
    cat=campaign.catalogue(attestation.read_limited(ROOT/'examples/institutions.csv',campaign.MAX_CSV))
    instance=ROOT/'instance'
    excluded=public_tls_pilot.exclusions(instance/'public-tls-pilot')
    trust=attestation.state(instance/'attestation')
    rows,rejected,_=public_tls_pilot.verified_history(instance)
    if excluded!=public_tls_pilot.exclusions(instance/'public-tls-pilot') or trust!=attestation.state(instance/'attestation'):
        raise ValueError('Cambió la política de exclusión o confianza durante la lectura; repetir la vista previa.')
    if rejected: raise ValueError(f'{rejected} registros/lotes rechazados. No se genera publicación; revisar integridad o repetir lectura al finalizar campaña.')
    result,cat=compute(cat,rows,cut,excluded=excluded,rejected=rejected)
    if result['overall'] is None: raise ValueError('Sin muestra global suficiente; no se genera publicación')
    if not full: return result
    # The list of institutions: the catalogue of the published figures, minus the sites excluded on request.
    by_id={r['institution_id']:r['institution_name'] for r in catalogue_rows()}
    members={(safe_name(by_id[a['id']]),a['country'],a['sector']) for a in cat['enabled'] if a['domain'] not in excluded}
    return (result,)+listing(members,result,*previous_listing())

def encode(obj): return json.dumps(obj,ensure_ascii=True,sort_keys=True,separators=(',',':'),allow_nan=False)

def static_values(dest,data):
    """The figures inside the methodology text, written into the published page itself: app.js writes the same values
    again, but a reader that does not run scripts (a text tool, some search engines) would otherwise see gaps."""
    engine=(ROOT/'VERSION').read_text().strip()
    if not re.fullmatch(r'[0-9]+(\.[0-9]+){1,3}',engine): raise ValueError('VERSION del motor inesperada')
    values={'engine':engine,'edition':data['edition'],'lowcov':'%d%%'%data['low_coverage_pct'],'min':str(data['minimum']),
            'country-min':str(data['country_minimum']),'sector-min':str(data['sector_minimum']),'shared-min':str(data['shared_minimum']),
            'window':str(data['window_days']),'sectors':str(data['scope']['sectors']),'countries':str(data['scope']['countries'])}
    page=(dest/'index.html').read_text(encoding='utf-8')
    for k,v in values.items():
        tag='<span class="js-%s"></span>'%k
        if tag not in page or not re.fullmatch(r'[0-9.%]+',v): raise ValueError('index.html: '+tag)
        page=page.replace(tag,'<span class="js-%s">%s</span>'%(k,v))
    (dest/'index.html').write_text(page,encoding='utf-8')

def versioned(dest):
    page=(dest/'index.html').read_text(encoding='utf-8')
    for attr,f in (('href','style.css'),('src','app.js'),('src','data.js'),('src','map.js')):
        tag='%s="%s"'%(attr,f)
        if page.count(tag)!=1: raise ValueError('index.html: se esperaba una sola referencia a '+f)
        page=page.replace(tag,'%s="%s?v=%s"'%(attr,f,hashlib.sha256((dest/f).read_bytes()).hexdigest()[:12]))
    (dest/'index.html').write_text(page,encoding='utf-8')

def release(data, base, names=(), state=None):
    base.mkdir(mode=0o700,parents=True,exist_ok=True)
    dest=pathlib.Path(tempfile.mkdtemp(prefix='release-',dir=base))
    try:
        for f in ('index.html','style.css','app.js'): shutil.copyfile(HERE/'assets'/f,dest/f)
        world=json.loads((ROOT/'qmonitor/static/world_paths.json').read_text())
        # The map is geographic reference data only, no source metadata copied.
        (dest/'map.js').write_text('window.QM_MAP='+encode([{'code':p['code'],'d':p['d']} for p in world])+';\n')
        (dest/'data.js').write_text('window.QM_DATA='+encode(data)+';\n')
        # Each piece is asked for with its own version in the address. The files keep their names between editions, and
        # the edge tells browsers to keep scripts and styles for hours: without the version a returning visitor could
        # mix the new page with the previous edition's data or code. Only index.html must be revalidated, and it is.
        static_values(dest,data); versioned(dest)
        for f,text in segments(data,'style.css?v='+hashlib.sha256((dest/'style.css').read_bytes()).hexdigest()[:12]).items(): (dest/f).write_text(text,encoding='utf-8')
        for name,(src,digest) in RESEARCH.items():
            raw=(ROOT/src).read_bytes()
            if hashlib.sha256(raw).hexdigest()!=digest: raise ValueError('El trabajo de Research cambió: '+src+' (revisarlo y actualizar RESEARCH en generate.py)')
            (dest/name).write_bytes(raw)
        (dest/DATA_JSON).write_text(encode(data)+'\n');(dest/DATA_CSV).write_text(dataset_csv(data));(dest/LIST_FILE).write_text(listing_csv(names))
        if state is not None:
            # Kept beside the releases, never inside one: it is what the next edition compares its figures with.
            LIST_STATE.mkdir(mode=0o700,exist_ok=True)
            for old in LIST_STATE.glob('release-*.json'):
                if not (base/old.stem).is_dir(): old.unlink()
            (LIST_STATE/(dest.name+'.json')).write_text(encode({'cells':state})+'\n')
        (dest/'MANIFEST.sha256').write_text(''.join(hashlib.sha256((dest/f).read_bytes()).hexdigest()+'  '+f+'\n' for f in FILES[:-1]))
        tmp=base/('.current-'+dest.name);tmp.symlink_to(dest.name);os.replace(tmp,base/'current')
        return dest
    except BaseException:
        shutil.rmtree(dest);raise

def export(base,out,expected):
    src=(base/'current').resolve(strict=True)
    if src.parent!=base.resolve() or set(p.name for p in src.iterdir())!=set(FILES):raise ValueError('Release no válido')
    manifest=(src/'MANIFEST.sha256').read_bytes()
    if hashlib.sha256(manifest).hexdigest()!=expected:raise ValueError('Hash de aprobación no coincide')
    for f,line in zip(FILES[:-1],manifest.decode().splitlines(),strict=True):
        if line!=hashlib.sha256((src/f).read_bytes()).hexdigest()+'  '+f:raise ValueError('Integridad no válida')
    with zipfile.ZipFile(out,'x',zipfile.ZIP_DEFLATED) as z:
        for f in FILES:z.write(src/f,f)

def main():
    p=argparse.ArgumentParser();p.add_argument('command',choices=('preview','export'));p.add_argument('--output',type=pathlib.Path);p.add_argument('--approve-sha256');a=p.parse_args();os.umask(0o077)
    base=HERE/'releases'
    if a.command=='preview':
        data,names,state,count=build(True); require_clean(public_texts(data)); dest=release(data,base,names,state);print('Vista local:',dest);print('Lista de instituciones:',count['named'],'nombradas ·',count['waiting'],'en espera de un grupo suficiente ·',count['withheld'],'sin nombrar porque las cifras de su segmento son uniformes');print('Dominios concluyentes:',data['overall']['valid']);print('Matriz:',data['science']['matrix_visible'],'/',data['science']['matrix_total'],'celdas publicables; supresión primaria:',data['science']['matrix_primary'],'complementaria:',data['science']['matrix_complementary']);print('Redes de borde:',', '.join(f"red {chr(65+i)} {n['pqc']}/{n['valid']}" for i,n in enumerate(data['edge']['networks']))+f" · resto {data['edge']['rest']['pqc']}/{data['edge']['rest']['valid']}" if data['edge'] else 'sin análisis (lista ausente o muestra insuficiente)');print('Infraestructura compartida (PQC/medidos):',f"compartida {data['infra']['shared']['pqc']}/{data['infra']['shared']['valid']} · no compartida {data['infra']['other']['pqc']}/{data['infra']['other']['valid']}" if data['infra'] else 'sin separación');print('Sensibilidad (PQC/base acumulada):',', '.join(f"+{s['adds']} {s['pqc']}/{s['base']}" for s in data['science']['sensitivity']) or 'sin escenarios');print('SHA256 manifiesto para revisión:',hashlib.sha256((dest/'MANIFEST.sha256').read_bytes()).hexdigest())
    else:
        if not a.output or not a.approve_sha256:p.error('Requiere --output y --approve-sha256 tras revisión efectiva')
        require_clean({f:(base/'current'/f).read_text() for f in ('index.html','style.css','app.js','data.js',DATA_JSON,DATA_CSV,*segment_pages.PAGES)})
        export(base,a.output,a.approve_sha256);print('Paquete público:',a.output)
if __name__=='__main__':main()
