"""Explicit offline publication of catalogue coverage only. No research DB access."""
import argparse, hashlib, json, os, re, tempfile
from collections import Counter
from pathlib import Path
from datetime import datetime
from . import core, monitor

SCHEMA='qmonitor-public-coverage-v1'
MAX_BYTES=1_000_000

def release_path():
    root=Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance'))
    return Path(os.environ.get('QMONITOR_PUBLIC_FILE',str(root/'public'/'catalogue.json')))

def build(raw):
    if len(raw)>4_000_000 or b'SYNTHETIC://' in raw or b'DEMO-' in raw:
        raise ValueError('CSV demasiado grande o sintético')
    with core.managed_connect(':memory:') as db:
        core.init(db)
        count=core.import_registry(db,raw)
        monitor.check_research(db)
        rows=db.execute('SELECT country,region,sector,count(*) n FROM institutions WHERE enabled=1 GROUP BY country,region,sector ORDER BY country,sector').fetchall()
        n,domains=db.execute('SELECT count(*),count(DISTINCT domain) FROM institutions WHERE enabled=1').fetchone()
    if not n: raise ValueError('Catálogo sin registros habilitados')
    obj={'schema':SCHEMA,'published_at':core.utc(),'source_sha256':hashlib.sha256(raw).hexdigest(),'records':count,'enabled':n,'unique_domains':domains,'cells':[dict(r) for r in rows]}
    obj['digest']=core.digest(obj)
    return validate(obj)

def validate(obj):
    fields={'schema','published_at','source_sha256','records','enabled','unique_domains','cells','digest'}
    if type(obj)!=dict or set(obj)!=fields or obj['schema']!=SCHEMA: raise ValueError('Esquema público inválido')
    for key in ('source_sha256','digest'):
        if not isinstance(obj[key],str) or not re.fullmatch('[0-9a-f]{64}',obj[key]): raise ValueError('Hash inválido')
    if core.digest({k:v for k,v in obj.items() if k!='digest'})!=obj['digest']: raise ValueError('Digest público inválido')
    if not isinstance(obj['published_at'],str) or len(obj['published_at'])>40: raise ValueError('Fecha inválida')
    if datetime.fromisoformat(obj['published_at']).utcoffset() is None: raise ValueError('Fecha sin zona')
    if any(type(obj[k])!=int for k in ('records','enabled','unique_domains')) or not 1<=obj['unique_domains']<=obj['enabled']<=obj['records']<=20000: raise ValueError('Totales inválidos')
    if type(obj['cells'])!=list or not 1<=len(obj['cells'])<=len(core.ISO_COUNTRIES)*len(core.SECTORS): raise ValueError('Celdas inválidas')
    seen=set(); regions={}; n=0
    for cell in obj['cells']:
        if type(cell)!=dict or set(cell)!={'country','region','sector','n'}: raise ValueError('Campo no autorizado')
        c,r,s,v=(cell[k] for k in ('country','region','sector','n'))
        if not all(type(x)==str for x in (c,r,s)) or c not in core.ISO_COUNTRIES or r not in core.REGIONS or s not in core.SECTORS or type(v)!=int or not 1<=v<=20000 or (c,s) in seen or regions.get(c,r)!=r: raise ValueError('Celda inválida')
        seen.add((c,s)); regions[c]=r; n+=v
    if n!=obj['enabled']: raise ValueError('Totales no reconciliados')
    return obj

def load(path):
    with Path(path).open('rb') as f: raw=f.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES: raise ValueError('Publicación demasiado grande')
    def pairs(items):
        d={}
        for k,v in items:
            if k in d: raise ValueError('Campo duplicado')
            d[k]=v
        return d
    return validate(json.loads(raw,object_pairs_hook=pairs))

def publish(raw,path,expected,approved=False):
    if not approved: raise ValueError('Se requiere aprobación expresa de publicación agregada')
    if hashlib.sha256(raw).hexdigest()!=expected: raise ValueError('SHA-256 CSV distinto al aprobado')
    obj=build(raw); path=Path(path)
    # Never replace arbitrary files, e.g. the input CSV or research DB.
    if path.name!='catalogue.json': raise ValueError('Destino debe llamarse catalogue.json')
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    if path.is_symlink(): raise ValueError('Destino simbólico no permitido')
    if path.exists(): load(path)
    fd,tmp=tempfile.mkstemp(prefix='.coverage-',dir=path.parent)
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as f:
            json.dump(obj,f,ensure_ascii=False,sort_keys=True,separators=(',',':')); f.write('\n'); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
    return obj

def coverage(obj,c='',s='',region=''):
    cells=[x for x in obj['cells'] if (not c or x['country']==c) and (not s or x['sector']==s) and (not region or x['region']==region)] if obj else []
    cs=Counter(); rs=Counter(); ss=Counter(); cm={}; rm={}
    for x in cells:
        co,re,se,n=(x[k] for k in ('country','region','sector','n'))
        cs[co]+=n;rs[re]+=n;ss[se]+=n
        cm.setdefault(co,Counter())[se]+=n;rm.setdefault(re,Counter())[se]+=n
    return {'n':sum(cs.values()),'countries':dict(sorted(cs.items())),'regions':{k:rs[k] for k in core.REGIONS if k in rs},'sectors':dict(ss),'matrix':dict(sorted(cm.items())),'region_matrix':{k:rm[k] for k in core.REGIONS if k in rm}}

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('command',choices=['preview','publish']);p.add_argument('--csv',default='examples/institutions.csv');p.add_argument('--expect-sha256');p.add_argument('--approve-coverage',action='store_true'); a=p.parse_args()
    try:
        with Path(a.csv).open('rb') as f: raw=f.read(4_000_001)
        if a.command=='publish': obj=publish(raw,release_path(),a.expect_sha256,a.approve_coverage)
        else: obj=build(raw)
        m=coverage(obj)
        print(json.dumps({'records':obj['records'],'enabled':obj['enabled'],'unique_domains':obj['unique_domains'],'countries':m['countries'],'regions':m['regions'],'sectors':m['sectors'],'source_sha256':obj['source_sha256'],'publication_digest':obj['digest'],'status':'PUBLISHED_COVERAGE_ONLY' if a.command=='publish' else 'PREVIEW_NOT_PUBLISHED'},ensure_ascii=False,indent=2))
    except (ValueError,OSError,TypeError,KeyError) as e: p.exit(1,f'Publicación rechazada: {e}\n')

if __name__=='__main__': main()
