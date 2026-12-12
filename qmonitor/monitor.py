"""Offline monitoring queue and frozen longitudinal observations (research only)."""
import argparse, csv, io, json, os, sqlite3
from pathlib import Path
from contextlib import closing
from datetime import date
from . import core, collect, science, provider

VERSION='0.6.0'
LOCAL_SOURCES={'ct_file','tls_dataset','document_file','provider_file'}
MAX_PENDING=200
MAX_STORED_BYTES=256_000_000

def init(db):
    db.executescript('''CREATE TABLE IF NOT EXISTS monitor_jobs(
    id INTEGER PRIMARY KEY, created_at TEXT NOT NULL, source TEXT NOT NULL,
    institution_id TEXT NOT NULL REFERENCES institutions(id), domain TEXT NOT NULL,
    country TEXT NOT NULL, policy_digest TEXT NOT NULL, input_digest TEXT NOT NULL,
    payload BLOB NOT NULL, source_ref TEXT NOT NULL, observed_on TEXT NOT NULL,
    status TEXT NOT NULL, started_at TEXT, finished_at TEXT, result TEXT NOT NULL,
    UNIQUE(source,institution_id,policy_digest,input_digest,source_ref,observed_on));
    CREATE INDEX IF NOT EXISTS monitor_status ON monitor_jobs(status,id);
    CREATE TABLE IF NOT EXISTS monitor_snapshots(id INTEGER PRIMARY KEY, created_at TEXT NOT NULL,
    as_of TEXT NOT NULL, method TEXT NOT NULL, cohort_digest TEXT NOT NULL,
    payload TEXT NOT NULL, digest TEXT NOT NULL UNIQUE);
    CREATE TABLE IF NOT EXISTS registry_imports(id INTEGER PRIMARY KEY, created_at TEXT NOT NULL,
    input_digest TEXT NOT NULL, records INTEGER NOT NULL, warnings TEXT NOT NULL);'''); db.commit()

def check_research(db):
    # Both CLI and web use separate databases. Refuse a synthetic catalogue even if misconfigured.
    if db.execute("SELECT 1 FROM institutions WHERE id LIKE 'DEMO-%' OR domain LIKE '%.example'").fetchone():
        raise ValueError('Catálogo sintético: operación de investigación bloqueada')

def registry_preview(db,raw):
    check_research(db)
    # Validate with the existing importer in an isolated SQLite copy; no writes to research DB.
    with closing(sqlite3.connect(':memory:')) as clone:
        clone.row_factory=sqlite3.Row; db.backup(clone); clone.execute('PRAGMA foreign_keys=ON')
        count=core.import_registry(clone,raw); check_research(clone)
        dup=[dict(r) for r in clone.execute('SELECT domain,count(*) AS n FROM institutions WHERE enabled=1 GROUP BY domain HAVING count(*)>1 ORDER BY domain')]
        missing=clone.execute("SELECT count(*) FROM institutions WHERE enabled=1 AND official_source='' ").fetchone()[0]
        return {'records':count,'digest':collect.hash_bytes(raw),'duplicate_domains':dup,'missing_official_source':missing,'regions':dict(clone.execute('SELECT region,count(*) FROM institutions WHERE enabled=1 GROUP BY region')),'countries':dict(clone.execute('SELECT country,count(*) FROM institutions WHERE enabled=1 GROUP BY country')),'unique_domains':clone.execute('SELECT count(DISTINCT domain) FROM institutions WHERE enabled=1').fetchone()[0]}

def import_registry(db,raw,allow_shared=False):
    preview=registry_preview(db,raw)
    if preview['duplicate_domains'] and not allow_shared: raise ValueError('Dominios compartidos: revisar catálogo y confirmar explícitamente antes de importar')
    n=core.import_registry(db,raw)
    with db: db.execute('INSERT INTO registry_imports VALUES(NULL,?,?,?,?)',(core.utc(),preview['digest'],n,json.dumps(preview,ensure_ascii=False)))
    return n

def enqueue(db,root,source,k,raw,ref='',obs=''):
    check_research(db)
    if source not in LOCAL_SOURCES: raise ValueError('Cola exclusivamente offline; CT online no permitido')
    if not isinstance(raw,bytes) or not raw or len(raw)>collect.MAX_FILE: raise ValueError('Archivo vacío o mayor a 4 MB')
    inst=collect.get_inst(db,k); policy=collect.load_policy(root); p=collect.permit(policy,source,inst['country'])
    if source=='ct_file': collect.check_ref(ref,p); collect.observed(obs)
    elif ref or obs: raise ValueError('Referencia y fecha solo para certificados locales')
    else:
        # Reject invalid format early; full validation at processing time.
        obj=json.loads(raw)
        key={'tls_dataset':'observations','document_file':'claims','provider_file':'assertions'}[source]
        if not isinstance(obj,dict) or obj.get('schema')!=1 or not isinstance(obj.get(key),list) or not 1<=len(obj[key])<=1000: raise ValueError('Dataset vacío o formato inválido')
    ph=core.digest(policy); h=collect.hash_bytes(raw)
    with db:
        db.execute('BEGIN IMMEDIATE')
        existing=db.execute('SELECT id,status FROM monitor_jobs WHERE source=? AND institution_id=? AND policy_digest=? AND input_digest=? AND source_ref=? AND observed_on=?',(source,k,ph,h,ref,obs)).fetchone()
        if existing: return {'id':existing['id'],'status':existing['status'],'duplicate':True}
        if db.execute("SELECT count(*) FROM monitor_jobs WHERE status IN ('QUEUED','RUNNING')").fetchone()[0]>=MAX_PENDING: raise ValueError('Cola llena')
        if db.execute('SELECT coalesce(sum(length(payload)),0) FROM monitor_jobs').fetchone()[0]+len(raw)>MAX_STORED_BYTES: raise ValueError('Límite de almacenamiento de artefactos; requiere revisión')
        jid=db.execute('INSERT INTO monitor_jobs(created_at,source,institution_id,domain,country,policy_digest,input_digest,payload,source_ref,observed_on,status,result) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',(core.utc(),source,k,inst['domain'],inst['country'],ph,h,raw,ref,obs,'QUEUED','')).lastrowid
    return {'id':jid,'status':'QUEUED','duplicate':False}

def worker_lock(root):
    from . import attestation
    return attestation.locked(Path(root)/'offline-worker')

def process_one(db,root):
    with worker_lock(root):
        return _process_one(db,root)

def _process_one(db,root):
    # Caller holds worker_lock for the full job, including the final commit.
    check_research(db)
    with db:
        db.execute('BEGIN IMMEDIATE')
        j=db.execute("SELECT * FROM monitor_jobs WHERE status='QUEUED' ORDER BY id LIMIT 1").fetchone()
        if j is None: return None
        db.execute("UPDATE monitor_jobs SET status='RUNNING',started_at=? WHERE id=?",(core.utc(),j['id']))
    status='FAILED'; result={}
    try:
        inst=collect.get_inst(db,j['institution_id']); policy=collect.load_policy(root); p=collect.permit(policy,j['source'],inst['country'])
        if j['source'] not in LOCAL_SOURCES or inst['domain']!=j['domain'] or inst['country']!=j['country'] or core.digest(policy)!=j['policy_digest']: raise ValueError('Identidad o política modificada; nueva carga requerida')
        raw=j['payload']; h=collect.hash_bytes(raw)
        if h!=j['input_digest']: raise ValueError('Integridad de artefacto inválida')
        if j['source']=='provider_file':
            result={'provider_assertions':provider.ingest(db,root,inst['id'],raw)}
            status='PENDING_REVIEW' if result['provider_assertions'] else 'NO_NEW_EVIDENCE'
        else:
            rows=(collect.tls_rows(inst,p,raw) if j['source']=='tls_dataset' else collect.document_rows(inst,p,raw) if j['source']=='document_file' else collect.cert_rows(inst,p,raw,j['source_ref'],j['observed_on']))
            b=io.StringIO(); w=csv.DictWriter(b,fieldnames=core.EV_FIELDS); w.writeheader(); w.writerows(rows)
            n,d=core.import_evidence(db,b.getvalue().encode())
            result={'inserted':n,'duplicates':d,'recognized':len(rows),'evidence_digests':[core.digest({k:str(v).strip() for k,v in r.items()}) for r in rows]}
            status='PENDING_REVIEW' if n else 'NO_NEW_EVIDENCE' if rows else 'NO_RECOGNIZED_EVIDENCE'
    except (ValueError,TypeError,KeyError,AttributeError,UnicodeError,sqlite3.Error,OSError) as exc:
        result={'error_type':type(exc).__name__,'message':str(exc)[:350]}
    with db: db.execute('UPDATE monitor_jobs SET status=?,finished_at=?,result=? WHERE id=?',(status,core.utc(),json.dumps(result,ensure_ascii=False),j['id']))
    return {'id':j['id'],'status':status,**result}

def capture(db):
    check_research(db)
    # Read consistent state under a transaction; snapshots freeze catalogue and outcomes, not a replay.
    with db:
        db.execute('BEGIN IMMEDIATE')
        m=core.metrics(db); cohort=[{k:i[k] for k in ('id','domain','country','sector','ownership','region')} for i in sorted(m['institutions'],key=lambda x:x['id'])]
        if not cohort: raise ValueError('Catálogo vacío: no se registra una tasa')
        ch=core.digest(cohort); method=f'{core.METHOD}/{science.METHOD}/{VERSION}'
        obj={'as_of':m['as_of'],'method':method,'cohort_digest':ch,'cohort':cohort,'summary':m['summary'],'matrix':m['matrix'],'regions':m['regions'],'region_matrix':m['region_matrix'],'unique_domains':m['unique_domains'],'outcomes':[{k:i[k] for k in ('id','bucket','supported','auth','key','reported','conflict')} for i in sorted(m['institutions'],key=lambda x:x['id'])]}
        h=core.digest(obj)
        db.execute('INSERT OR IGNORE INTO monitor_snapshots(created_at,as_of,method,cohort_digest,payload,digest) VALUES(?,?,?,?,?,?)',(core.utc(),m['as_of'],method,ch,json.dumps(obj,ensure_ascii=False,sort_keys=True),h))
    return h

def history(db):
    out=[]; prev=None
    for r in reversed(db.execute('SELECT * FROM monitor_snapshots ORDER BY id DESC LIMIT 100').fetchall()):
        obj=json.loads(r['payload']); valid=core.digest(obj)==r['digest'] and obj['cohort_digest']==r['cohort_digest'] and core.digest(obj['cohort'])==r['cohort_digest'] and obj['method']==r['method'] and obj['as_of']==r['as_of']
        a=obj['summary']; compatible=bool(valid and prev and prev['valid'] and prev['cohort']==r['cohort_digest'] and prev['method']==r['method'])
        delta=round(a['rate']-prev['rate'],2) if compatible and a['rate'] is not None and prev['rate'] is not None else None
        item={'id':r['id'],'date':r['as_of'],'created_at':r['created_at'],'n':a['n'],'positive':a['positive'],'rate':a['rate'],'unknown':a['buckets']['unknown'],'cohort':r['cohort_digest'],'method':r['method'],'digest':r['digest'],'valid':valid,'delta':delta};out.append(item);prev=item
    return out

def draft_export(db):
    # A private reproducibility draft, only disjoint cells; no names, no endpoints, no automatic publishing.
    rows=[]
    for r in db.execute('SELECT * FROM monitor_snapshots ORDER BY id DESC LIMIT 1'):
        o=json.loads(r['payload'])
        if core.digest(o)!=r['digest']: raise ValueError('Snapshot alterado')
        for country,ss in o['matrix'].items():
            for sector,g in ss.items():
                n,p,u=g['n'],g['positive'],g['buckets']['unknown']; ok=n>=10 and p>=3 and n-p>=3
                rows.append({'country':country,'sector':sector,'n':n if ok else None,'positive':p if ok else None,'rate':g['rate'] if ok else None,'status':'REVIEW_REQUIRED' if ok else 'SUPPRESSED'})
        return {'status':'PRIVATE_DRAFT_NOT_PUBLICATION_APPROVED','method':o['method'],'as_of':o['as_of'],'snapshot_sha256':r['digest'],'rows':rows}
    raise ValueError('No hay snapshot longitudinal')

def main():
    a=argparse.ArgumentParser(description=__doc__); sub=a.add_subparsers(dest='cmd',required=True)
    q=sub.add_parser('enqueue');q.add_argument('source',choices=sorted(LOCAL_SOURCES));q.add_argument('institution');q.add_argument('--file',required=True);q.add_argument('--source-ref',default='');q.add_argument('--observed-on',default='')
    q=sub.add_parser('tick');q.add_argument('--limit',type=int,default=10);q.add_argument('--snapshot',action='store_true')
    sub.add_parser('snapshot'); sub.add_parser('status')
    v=a.parse_args();root=Path(os.environ.get('QMONITOR_INSTANCE',collect.ROOT/'instance'));root.mkdir(mode=0o700,parents=True,exist_ok=True)
    try:
        with closing(core.connect(root/'research.sqlite3')) as db:
            core.init(db); collect.init(db); science.init(db); init(db);check_research(db)
            if v.cmd=='enqueue': result=enqueue(db,root,v.source,v.institution,collect.read_file(v.file),v.source_ref,v.observed_on)
            elif v.cmd=='snapshot': result={'snapshot':capture(db)}
            elif v.cmd=='status': result=[dict(r) for r in db.execute('SELECT status,count(*) AS n FROM monitor_jobs GROUP BY status')]
            else:
                if not 1<=v.limit<=100: raise ValueError('Límite entre 1 y 100')
                jobs=[]
                for _ in range(v.limit):
                    j=process_one(db,root)
                    if j is None:break
                    jobs.append(j)
                result={'jobs':jobs}
                if v.snapshot and db.execute('SELECT 1 FROM institutions WHERE enabled=1').fetchone(): result['snapshot']=capture(db)
            print(json.dumps(result,ensure_ascii=False))
    except Exception as e:a.exit(1,f'Operación rechazada: {e}\n')
if __name__=='__main__':main()
