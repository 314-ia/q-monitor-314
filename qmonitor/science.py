"""Private, deterministic scientific views. No network operations.
Method S-0.3.0 supplements (does not replace) core method 0.1.0.
"""
from collections import Counter, defaultdict
from datetime import date
from . import core

METHOD = 'S-0.3.0'
PQC = {'HYBRID','PQC_KEM','PQC_SIG'}
TECH = {'NEGOTIATED','SUPPORTED','NOT_OBSERVED'}
DOC = {'DEPLOYMENT_REPORTED','PILOT','PLANNED','RESEARCH_PARTICIPATION'}


def current_rows(db, ids, cutoff):
    """Return ledger status, age and currentness; match core observation rule."""
    wanted=set(ids); out=defaultdict(list); cutoff=date.fromisoformat(cutoff)
    if not wanted: return out
    for row in db.execute('''SELECT e.*,coalesce(r.decision,'PENDING') decision,r.reason,r.reviewer,r.reviewed_at FROM evidence e LEFT JOIN reviews r ON r.id=(SELECT max(id) FROM reviews WHERE evidence_id=e.id AND substr(reviewed_at,1,10)<=?) WHERE e.observed_on<=? AND substr(e.imported_at,1,10)<=? ORDER BY e.observed_on DESC,e.id DESC''',(cutoff.isoformat(),)*3):
        if row['institution_id'] not in wanted: continue
        e=dict(row); e['family']=core.ALGORITHMS.get(e['algorithm'],'UNKNOWN'); e['age']=(cutoff-date.fromisoformat(e['observed_on'])).days
        e['state']=e['decision'] if e['decision']!='APPROVED' else ('STALE' if e['age']>(core.DOC_DAYS if e['claim'] in DOC else core.TECH_DAYS) else 'CURRENT')
        out[e['institution_id']].append(e)
    for es in out.values():
        latest={}
        for e in es:
            if e['state']=='CURRENT' and e['claim'] in TECH: latest.setdefault((e['service'],e['function']),e['observed_on'])
        for e in es:
            if e['state']=='CURRENT' and e['claim'] in TECH and e['observed_on']!=latest[(e['service'],e['function'])]: e['state']='SUPERSEDED'
        by=defaultdict(list)
        for e in es:
            if e['state']=='CURRENT' and e['claim'] in TECH: by[(e['service'],e['function'])].append(e)
        for group in by.values():
            if any(e['claim']=='NOT_OBSERVED' for e in group) and any(e['claim'] in {'SUPPORTED','NEGOTIATED'} and e['family'] in PQC for e in group):
                for e in group: e['state']='CONFLICT'
    return out


def percent(num,den): return round(100*num/den,2) if den else None

def analyze(db,country='',sector='',as_of=None,region=''):
    m=core.metrics(db,country,sector,as_of,region); rows=current_rows(db,[i['id'] for i in m['institutions']],m['as_of'])
    algorithms=defaultdict(lambda: {'negotiated':set(),'supported':set(),'issued':set(),'documented':set(),'context':set()})
    functions=defaultdict(set); states=Counter(); sources=Counter(); profiles={}; named=defaultdict(set); unresolved=set(); multi=set()
    # Provider mappings are independent reviewed assertions; missing table tolerated for older read-only DB.
    provider_map=provider_links(db,m['as_of'])
    for i in m['institutions']:
        k=i['id']; es=rows[k]; active=[e for e in es if e['state']=='CURRENT']; pos=[e for e in active if e['claim']=='NEGOTIATED' and e['family'] in PQC]
        providers=set(); coverage=set(); provider_unknown=False
        for e in es:
            states[e['state']]+=1
            if e['state']!='CURRENT':continue
            sources[e['source_type']]+=1; functions[e['function']].add(k); coverage.add((e['service'],e['function']))
            col={'NEGOTIATED':'negotiated','SUPPORTED':'supported','CERT_ISSUED':'issued','DEPLOYMENT_REPORTED':'documented','CONTEXT':'context'}.get(e['claim'])
            if col: algorithms[e['algorithm']][col].add(k)
        for e in pos:
            matches=provider_map.get(e['digest'],[])
            ids={x['provider_id'] for x in matches}
            if len(ids)==1 and e['attribution']!='INSTITUTIONAL':
                providers.update(ids)
            elif e['attribution']!='INSTITUTIONAL' or ids: provider_unknown=True
        for p in providers: named[p].add(k)
        if provider_unknown: unresolved.add(k)
        if len(providers)>1: multi.add(k)
        profiles[k]={'institution':i,'evidence':es,'states':dict(Counter(e['state'] for e in es)),'coverage':len(coverage),'providers':sorted(providers),'provider_unknown':provider_unknown,'provider_records':[x for e in pos for x in provider_map.get(e['digest'],[])], 'positive':len(pos),'functions':sorted({e['function'] for e in active})}
    a=m['summary']; n=a['n']; positive=a['positive'];
    metrics=[('POAR','Negociación PQC observada',positive,n),('ICAR*','Atribución institucional (revisada)',a['buckets']['institutional'],n),('PAAR','Autenticación PQC negociada',a['auth'],n),('TPDR*','Positivos atribuidos exclusivamente a terceros',a['buckets']['third_party'],positive),('MGR','Sin resultado concluyente',a['buckets']['unknown'],n),('SUPPORT','Soporte PQC observado (incluye negociación)',a['supported'],n),('DOC','Despliegue PQC declarado',a['reported'],n)]
    return {'as_of':m['as_of'],'method':METHOD,'base':m,'profiles':profiles,'metrics':[{'id':k,'label':label,'num':p,'den':d,'rate':percent(p,d)} for k,label,p,d in metrics], 'algorithms':[{'name':k,'family':core.ALGORITHMS.get(k,'UNKNOWN'),**{c:len(v) for c,v in cols.items()}} for k,cols in sorted(algorithms.items())], 'functions':sorted((k,len(v)) for k,v in functions.items()),'states':dict(sorted(states.items())), 'sources':dict(sorted(sources.items())), 'providers':sorted(((k,len(v)) for k,v in named.items()),key=lambda x:(-x[1],x[0])),'provider_unresolved':len(unresolved),'provider_multi':len(multi)}


def init(db):
    db.executescript('''CREATE TABLE IF NOT EXISTS provider_assertions(id INTEGER PRIMARY KEY,evidence_digest TEXT NOT NULL REFERENCES evidence(digest),provider_id TEXT NOT NULL,source_ref TEXT NOT NULL,excerpt TEXT NOT NULL,license_ref TEXT NOT NULL,observed_on TEXT NOT NULL,policy_digest TEXT NOT NULL,digest TEXT NOT NULL UNIQUE,imported_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS provider_reviews(id INTEGER PRIMARY KEY,assertion_id INTEGER NOT NULL REFERENCES provider_assertions(id),decision TEXT NOT NULL,reason TEXT NOT NULL,reviewer TEXT NOT NULL,reviewed_at TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS provider_evidence ON provider_assertions(evidence_digest); CREATE INDEX IF NOT EXISTS provider_review_index ON provider_reviews(assertion_id,id);'''); db.commit()


def provider_links(db,as_of):
    out=defaultdict(list)
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='provider_assertions'").fetchone():return out
    for row in db.execute('''SELECT a.*,r.reason,r.reviewer FROM provider_assertions a JOIN provider_reviews r ON r.id=(SELECT max(id) FROM provider_reviews WHERE assertion_id=a.id AND substr(reviewed_at,1,10)<=?) WHERE r.decision='APPROVED' AND a.observed_on<=? AND substr(a.imported_at,1,10)<=?''',(as_of,)*3):
        out[row['evidence_digest']].append(dict(row))
    return out


def provider_review(db,aid,decision,reason,reviewer='local-admin'):
    if decision not in ('APPROVED','REJECTED') or not reason.strip() or len(reason)>1000: raise ValueError('Decisión y justificación requeridas')
    if not db.execute('SELECT 1 FROM provider_assertions WHERE id=?',(aid,)).fetchone():raise ValueError('Atribución inexistente')
    with db: db.execute('INSERT INTO provider_reviews(assertion_id,decision,reason,reviewer,reviewed_at) VALUES(?,?,?,?,?)',(aid,decision,reason,reviewer,core.utc()))
