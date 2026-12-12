"""Offline deterministic research. Inputs are local, approved artifacts, never target URLs."""
import argparse
import json
import os
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from . import core, collect, monitor

ROOT=Path(__file__).resolve().parent.parent
RULESET='DET-1.0'
MAX_ITEMS=200
MAX_BATCH=32_000_000
MAX_HITS=80
KINDS={'tls_dataset','ct_file','document_text'}
# Literal mentions only; deliberately not claims of deployment or ownership.
PATTERNS={
    'ML-KEM':r'\bML[- ]?KEM(?:[- ]?(?:512|768|1024))?\b',
    'ML-DSA':r'\bML[- ]?DSA(?:[- ]?(?:44|65|87))?\b',
    'SLH-DSA':r'\bSLH[- ]?DSA\b',
    'HYBRID_GROUP':r'\b(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)\b',
    'LEGACY_CANDIDATE':r'\b(?:Kyber|Dilithium|SPHINCS\+|X25519Kyber768Draft00)(?!\w)',
    'PQC_GENERIC':r'\b(?:post[- ]quantum|post[- ]cu[aá]ntic[ao]s?|p[oó]s[- ]qu[aâ]ntic[ao]s?|quantum[- ]safe|PQC)\b',
}
CONTEXT=re.compile(r'\b(?:pilot|piloto|test|trial|plan\w*|future|futur\w*|deploy\w*|implement\w*|migration|migraci[oó]n|not|no|never|sin|support\w*|provider|proveedor)\b',re.I)

def strict_json(raw):
    def pairs(items):
        d={}
        for k,v in items:
            if k in d: raise ValueError('Clave JSON duplicada')
            d[k]=v
        return d
    def bad(x): raise ValueError('Número JSON no finito')
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=bad)

def read_local(folder,name):
    if not isinstance(name,str) or not name or len(name)>300: raise ValueError('Ruta local inválida')
    rel=Path(name)
    if rel.is_absolute() or '..' in rel.parts: raise ValueError('Solo archivos relativos dentro del lote')
    p=folder/rel
    if not p.resolve().is_relative_to(folder.resolve()) or not p.is_file(): raise ValueError('Archivo fuera del lote o inexistente')
    return collect.read_file(p)

def mentions(raw):
    text=raw.decode('utf-8-sig')
    if not text.strip() or '\x00' in text: raise ValueError('Texto UTF-8 requerido')
    hits=[]; truncated=False
    for kind,pattern in PATTERNS.items():
        for m in re.finditer(pattern,text,re.I):
            if len(hits)>=MAX_HITS:
                truncated=True;break
            lo=max(0,m.start()-160);hi=min(len(text),m.end()+160)
            excerpt=text[lo:hi]
            hits.append({'kind':kind,'literal':m.group(),'start':m.start(),'end':m.end(),'excerpt_start':lo,'excerpt':excerpt,'context_terms':sorted(set(x.group().lower() for x in CONTEXT.finditer(excerpt)))})
    return {'hits':sorted(hits,key=lambda h:(h['start'],h['kind'])),'truncated':truncated,'status':'DOCUMENT_MENTIONS_ONLY' if hits else 'NO_RULE_MATCH','limitation':'Menciones textuales, no evidencia de adopción. Sin inferencia de identidad, negación, intención ni despliegue.'}

def analyze_item(db,policy,item,raw):
    if not isinstance(item,dict) or set(item)-{'institution_id','kind','file','source_ref','observed_on'}: raise ValueError('Campos de entrada inválidos')
    if item['kind'] not in KINDS: raise ValueError('Tipo no permitido; solo artefactos locales')
    inst=collect.get_inst(db,item['institution_id']); kind=item['kind']; source='document_file' if kind=='document_text' else kind
    p=collect.permit(policy,source,inst['country'])
    ref=item.get('source_ref',''); obs=item.get('observed_on','')
    if kind in ('ct_file','document_text'):
        collect.check_ref(ref,p);collect.observed(obs)
    elif ref or obs: raise ValueError('TLS contiene referencias y fechas por observación')
    if kind=='document_text': result=mentions(raw)
    else:
        if kind=='tls_dataset': strict_json(raw)
        rows=collect.tls_rows(inst,p,raw) if kind=='tls_dataset' else collect.cert_rows(inst,p,raw,ref,obs)
        result={'status':'CANDIDATES_PENDING_REVIEW' if rows else 'NO_RECOGNIZED_EVIDENCE','candidates':rows,'limitation':'Fuente externa declarada; no verificación de sesión propia, atribución ni aprobación automática.'}
    return {'institution_id':inst['id'],'domain':inst['domain'],'country':inst['country'],'kind':kind,'source_ref':ref,'observed_on':obs,'artifact_sha256':collect.hash_bytes(raw),'policy_sha256':core.digest(policy),**result}

def analyze_batch(root,manifest):
    root=Path(root);manifest=Path(manifest); folder=manifest.resolve().parent
    raw=collect.read_file(manifest); obj=strict_json(raw)
    if not isinstance(obj,dict) or set(obj)!={'schema','items'} or type(obj['schema']) is not int or obj['schema']!=1 or not isinstance(obj['items'],list) or not 1<=len(obj['items'])<=MAX_ITEMS: raise ValueError('Lote v1 con 1..200 artefactos requerido')
    policy=collect.load_policy(root); dbpath=root/'research.sqlite3'
    if not dbpath.is_file(): raise ValueError('Importar primero el CSV en RESEARCH')
    results=[];seen=set();total=0
    with closing(sqlite3.connect(dbpath.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.row_factory=sqlite3.Row; monitor.check_research(db)
        for i,item in enumerate(obj['items'],1):
            try:
                if not isinstance(item,dict) or item.get('kind') not in KINDS: raise ValueError('Tipo no permitido')
                data=read_local(folder,item['file']); total+=len(data)
                if total>MAX_BATCH: raise OverflowError('Lote supera 32 MB')
                ident=core.digest([item.get('institution_id'),item['kind'],item.get('source_ref',''),item.get('observed_on',''),collect.hash_bytes(data),core.digest(policy),RULESET])
                if ident in seen: results.append({'item':i,'status':'DUPLICATE_IN_BATCH','fingerprint':ident}); continue
                result=analyze_item(db,policy,item,data);seen.add(ident);results.append({'item':i,'fingerprint':ident,**result})
            except (ValueError,TypeError,KeyError,AttributeError,OSError) as exc:
                results.append({'item':i,'status':'REJECTED','error_type':type(exc).__name__,'reason':str(exc)[:300]})
    counts={}
    for r in results: counts[r['status']]=counts.get(r['status'],0)+1
    body={'schema':1,'ruleset':RULESET,'manifest_sha256':collect.hash_bytes(raw),'policy_sha256':core.digest(policy),'counts':counts,'results':results,'network_calls':0,'llm_calls':0,'status':'PRIVATE_DRAFT_NOT_APPROVED'}
    return {**body,'report_sha256':core.digest(body)}

def write_report(path,obj):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w',encoding='utf-8') as f: json.dump(obj,f,ensure_ascii=False,indent=2,allow_nan=False)

def status(root):
    policy=collect.load_policy(root)
    return {'ruleset':RULESET,'network':'OFFLINE_ONLY','ai_opt_in':os.environ.get('QMONITOR_ENABLE_AI')=='1','research_db_present':(Path(root)/'research.sqlite3').is_file(),'configured_local_sources':{k:policy['sources'].get(k,{}).get('enabled') is True for k in ('tls_dataset','ct_file','document_file')},'note':'Fuente habilitada no equivale a aprobación vigente. Se valida por país y artefacto.'}

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True);sub.add_parser('status');a=sub.add_parser('analyze');a.add_argument('--manifest',required=True);a.add_argument('--out',required=True);args=p.parse_args();root=Path(os.environ.get('QMONITOR_INSTANCE',ROOT/'instance'))
    try:
        if args.cmd=='status': print(json.dumps(status(root),ensure_ascii=False,indent=2));return
        report=analyze_batch(root,args.manifest);write_report(args.out,report);print(json.dumps({'counts':report['counts'],'report_sha256':report['report_sha256'],'llm_calls':0,'network_calls':0},ensure_ascii=False,indent=2))
        if report['counts'].get('REJECTED'): p.exit(2,'Lote con elementos rechazados; consultar informe privado.\n')
    except (ValueError,TypeError,KeyError,OSError,OverflowError,sqlite3.Error) as exc: p.exit(1,'Operación rechazada: '+str(exc)+'\n')
if __name__=='__main__':main()
