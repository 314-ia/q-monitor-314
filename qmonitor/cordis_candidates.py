"""Private, offline CORDIS participant shortlist. Never imports, approves or measures."""
import argparse
import hashlib
import json
import re
import unicodedata
from . import core, deterministic, document_acquisition as doc, collect

SCHEMA='qmonitor-cordis-candidates-v1'
SUFFIXES=(('SOCIEDAD','ANONIMA'),('S','A'),('S','L','U'),('S','L'),('SA',),('SLU',),('SL',),('AE',),('AG',),('GMBH',),('SPA',),('SRL',))

def tokens(name):
    if not isinstance(name,str) or not name.strip() or len(name)>500: raise ValueError('Nombre inválido')
    return tuple(re.findall(r'[^\W_]+',unicodedata.normalize('NFC',name).casefold().upper()))

def stem(name):
    t=tokens(name)
    for suffix in SUFFIXES:
        if len(t)>len(suffix) and t[-len(suffix):]==suffix:return t[:-len(suffix)]
    return t

def analyse(raw,csv_raw,project_id,expected_sha):
    sha=hashlib.sha256(raw).hexdigest()
    if sha!=expected_sha:raise ValueError('SHA-256 CORDIS no coincide')
    d=deterministic.strict_json(raw)
    if not isinstance(d,dict) or str(d.get('id'))!=project_id or not re.fullmatch(r'[0-9]{1,20}',project_id):raise ValueError('ID de proyecto incorrecto')
    associations=d['relations']['associations']
    if not isinstance(associations,list) or len(associations)>10000:raise ValueError('Participantes inválidos')
    with core.managed_connect(':memory:') as db:
        core.init(db);core.import_registry(db,csv_raw)
        registry=[dict(r) for r in db.execute('SELECT id,name,country,sector,domain FROM institutions WHERE enabled=1 ORDER BY id')]
    index={}
    for r in registry:index.setdefault((r['country'],stem(r['name'])),[]).append(r)
    participants=[]
    for a in associations:
        if a.get('contenttype')!='organization':continue
        name=a['legalName'];country=a['address']['country'];role=a['attributes']['type']
        if not isinstance(country,str) or not re.fullmatch('[A-Z]{2}',country) or not isinstance(role,str) or not role:raise ValueError('País o rol inválido')
        mapped={'EL':'GR'}.get(country,country)
        matches=index.get((mapped,stem(name)),[])
        participants.append({'legal_name':name,'source_country':country,'catalogue_country':mapped,'role':role,
          'candidates':[{**r,'name_match':'NORMALIZED_EXACT' if tokens(r['name'])==tokens(name) else 'LEGAL_SUFFIX_VARIANT'} for r in matches],
          'state':'IDENTITY_REVIEW_REQUIRED' if len(matches)==1 else 'AMBIGUOUS_IDENTITY' if matches else 'NO_NAME_MATCH',
          'proposed_claim':'RESEARCH_PARTICIPATION','approved':False})
    return {'schema':SCHEMA,'source_ref':f'https://cordis.europa.eu/project/id/{project_id}?format=json','artifact_sha256':sha,'catalogue_sha256':hashlib.sha256(csv_raw).hexdigest(),'project':{k:d.get(k) for k in ('id','acronym','title','startDate','endDate','status','lastUpdateDate')},'participants':participants,'publication_eligible':False,'network_calls':0,'llm_calls':0,'limitations':['NAME_MATCH_NOT_IDENTITY_PROOF','PROJECT_SCOPE_REQUIRES_HUMAN_REVIEW','NO_GROUP_PROPAGATION','NO_ADOPTION_OR_TLS_INFERENCE','NO_AUTOMATIC_IMPORT']}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--file',required=True);p.add_argument('--catalogue',default='examples/institutions.csv');p.add_argument('--project-id',required=True);p.add_argument('--expect-sha256',required=True);v=p.parse_args()
    try:print(json.dumps(analyse(doc.bounded(v.file,collect.MAX_FILE),doc.bounded(v.catalogue,4_000_000),v.project_id,v.expect_sha256),ensure_ascii=False,indent=2))
    except (ValueError,TypeError,KeyError,AttributeError,OSError,RecursionError) as e:p.exit(1,'Operación rechazada: '+str(e)+'\n')
if __name__=='__main__':main()
