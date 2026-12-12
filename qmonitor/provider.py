"""Import provider attribution evidence offline. Never infers from missing CDN indicators."""
import argparse,json,os,re
from pathlib import Path
from . import core,collect,science

def ingest(db,root,k,raw):
    inst=collect.get_inst(db,k); policy=collect.load_policy(root); p=collect.permit(policy,'provider_file',inst['country']); ph=core.digest(policy)
    data=json.loads(raw)
    if data.get('schema')!=1 or not isinstance(data.get('assertions'),list) or len(data['assertions'])>1000:raise ValueError('Formato de atribución inválido')
    science.init(db); n=0
    with db:
        for item in data['assertions']:
            ed=item['evidence_digest']; e=db.execute('SELECT * FROM evidence WHERE digest=? AND institution_id=?',(ed,k)).fetchone()
            if not e or e['claim']!='NEGOTIATED' or core.ALGORITHMS.get(e['algorithm']) not in science.PQC:raise ValueError('Se requiere evidencia técnica PQC negociada de la institución')
            if e['attribution']=='INSTITUTIONAL':raise ValueError('Atribución institucional contradictoria: revisar primero la evidencia original')
            if item.get('service')!=e['service'] or item.get('function')!=e['function'] or item.get('observed_on')!=e['observed_on']:raise ValueError('Atribución debe corresponder al mismo servicio, función y fecha original')
            provider=item['provider_id']; excerpt=item['excerpt']; ref=collect.check_ref(item['source_ref'],p)
            if not isinstance(provider,str) or not re.fullmatch('[a-z0-9][a-z0-9_-]{0,79}',provider) or not isinstance(excerpt,str) or not 1<=len(excerpt.strip())<=2000:raise ValueError('ID canónico y evidencia explícita requeridos')
            record={'evidence_digest':ed,'provider_id':provider,'source_ref':ref,'excerpt':excerpt,'license_ref':p['license_ref'],'observed_on':e['observed_on'],'policy_digest':ph}; d=core.digest(record)
            n+=db.execute('INSERT OR IGNORE INTO provider_assertions(evidence_digest,provider_id,source_ref,excerpt,license_ref,observed_on,policy_digest,digest,imported_at) VALUES(?,?,?,?,?,?,?,?,?)',(*record.values(),d,core.utc())).rowcount
    return n

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('institution');a.add_argument('--file',required=True);v=a.parse_args();root=Path(os.environ.get('QMONITOR_INSTANCE',collect.ROOT/'instance'))
    try:
        with core.managed_connect(root/'research.sqlite3') as db:
            core.init(db);print(json.dumps({'pending_review':ingest(db,root,v.institution,collect.read_file(v.file))}))
    except Exception as e:a.exit(1,f'Importación rechazada: {e}\n')
if __name__=='__main__':main()
