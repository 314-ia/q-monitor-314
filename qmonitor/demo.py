import csv,io,random
from datetime import date,timedelta
from .core import *
def csv_bytes(fields, rows):
    f=io.StringIO(); w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(rows); return f.getvalue().encode()
# The simulated registry keeps the seven sectors it was built with, so its figures stay the documented ones.
DEMO_SECTORS = ('BANKING','FINTECH','HEALTH','ENERGY','OIL_GAS','GOV','TELECOM')
def seed(db):
    if db.execute('SELECT 1 FROM institutions LIMIT 1').fetchone(): return
    rng=random.Random(314); reg=[]; ev=[]
    for ci,c in enumerate(COUNTRIES):
        for si,s in enumerate(DEMO_SECTORS):
            for i in range(12):
                k=f'DEMO-{c}-{s}-{i+1:02}'; reg.append(dict(zip(REG_FIELDS,[k,f'Entidad simulada {c} {SECTORS[s]} {i+1}',c,s,'PUBLIC' if s=='GOV' else rng.choice(['PUBLIC','PRIVATE','MIXED']),k.lower().replace('_','-')+'.example','', 'true',''])))
                p=rng.random(); alg='X25519MLKEM768'; claim='NEGOTIATED'; attr='THIRD_PARTY'; f='KEY_ESTABLISHMENT'; src='ACADEMIC_DATASET'
                if p < .06: attr='INSTITUTIONAL'
                elif p < .40+ci*.025: pass
                elif p < .47+ci*.025: attr='UNKNOWN'
                elif p < .77: claim='NOT_OBSERVED'; alg='NONE'; attr='UNKNOWN'
                elif p < .87: claim='SUPPORTED'; attr='UNKNOWN'
                elif p < .93: claim='DEPLOYMENT_REPORTED'; src='OFFICIAL_DOCUMENT'; attr='INSTITUTIONAL'
                else: continue
                ev.append(dict(zip(EV_FIELDS,[k,'WEB-DEMO',f,alg,claim,attr,(utc_day()-timedelta(days=rng.randrange(1,25))).isoformat(),src,'SYNTHETIC://demo','Evidencia ficticia; no representa ninguna institución real.','DEMO ONLY','Servicio web ficticio'])))
    import_registry(db,csv_bytes(REG_FIELDS,reg)); import_evidence(db,csv_bytes(EV_FIELDS,ev))
    for e in db.execute('SELECT id FROM evidence').fetchall(): review(db,e['id'],'APPROVED','demo','Simulación explícita')
    snapshot(db)
