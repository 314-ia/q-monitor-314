"""Private, reviewed global first-pass orchestration of the existing TLS pilot.
No independent collector, quota, scheduler, automatic retry or publication.
"""
import argparse
import json
import os
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from . import attestation as a, campaign, public_tls_pilot as pilot
from . import sector_certificates as sc

ENGINE = 'NATIVE-CAMPAIGN-1.0'
ORDER = ('FINTECH','BANKING','HEALTH','ENERGY','OIL_GAS','TELECOM','GOV','TECH')
GLOBAL_SECTORS = pilot.GLOBAL_CAMPAIGN_SECTORS
MAX_SCOPE = 2_000_000
# A site already contacted is never retried. It may be observed again only as a renewal: its last
# session is at least this many days old (reviewed with the scope), and at most once per scope.
RENEWAL_DAYS = (7, 30)
RENEWABLE = ('VERIFIED_CERTIFICATE','PREVIOUS_ATTEMPT_REVIEW_REQUIRED')


def scope_item(i):
    if len(i['countries'])==1:
        return {'hostname':i['hostname'],'country':i['countries'][0],'port':443,'institution_ids':i['institution_ids']}
    return {'hostname':i['hostname'],'country':'MULTI','countries':i['countries'],'port':443,'institution_ids':i['institution_ids']}

def global_root(instance, sector):
    if sector not in GLOBAL_SECTORS: raise ValueError('Sector global no habilitado')
    return instance/(sector.lower()+'-global')



def now():
    return datetime.now(timezone.utc)


def inventory(cat, state, sector):
    return sc.coverage(cat,state,sector)


def make_scope(cat, state, sector, countries=(), exclude=(), at=None, global_first_pass=False, renewal_after_days=None):
    at = at or now()
    view = inventory(cat,state,sector)
    countries = sorted(set(countries) or set(view['countries']))
    if not set(countries) <= set(view['countries']):
        raise ValueError('País fuera del sector')
    exclude = sorted(set(exclude))
    if not set(exclude) <= {i['hostname'] for i in view['items']}:
        raise ValueError('Exclusión fuera del sector')
    if state['stopped'] or state['rejected']:
        raise ValueError('Piloto suspendido o historial rechazado')
    if global_first_pass and (sector not in GLOBAL_SECTORS or set(countries) != set(view['countries'])):
        raise ValueError('Primera campaña global: sector habilitado y todos sus países')
    if renewal_after_days is not None and (not global_first_pass or type(renewal_after_days) is not int or not RENEWAL_DAYS[0]<=renewal_after_days<=RENEWAL_DAYS[1]):
        raise ValueError('Renovación: solo en campaña global revisada, con una antigüedad mínima de 7 a 30 días')
    items=[]; renewals={}
    recorded={r['hostname'] for r in state['rows']}; last=state.get('last_attempt',{})
    for i in view['items']:
        if i['hostname'] in exclude: continue
        if i['hostname'] in state['reserved'] or i['hostname'] in recorded:
            # Named with the session it replaces, so the review covers exactly which contacts repeat.
            h=i['hostname']
            if (renewal_after_days is None or i['status'] not in RENEWABLE or h in state['excluded'] or h not in last
                    or pilot.utc(last[h])>at-timedelta(days=renewal_after_days)): continue
            renewals[h]=last[h]; items.append(scope_item(i))
            continue
        if i['status']=='PENDING_FIRST_PASS' and i['countries'][0] in countries:
            items.append({'hostname':i['hostname'],'country':i['countries'][0],'port':443,'institution_ids':i['institution_ids']})
        elif global_first_pass and i['status']=='CROSS_COUNTRY_REVIEW_REQUIRED':
            items.append({'hostname':i['hostname'],'country':'MULTI','countries':i['countries'],'port':443,'institution_ids':i['institution_ids']})
    return {**({'global_first_pass':True} if global_first_pass else {}),
            **({'renewal_after_days':renewal_after_days,'renewals':renewals} if renewal_after_days is not None else {}),
            'engine':ENGINE,'catalogue_sha256':cat['source_sha256'],'sector':sector,
            'countries':countries,'excluded':exclude,'items':items,
            'created_at':at.isoformat(),'expires_at':(at+timedelta(hours=24)).isoformat(),
            'network_execution_enabled':False,'publication_enabled':False,
            'limitations':['SCOPE_IS_NOT_AUTHORIZATION','PILOT_QUOTA_UNCHANGED','COUNTRY_IS_CATALOGUE_LABEL']}


def register(cat,state,scope,expected,reviewer,reference,basis,confirmed,at,confirmed_multinational=False):
    if not confirmed or a.sha(a.canonical(scope)) != expected:
        raise ValueError('Confirmación y hash del alcance revisado requeridos')
    start=pilot.utc(scope['created_at'])
    if not start <= at < pilot.utc(scope['expires_at']):
        raise ValueError('Alcance vencido o futuro')
    # Recompute from actual catalogue and current signed history. If anything
    # changed after review, require a new review rather than expanding scope.
    if scope != make_scope(cat,state,scope['sector'],scope['countries'],scope['excluded'],start,scope.get('global_first_pass',False),scope.get('renewal_after_days')) or not scope['items']:
        raise ValueError('Alcance alterado, vacío o desactualizado')
    if scope.get('global_first_pass') is True and any(i['country']=='MULTI' for i in scope['items']) and not confirmed_multinational:
        raise ValueError('Revisión expresa de todas las asociaciones multinacionales requerida')
    reviewer,reference,basis=map(pilot.text,(reviewer,reference,basis))
    return {**({'multinational_review_declared':bool(confirmed_multinational)} if scope.get('global_first_pass') is True else {}),'engine':ENGINE,'scope':scope,'scope_sha256':expected,
            'reviewer':reviewer,'reference':reference,'basis':basis,
            'reviewed_at':at.isoformat(),'expires_at':(at+timedelta(days=30)).isoformat(),
            'review_status':'OPERATOR_REVIEW_DECLARED_NOT_LEGAL_CERTIFICATION',
            'publication_enabled':False}


def choose(cat,state,policy,limit,at,daily_cap=pilot.MAX_BATCH):
    if type(limit) is not int or not 1<=limit<=pilot.MAX_BATCH:
        raise ValueError('Límite original del piloto: 1–5')
    if state['stopped'] or state['rejected']:
        raise ValueError('Piloto suspendido o historial rechazado')
    scope=policy['scope']
    if (policy['engine']!=ENGINE or scope['catalogue_sha256']!=cat['source_sha256'] or
        policy['scope_sha256']!=a.sha(a.canonical(scope)) or
        not pilot.utc(policy['reviewed_at'])<=at or
        at+timedelta(minutes=10)>=pilot.utc(policy['expires_at'])):
        raise ValueError('Política vencida, inválida o catálogo distinto')
    view=inventory(cat,state,scope['sector'])
    slots=min(limit,max(0,daily_cap-len(state['recent'])))
    if not slots:
        return None,'PILOT_QUOTA_EXHAUSTED'
    approved={i['hostname']:i for i in scope['items']}
    eligible=[]
    attempted=state['reserved']|{r['hostname'] for r in state['rows']}
    renewals=scope.get('renewals') or {}; last=state.get('last_attempt',{})
    for i in view['items']:
        if i['hostname'] not in approved: continue
        if i['hostname'] in attempted:
            # Reviewed renewal, once: only while the session named in the scope is still the last one.
            h=i['hostname']
            if h not in renewals or last.get(h)!=renewals[h] or h in state['excluded'] or i['status'] not in RENEWABLE: continue
            expected=scope_item(i)
        elif i['status']=='PENDING_FIRST_PASS':
            expected={'hostname':i['hostname'],'country':i['countries'][0],'port':443,'institution_ids':i['institution_ids']}
        elif scope.get('global_first_pass') is True and i['status']=='CROSS_COUNTRY_REVIEW_REQUIRED':
            expected={'hostname':i['hostname'],'country':'MULTI','countries':i['countries'],'port':443,'institution_ids':i['institution_ids']}
        else: continue
        if expected != approved[i['hostname']]:
            raise ValueError('Asociación de dominio fuera del alcance revisado')
        eligible.append(expected)
    if not eligible:
        return None,'NO_REVIEWED_FIRST_PASS_PENDING'
    # Prefer countries with fewer observations relative to catalogue size;
    # deterministic tie break. One country per existing pilot plan.
    countries={i['country'] for i in eligible}
    country=min(countries,key=lambda c:(1.0 if c=='MULTI' else view['countries'][c]['verified_certificate_domains']/view['countries'][c]['domains'],c))
    allowed={i['hostname'] for i in eligible if i['country']==country}
    excluded=sorted(({i['hostname'] for i in view['items']}-allowed)|state['excluded']|(state['reserved']-allowed)|set(state['recent']))
    plan=pilot.prepare(cat,country,scope['sector'],slots,excluded,at)
    if not {i['hostname'] for i in plan['items']} <= allowed:
        raise ValueError('Plan fuera del alcance revisado')
    return plan,'READY'


def status(cat,state,sector):
    v=inventory(cat,state,sector)
    return {'engine':ENGINE,'sector_order':list(ORDER),'sector':sector,
            'catalogue_sha256':cat['source_sha256'],'unique_domains':v['unique_domains'],
            'signed_tls_domains':v['verified_certificate_domains'],
            'pending_first_pass':v['states'].get('PENDING_FIRST_PASS',0),
            'states':v['states'],'countries':v['countries'],
            'remaining_24h_slots':v['remaining_24h_slots'],'max_domains_24h':pilot.MAX_BATCH,
            'stopped':v['stopped'],'rejected_records_or_batches':state['rejected'],
            'network_calls':0,'llm_calls':0,'publication_enabled':False,
            'limitations':['PILOT_POLICY_UNCHANGED','NO_ORIGIN_OR_INSTITUTIONAL_DEPLOYMENT_INFERENCE','NO_POPULATION_INFERENCE']}


def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='cmd',required=True)
    for name in ('status','scope','policy-register','run-next'):
        q=sub.add_parser(name); q.add_argument('--csv',default='examples/institutions.csv')
        q.add_argument('--sector',choices=ORDER,default='FINTECH')
        if name=='scope':
            q.add_argument('--country',action='append',default=[]);q.add_argument('--exclude',action='append',default=[]);q.add_argument('--out',required=True);q.add_argument('--global-first-pass',action='store_true');q.add_argument('--renewal-after-days',type=int)
        if name=='policy-register':
            for arg in ('scope','expect-scope-sha256','reviewer','reference','basis'):q.add_argument('--'+arg,required=True)
            q.add_argument('--confirm-reviewed-scope',action='store_true');q.add_argument('--confirm-reviewed-multinational',action='store_true')
        if name=='run-next':
            q.add_argument('--policy',required=True);q.add_argument('--limit',type=int,default=5);q.add_argument('--frequency-policy')
    args=p.parse_args()
    try:
        if os.environ.get('QMONITOR_MODE','research')!='research':raise ValueError('Solo modo research')
        instance=a.private_dir(Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance')),False)
        cat=campaign.catalogue(a.read_limited(args.csv,campaign.MAX_CSV))
        with a.locked(instance/'native-campaign') as root:
            at=now();state=sc.snapshot(instance,at)
            if args.cmd=='status': result=status(cat,state,args.sector)
            elif args.cmd=='scope':
                scope=make_scope(cat,state,args.sector,args.country,args.exclude,at,args.global_first_pass,args.renewal_after_days)
                raw=a.canonical(scope);a.write_atomic(Path(args.out),raw)
                result={'scope_sha256':a.sha(raw),'items':len(scope['items']),'countries':dict(Counter(i['country'] for i in scope['items'])),'output':args.out,'network_calls':0,'network_execution_enabled':False}
                if scope.get('global_first_pass') is True: result.update(catalogue_countries=len(scope['countries']),multinational_domains=sum(i['country']=='MULTI' for i in scope['items']))
                if 'renewals' in scope: result.update(renewal_after_days=scope['renewal_after_days'],renewals=len(scope['renewals']),first_pass=len(scope['items'])-len(scope['renewals']))
            elif args.cmd=='policy-register':
                scope=a.parse(a.private_read(Path(args.scope),MAX_SCOPE))
                if scope['sector']!=args.sector:raise ValueError('Sector no coincide')
                policy=register(cat,state,scope,args.expect_scope_sha256,args.reviewer,args.reference,args.basis,args.confirm_reviewed_scope,at,args.confirm_reviewed_multinational)
                raw=a.canonical(policy);digest=a.sha(raw);a.write_atomic(a.private_dir(root/'policies')/(digest+'.json'),raw)
                result={'policy_sha256':digest,'scope_sha256':policy['scope_sha256'],'expires_at':policy['expires_at'],'items':len(scope['items']),'network_calls':0}
            else:
                if not a.HEX.fullmatch(args.policy):raise ValueError('Hash de política inválido')
                if (root/'STOP').exists() or (root/'revoked'/args.policy).exists():raise ValueError('Campaña suspendida o política revocada')
                raw=a.private_read(a.private_dir(root/'policies',False)/(args.policy+'.json'),MAX_SCOPE)
                if a.sha(raw)!=args.policy:raise ValueError('Política alterada')
                policy=a.parse(raw)
                if policy['scope']['sector']!=args.sector:raise ValueError('Sector no coincide')
                daily_cap=pilot.MAX_BATCH
                if policy['scope'].get('global_first_pass') and not args.frequency_policy: raise ValueError('Campaña global requiere política de frecuencia explícita')
                if args.frequency_policy:
                    from . import sustainable_policy as sp
                    daily_cap=sp.authorize(instance,cat,args.frequency_policy,args.policy,at)
                plan,reason=choose(cat,state,policy,args.limit,at,daily_cap)
                if plan is None:result={'state':reason,'network_calls':0,'publication_enabled':False}
                else:
                    # The original pilot owns quota reservations, STOP, exclusions,
                    # endpoint checks, signature, DER storage and execution lock.
                    kwargs={} if not args.frequency_policy else {'frequency_policy':args.frequency_policy}
                    result=pilot.run(instance,cat,plan,a.sha(a.canonical(plan)),policy['reviewer'],
                                     'native-policy:'+args.policy,policy['basis'],True,**kwargs)
                    result.update(policy_sha256=args.policy,state='PILOT_BATCH_RETURNED')
        print(json.dumps(result,indent=2,ensure_ascii=False))
    except (ValueError,OSError,KeyError,TypeError,RuntimeError,OverflowError) as exc:p.exit(1,f'Operación rechazada: {exc}\n')

if __name__=='__main__':main()
