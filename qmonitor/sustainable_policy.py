"""Private, separately reviewed frequency policy for the native first-pass campaign.
No network operations in this module; no independent quota or automatic renewal.
"""
import argparse
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from . import attestation as a, campaign, native_campaign as native
from . import public_tls_pilot as pilot, sector_certificates as sc

ENGINE = 'SUSTAINABLE-POLICY-1.0'
RULE_V5='INDEPENDENT_ENDPOINT_V5'
# V6 = V5, except that a public name whose DNS answer is a non-admissible address ends as that site's own result.
RULE_V6='INDEPENDENT_ENDPOINT_V6'
INDEPENDENT_RULES=(RULE_V5,RULE_V6)
# Engineering ceiling, NOT an authorization or an asserted provider limit.
MAX_DAILY = 20
def global_catalogue_ceiling(cat, sector='FINTECH'):
    # Shared rolling quota of sessions in 24 hours: the number of domains of the whole global catalogue, the same for
    # every sector. Each domain is contacted at most once in 24 hours, so a higher figure would allow nothing more; the
    # pace comes from the renewal plan and the pause between sessions, not from this ceiling.
    # Until 2026-12-12 the ceiling was cumulative in the rollout order (FINTECH alone, then FINTECH+BANKING...): the first
    # sector of every night could not use more sessions than it had domains, which left no room to renew measurements.
    # Raised in place at the operator's request.
    # A ceiling is not approval; each sector still requires a separate reviewed policy.
    if sector not in native.GLOBAL_SECTORS: raise ValueError('Sector global no habilitado')
    return len({r['domain'] for r in cat['enabled'] if r['sector'] in native.GLOBAL_SECTORS})


def load_native(instance, cat, digest, at):
    if not isinstance(digest,str) or not a.HEX.fullmatch(digest):
        raise ValueError('Hash de política nativa inválido')
    root=a.private_dir(instance/'native-campaign',False)
    if (root/'STOP').exists() or (root/'revoked'/digest).exists():
        raise ValueError('Campaña nativa suspendida o revocada')
    raw=a.private_read(a.private_dir(root/'policies',False)/(digest+'.json'),native.MAX_SCOPE)
    if a.sha(raw)!=digest: raise ValueError('Política nativa alterada')
    p=a.parse(raw); scope=p['scope']
    if (p['engine']!=native.ENGINE or scope['catalogue_sha256']!=cat['source_sha256'] or
        p['scope_sha256']!=a.sha(a.canonical(scope)) or
        not pilot.utc(p['reviewed_at'])<=at<pilot.utc(p['expires_at'])):
        raise ValueError('Política nativa inválida, vencida o catálogo cambiado')
    if scope.get('global_first_pass') is True and any(i['country']=='MULTI' for i in scope['items']) and p.get('multinational_review_declared') is not True:
        raise ValueError('Revisión multinacional no registrada')
    return p


def renewals(instance,cat,native_hash,at):
    """Sites the reviewed scope allows to observe again, each with the last session it replaces."""
    scope=load_native(instance,cat,native_hash,at)['scope']
    if 'renewals' not in scope and 'renewal_after_days' not in scope: return {}
    found=scope.get('renewals'); days=scope.get('renewal_after_days')
    if (scope.get('global_first_pass') is not True or type(days) is not int or not native.RENEWAL_DAYS[0]<=days<=native.RENEWAL_DAYS[1]
            or not isinstance(found,dict) or not set(found)<={i['hostname'] for i in scope['items']}
            or any(not isinstance(v,str) or pilot.utc(v)>pilot.utc(scope['created_at'])-timedelta(days=days) for v in found.values())):
        raise ValueError('Renovaciones inválidas en el alcance revisado')
    return found


def proposal(instance,cat,native_hash,cap,at,diagnostic_aware=False):
    p=load_native(instance,cat,native_hash,at)
    global_mode=p['scope'].get('global_first_pass') is True and p['scope']['sector'] in native.GLOBAL_SECTORS
    ceiling=global_catalogue_ceiling(cat,p['scope']['sector']) if global_mode else MAX_DAILY
    if type(cap) is not int or not pilot.MAX_BATCH<=cap<=ceiling:
        raise ValueError(f'Frecuencia propuesta fuera del rango 5–{ceiling}')
    if diagnostic_aware is not False and (not (diagnostic_aware is True or diagnostic_aware in ('DIAGNOSTIC_AWARE_V2','DIAGNOSTIC_AWARE_V3','DIAGNOSTIC_AWARE_V4',*INDEPENDENT_RULES)) or not global_mode):
        raise ValueError('Regla diagnóstica solo para primera pasada global revisada')
    return {**({'indeterminate_rule':diagnostic_aware if diagnostic_aware in ('DIAGNOSTIC_AWARE_V2','DIAGNOSTIC_AWARE_V3','DIAGNOSTIC_AWARE_V4',*INDEPENDENT_RULES) else 'DIAGNOSTIC_AWARE_V1'} if diagnostic_aware else {}),**({'global_first_pass':True,'max_run_hours':24,'inter_batch_seconds':3,'stop_after_consecutive_indeterminate':None if diagnostic_aware in INDEPENDENT_RULES else 3,**({'own_health_control_on_all_indeterminate_batch':True,'own_health_control_host':'i-314.com'} if diagnostic_aware in INDEPENDENT_RULES else {}),**({'own_health_control_on_non_admissible_address':True} if diagnostic_aware==RULE_V6 else {}),'no_retry':True} if global_mode else {}),'engine':ENGINE,'native_policy_sha256':native_hash,
            'scope_sha256':p['scope_sha256'],'sector':p['scope']['sector'],
            'catalogue_sha256':cat['source_sha256'],'max_domains_24h':cap,
            'max_batch':pilot.MAX_BATCH,'max_sessions_per_domain_24h':1,
            'minimum_interval_between_batch_domains_seconds':3,'concurrency':1,
            'profile':pilot.PROFILE,'created_at':at.isoformat(),
            'expires_at':min(at+timedelta(hours=24),pilot.utc(p['expires_at'])).isoformat(),
            'network_execution_enabled':False,'publication_enabled':False}


def register(instance,cat,prop,expected,reviewer,reference,basis,confirmed,at):
    if not confirmed or a.sha(a.canonical(prop))!=expected:
        raise ValueError('Hash y revisión expresa de frecuencia requeridos')
    start=pilot.utc(prop['created_at'])
    if not start<=at<pilot.utc(prop['expires_at']): raise ValueError('Propuesta vencida o futura')
    p=load_native(instance,cat,prop['native_policy_sha256'],at)
    if prop!=proposal(instance,cat,prop['native_policy_sha256'],prop['max_domains_24h'],start,True if prop.get('indeterminate_rule')=='DIAGNOSTIC_AWARE_V1' else prop.get('indeterminate_rule',False)):
        raise ValueError('Propuesta alterada')
    reviewer,reference,basis=map(pilot.text,(reviewer,reference,basis))
    if reference==p['reference'] or basis==p['basis']:
        raise ValueError('Revisión de frecuencia separada de la revisión anterior requerida')
    result={'engine':ENGINE,'proposal':prop,'proposal_sha256':expected,
            'reviewer':reviewer,'reference':reference,'basis':basis,
            'reviewed_at':at.isoformat(),'expires_at':min(at+timedelta(days=30),pilot.utc(p['expires_at'])).isoformat(),
            'review_status':'OPERATOR_FREQUENCY_REVIEW_DECLARED_NOT_LEGAL_CERTIFICATION',
            'publication_enabled':False}
    raw=a.canonical(result);digest=a.sha(raw)
    root=a.private_dir(instance/'sustainable-policy')
    if (root/'STOP').exists(): raise ValueError('Política de frecuencia suspendida')
    a.write_atomic(a.private_dir(root/'policies')/(digest+'.json'),raw)
    return {'frequency_policy_sha256':digest,'max_domains_24h':prop['max_domains_24h'],
            'expires_at':result['expires_at'],'network_calls':0,'publication_enabled':False}


def authorize(instance,cat,digest,native_hash,at,plan=None):
    """Read-only validation; pilot calls under its global reservation lock."""
    if not isinstance(digest,str) or not a.HEX.fullmatch(digest): raise ValueError('Hash de frecuencia inválido')
    root=a.private_dir(instance/'sustainable-policy',False)
    if (root/'STOP').exists() or (root/'revoked'/digest).exists(): raise ValueError('Frecuencia suspendida o revocada')
    raw=a.private_read(a.private_dir(root/'policies',False)/(digest+'.json'),native.MAX_SCOPE)
    if a.sha(raw)!=digest: raise ValueError('Política de frecuencia alterada')
    obj=a.parse(raw); prop=obj['proposal']; p=load_native(instance,cat,native_hash,at)
    if (obj['engine']!=ENGINE or obj['proposal_sha256']!=a.sha(a.canonical(prop)) or
        prop['native_policy_sha256']!=native_hash or
        not pilot.utc(obj['reviewed_at'])<=at<pilot.utc(obj['expires_at']) or
        prop!=proposal(instance,cat,native_hash,prop['max_domains_24h'],pilot.utc(prop['created_at']),True if prop.get('indeterminate_rule')=='DIAGNOSTIC_AWARE_V1' else prop.get('indeterminate_rule',False)) or
        pilot.utc(obj['expires_at'])>pilot.utc(p['expires_at']) or
        obj['review_status']!='OPERATOR_FREQUENCY_REVIEW_DECLARED_NOT_LEGAL_CERTIFICATION' or
        obj['publication_enabled'] is not False):
        raise ValueError('Política de frecuencia inválida, vencida o fuera de alcance')
    if plan is not None:
        if prop.get('global_first_pass') is True and any(os.path.lexists(native.global_root(instance,s)/'STOP') for s in native.GLOBAL_SECTORS): raise ValueError('Campaña global suspendida; revisión requerida antes de continuar en cualquier sector')
        approved={i['hostname']:i for i in p['scope']['items']}
        if plan['country']=='MULTI' and prop.get('global_first_pass') is not True: raise ValueError('MULTI fuera de política global')
        if plan['sector']!=prop['sector'] or any({**i,'country':plan['country']}!=approved.get(i['hostname']) for i in plan['items']):
            raise ValueError('Plan fuera del alcance de frecuencia revisado')
    return prop['max_domains_24h']


def assessment(cat,state,sector,cap=pilot.MAX_BATCH,window=30,at=None):
    if type(window) is not int or not 1<=window<=365: raise ValueError('Ventana inválida')
    if type(cap) is not int or not pilot.MAX_BATCH<=cap<=max(MAX_DAILY,global_catalogue_ceiling(cat,sector) if sector in native.GLOBAL_SECTORS else MAX_DAILY): raise ValueError('Frecuencia inválida')
    at=at or datetime.now(timezone.utc)
    v=sc.coverage(cat,state,sector); total=v['unique_domains']; pending=v['states'].get('PENDING_FIRST_PASS',0)
    recent=sum(i['status']=='VERIFIED_CERTIFICATE' and at-timedelta(days=window)<=pilot.utc(i['observed_at'])<=at for i in v['items'])
    return {'engine':ENGINE,'sector':sector,'catalogue_sha256':cat['source_sha256'],
            'unique_domains':total,'verified_historical_domains':v['verified_certificate_domains'],
            'verified_recent_domains':recent,'window_days':window,'pending_first_pass':pending,
            'other_review_or_excluded':total-pending-v['verified_certificate_domains'],
            'max_domains_24h':cap,'remaining_24h_slots':max(0,cap-len(state['recent'])),
            'minimum_daily_for_full_window':(total+window-1)//window,
            'theoretical_window_capacity':cap*window,
            'minimum_quota_days_for_pending':(pending+cap-1)//cap,
            'stopped':state['stopped'],'rejected_records_or_batches':state['rejected'],
            'network_calls':0,'llm_calls':0,'publication_enabled':False,
            'limitations':['CAPACITY_NOT_AUTHORIZATION','FIRST_PASS_ONLY_NO_AUTOMATIC_RENEWAL','OPTIMISTIC_NO_FAILURES_OR_REVIEW_EXCLUSIONS','NO_POPULATION_INFERENCE']}


def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True)
    for name in ('status','proposal','policy-register'):
        q=sub.add_parser(name);q.add_argument('--csv',default='examples/institutions.csv')
        if name=='status':
            q.add_argument('--sector',choices=native.ORDER,default='FINTECH');q.add_argument('--native-policy');q.add_argument('--frequency-policy')
        elif name=='proposal':
            q.add_argument('--native-policy',required=True);q.add_argument('--daily-cap',type=int,required=True);q.add_argument('--out',required=True);rules=q.add_mutually_exclusive_group();rules.add_argument('--rule-v2',action='store_true');rules.add_argument('--rule-v3',action='store_true');rules.add_argument('--rule-v4',action='store_true');rules.add_argument('--rule-v5',action='store_true');rules.add_argument('--rule-v6',action='store_true')
        else:
            for arg in ('proposal','expect-proposal-sha256','reviewer','reference','basis'):q.add_argument('--'+arg,required=True)
            q.add_argument('--confirm-reviewed-frequency',action='store_true')
    args=p.parse_args()
    try:
        if os.environ.get('QMONITOR_MODE','research')!='research':raise ValueError('Solo modo research')
        instance=a.private_dir(Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance')),False)
        cat=campaign.catalogue(a.read_limited(args.csv,campaign.MAX_CSV));at=datetime.now(timezone.utc)
        if args.cmd=='status':
            cap=pilot.MAX_BATCH
            if bool(args.native_policy)!=bool(args.frequency_policy):raise ValueError('Ambos hashes requeridos')
            if args.frequency_policy:
                if load_native(instance,cat,args.native_policy,at)['scope']['sector']!=args.sector:raise ValueError('Sector no coincide')
                cap=authorize(instance,cat,args.frequency_policy,args.native_policy,at)
            result=assessment(cat,sc.snapshot(instance,at),args.sector,cap,at=at)
        elif args.cmd=='proposal':
            prop=proposal(instance,cat,args.native_policy,args.daily_cap,at,RULE_V6 if args.rule_v6 else RULE_V5 if args.rule_v5 else 'DIAGNOSTIC_AWARE_V4' if args.rule_v4 else 'DIAGNOSTIC_AWARE_V3' if args.rule_v3 else 'DIAGNOSTIC_AWARE_V2' if args.rule_v2 else False);raw=a.canonical(prop);a.write_atomic(Path(args.out),raw)
            result={'proposal_sha256':a.sha(raw),'output':args.out,**prop,'network_calls':0}
        else:
            prop=a.parse(a.private_read(Path(args.proposal),native.MAX_SCOPE))
            with a.locked(instance/'native-campaign'):
                result=register(instance,cat,prop,args.expect_proposal_sha256,args.reviewer,args.reference,args.basis,args.confirm_reviewed_frequency,at)
        print(json.dumps(result,indent=2,ensure_ascii=False))
    except (ValueError,OSError,KeyError,TypeError,RuntimeError,OverflowError) as exc:p.exit(1,f'Operación rechazada: {exc}\n')

if __name__=='__main__':main()
