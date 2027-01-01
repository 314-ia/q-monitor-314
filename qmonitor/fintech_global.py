"""Reviewed sector first-pass campaign; coordinates existing TLS engine only.
No external source, new collector, retry, publication, or quota reset.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time
from . import attestation as a, campaign, native_campaign as n
from . import public_tls_pilot as pilot, sector_certificates as sc, sustainable_policy as sp

ENGINE='FINTECH-GLOBAL-1.0'
RULE_V4='DIAGNOSTIC_AWARE_V4'
RULE_V5=sp.RULE_V5
RULE_V6=sp.RULE_V6


def now():
    return datetime.now(timezone.utc)


def pending(view):
    return view['states'].get('PENDING_APPROVED',0)+view['states'].get('PENDING_RENEWAL_APPROVED',0)


def progress(cat,state,policy):
    view=sc.coverage(cat,state,policy['scope']['sector'])
    approved={i['hostname'] for i in policy['scope']['items']}
    renewals=policy['scope'].get('renewals') or {}; last=state.get('last_attempt',{})
    latest={}
    for row in sorted(state['rows'],key=lambda r:r['finished_at']):
        if campaign.bound(cat,row['catalogue_sha256'],row['hostname']):
            latest[row['hostname']]=row
    items=[]
    for i in view['items']:
        h=i['hostname']; row=latest.get(h)
        # A reviewed renewal stays pending while the session named in the scope is still the last one.
        if h in renewals and last.get(h)==renewals[h] and h not in state['excluded'] and i['status'] in n.RENEWABLE: label='PENDING_RENEWAL_APPROVED'
        elif i['status']=='VERIFIED_CERTIFICATE': label='VERIFIED_CERTIFICATE'
        elif h in state['excluded']: label='POLICY_EXCLUDED'
        elif row and row['state'] in ('DNS_INDETERMINATE','TLS_INDETERMINATE'): label=row['state']
        elif h in state['reserved']: label='RESERVED_WITHOUT_CURRENT_RECORD'
        elif h in approved and i['status'] in ('PENDING_FIRST_PASS','CROSS_COUNTRY_REVIEW_REQUIRED'): label='PENDING_APPROVED'
        else: label='NOT_IN_REVIEWED_SCOPE'
        items.append({'hostname':h,'countries':i['countries'],'institution_ids':i['institution_ids'],
                      'state':label,'certificate_sha256':i['certificate_sha256']})
    return {'unique_domains':view['unique_domains'],'reviewed_scope_domains':len(approved),
            'verified_certificate_domains':view['verified_certificate_domains'],
            'unique_verified_certificates':view['unique_verified_certificates'],
            'coverage_percent':view['coverage_percent'],'states':dict(Counter(i['state'] for i in items)),
            'not_analyzed_domains':sum(i['state'] in ('DNS_INDETERMINATE','TLS_INDETERMINATE') for i in items),
            'items':items,'rejected_records_or_batches':state['rejected'],'stopped':state['stopped']}


def campaign_progress(instance,cat,st,policy):
    v=progress(cat,st,policy)
    marker=n.global_root(instance,policy['scope']['sector'])/'STOP'
    paused=os.path.lexists(marker)
    other_pauses=[s for s in n.GLOBAL_SECTORS if s!=policy['scope']['sector'] and os.path.lexists(n.global_root(instance,s)/'STOP')]
    v.update(pilot_stopped=st['stopped'],campaign_stopped=paused,stopped=st['stopped'] or paused or bool(other_pauses))
    if other_pauses: v['other_campaigns_stopped']=other_pauses
    if paused:
        try:
            stop=a.parse(a.private_read(marker,20000))
            v['campaign_stop_reason']=stop.get('reason','UNKNOWN') if isinstance(stop,dict) else 'UNKNOWN'
        except (ValueError,OSError,TypeError): v['campaign_stop_reason']='UNREADABLE_STOP_MARKER'
    return v


def diagnostics(instance,cat,st,policy):
    v=campaign_progress(instance,cat,st,policy)
    v.pop('items')
    approved={i['hostname'] for i in policy['scope']['items']}
    v['failures']=[{k:r.get(k) for k in ('hostname','state','failure','failure_diagnostic','session_attempts','started_at','finished_at')}
                   for r in st['rows'] if r['hostname'] in approved and campaign.bound(cat,r['catalogue_sha256'],r['hostname']) and r['state'] in ('DNS_INDETERMINATE','TLS_INDETERMINATE')]
    v.update(network_calls=0,llm_calls=0,publication_enabled=False)
    return v


def recovery_review(instance,cat,st,policy,nh=None,fh=None):
    """Read-only review packet: never removes STOP or authorizes another connection."""
    v=diagnostics(instance,cat,st,policy)
    marker=n.global_root(instance,policy['scope']['sector'])/'STOP'
    stop=None; marker_hash=None
    if os.path.lexists(marker):
        raw=a.private_read(marker,20000)
        stop=a.parse(raw)
        if not isinstance(stop,dict): raise ValueError('Marcador STOP inválido')
        marker_hash=a.sha(raw)
    trigger=None
    if stop and stop.get('reason')=='PAUSED_DIAGNOSTIC_REVIEW':
        try: trigger=diagnostic_trigger(instance,cat,st,stop,policy['scope']['sector'])
        except (ValueError,OSError,KeyError,TypeError): pass
    comparison=None
    if stop and stop.get('reason') in ('PAUSED_CONSECUTIVE_INDETERMINATE','PAUSED_LOCAL_HEALTH') and nh and fh:
        try:
            checked=corroborated_batch(instance,cat,st,stop,nh,fh,policy['scope']['sector'])
            raw=a.private_read(Path(stop['run']),8_000_000)
            if a.sha(raw)!=checked['report_sha256']: raise ValueError('Informe cambiado')
            comparison=replay_report(a.parse(raw))
            comparison['last_batch_corroborated']=True
            comparison['report_sha256']=checked['report_sha256']
        except (ValueError,OSError,KeyError,TypeError) as exc:
            comparison={'available':False,'reason':str(exc)}
    return {**v,'proposed_rule_replay':comparison,'review_state':'REVIEW_REQUIRED' if v['stopped'] else 'NO_ACTIVE_STOP',
            'stop_marker':stop,'stop_marker_sha256':marker_hash,'verified_stop_trigger':trigger,
            'catalogue_sha256':cat['source_sha256'],
            'legacy_failures_without_diagnostic':sum(r['failure_diagnostic'] is None for r in v['failures']),
            'review_requirements':['VERIFY_LOCAL_CONNECTIVITY_AND_CLIENT_CONFIGURATION',
                'DISTINGUISH_ACCESS_RESTRICTIONS_FROM_CLIENT_ERRORS',
                'DOCUMENT_FINDINGS_AND_ANY_EXCLUSIONS_BEFORE_RESUMPTION'],
            'recovery_authorized':False,'stop_modified':False,'retry_enabled':False}


def reviewed(instance,cat,nh,fh,at):
    p=sp.load_native(instance,cat,nh,at)
    if p['scope'].get('global_first_pass') is not True or p['scope']['sector'] not in n.GLOBAL_SECTORS:
        raise ValueError('Se requiere alcance global revisado de sector habilitado')
    cap=sp.authorize(instance,cat,fh,nh,at)
    return p,cap


def failure_disposition(item,rule_v2=False):
    """Conservative categorization; never infer absence of PQC from a failure."""
    d=item.get('failure_diagnostic')
    if not isinstance(d,dict): return 'UNKNOWN'
    hints=set(d.get('client_hints',[])); code=d.get('code')
    if hints & {'ALERT_ACCESS_DENIED','NETWORK_UNREACHABLE'} or code in {'DNS_ADDRESS_NOT_ADMISSIBLE','LOCAL_OS_ERROR','INVALID_HOSTNAME','DNS_OUTPUT_LIMIT','TLS_OUTPUT_LIMIT','OUTPUT_ENCODING_ERROR'} or d.get('stage')=='LOCAL_SETUP':
        return 'STOP'
    # Only explicit endpoint certificate validation errors; no fallback, retry or unverified certificate.
    if (d.get('stage')=='TLS_DECODE' and code=='TLS_PROCESS_FAILED' and
        hints & {'CERTIFICATE_EXPIRED','HOSTNAME_MISMATCH'} and
        not hints-{'CERTIFICATE_EXPIRED','HOSTNAME_MISMATCH','CERTIFICATE_VERIFY_FAILED'}):
        return 'INDIVIDUAL_CERTIFICATE_ERROR'
    if rule_v2 and d.get('stage')=='TLS_DECODE' and code=='TLS_PROCESS_FAILED' and d.get('process_returncode')==1 and hints=={'ALERT_PROTOCOL_VERSION'}:
        return 'INDIVIDUAL_PROTOCOL_ERROR'
    return 'UNKNOWN'


def endpoint_disposition(item):
    """V5: record documented non-evaluable endpoints, not inferred remote causes.

    The existing access/infrastructure hard stops retain priority. Only bounded,
    recognized diagnostic combinations are terminal individual observations.
    Missing, inconsistent or unclassified diagnostics require review.
    """
    d=item.get('failure_diagnostic')
    if not isinstance(d,dict) or set(d)!={'schema','stage','code','process_returncode','client_hints'} or d['schema']!=1:
        return 'STOP'
    stage,code,rc,hints=(d[k] for k in ('stage','code','process_returncode','client_hints'))
    if (not isinstance(hints,list) or any(not isinstance(h,str) or h not in pilot.TLS_HINTS.values() for h in hints)
        or (rc is not None and type(rc) is not int)):
        return 'STOP'
    if failure_disposition(item,True)=='STOP': return 'STOP'
    state=item.get('state')
    if state=='DNS_INDETERMINATE' and stage=='DNS' and rc is None and not hints and code in ('DNS_RESOLUTION_FAILED','PROCESS_TIMEOUT'):
        return 'NOT_ANALYZED_DNS'
    if state=='TLS_INDETERMINATE':
        if stage=='TLS_PROCESS' and code=='PROCESS_TIMEOUT' and rc is None and not hints:
            return 'NOT_ANALYZED_TIMEOUT'
        if stage=='TLS_DECODE' and code=='TLS_PROCESS_FAILED' and rc==1:
            # No diagnosis of the peer's intent. No fallback, reattempt or relaxed verification.
            return 'NOT_ANALYZED_TLS'
        if stage=='TLS_DECODE' and rc==0 and not hints and code==pilot.TLS12_CODE:
            # Since 0.9.22: a verified session in which the server chose TLS 1.2. A terminal individual observation.
            return 'VERIFIED_TLS12'
        if stage=='TLS_DECODE' and rc==0 and not hints and code in {
            'TLS_OUTPUT_EMPTY','TLS_SUMMARY_MISSING_OR_AMBIGUOUS','TLS_VERIFICATION_INCONCLUSIVE',
            'TLS_PROTOCOL_MISSING_OR_AMBIGUOUS','TLS_CIPHER_MISSING_OR_AMBIGUOUS',
            'TLS_PEERNAME_MISSING_OR_AMBIGUOUS','TLS_SIGNATURE_MISSING_OR_AMBIGUOUS',
            'TLS_GROUP_MISSING_OR_AMBIGUOUS','TLS_GROUP_FORMAT_UNRECOGNIZED',
            'TLS_CLASSIFIER_INCONCLUSIVE','CERT_CHAIN_AMBIGUOUS','CERT_LEAF_UNIDENTIFIED','CERT_LEAF_MISSING'}:
            return 'NOT_ANALYZED_FORMAT'
    return 'STOP'


def non_admissible_address(item):
    """The public name resolved to a private, reserved or otherwise non-admissible address; no session was opened.

    Exact diagnostic only. The address is refused as always: this says how the campaign goes on, not what may be contacted.
    """
    return (item.get('state')=='DNS_INDETERMINATE' and item.get('certificate_sha256') is None and
            item.get('failure_diagnostic')=={'schema':1,'stage':'DNS','code':'DNS_ADDRESS_NOT_ADMISSIBLE',
                                             'process_returncode':None,'client_hints':[]})


def rule_disposition(item,rule):
    """Disposition of one failed item under an independent-endpoint rule (V5 or V6)."""
    if rule==RULE_V6 and non_admissible_address(item): return 'NOT_ANALYZED_ADDRESS'
    return endpoint_disposition(item)


def independent_batch_evaluation(results,rule=RULE_V5):
    """V6 differs from V5 in one diagnostic, and asks for the own-domain control whenever it appears.

    A resolver that answers private addresses for everything would fail that control too, so a fault of the
    workstation still pauses the campaign (PAUSED_LOCAL_HEALTH).
    """
    categories=Counter(); hard=None
    for item in results:
        if item['state']=='CLASSIFIED': disposition='VERIFIED_HANDSHAKE'
        elif item['state'] in ('TLS_INDETERMINATE','DNS_INDETERMINATE'):
            disposition=rule_disposition(item,rule)
        else: raise ValueError('Estado no reconocido')
        categories[disposition]+=1
        if disposition=='STOP' and hard is None: hard=item
    return {'rule':rule,'trailing_unknown':0,'peak_unknown':0,'threshold_seen':False,
            'categories':dict(categories),'decision':'PAUSED_DIAGNOSTIC_REVIEW' if hard is not None else None,
            'trigger':hard,'own_health_control_required':bool(results) and hard is None and (not (categories['VERIFIED_HANDSHAKE'] or categories['VERIFIED_TLS12']) or bool(categories['NOT_ANALYZED_ADDRESS']))}


def batch_evaluation(results,consecutive,rule):
    """Evaluate all already recorded results, with explicit versioned semantics.

    V3 evaluates a remaining unknown streak at the end of the batch.
    V4 also breaks that streak on a positively identified individual
    certificate/protocol response, without reclassifying any unknown result.
    Hard stops always take priority. V1/V2 keep their original latch.
    """
    if rule in sp.INDEPENDENT_RULES: return independent_batch_evaluation(results,rule)
    hard=None; threshold=False; peak=consecutive; categories=Counter()
    for item in results:
        if item['state']=='CLASSIFIED':
            categories['VERIFIED_HANDSHAKE']+=1
            consecutive=0; continue
        if item['state'] not in ('DNS_INDETERMINATE','TLS_INDETERMINATE'):
            raise ValueError('Estado no reconocido')
        disposition=failure_disposition(item,rule in ('DIAGNOSTIC_AWARE_V2','DIAGNOSTIC_AWARE_V3',RULE_V4))
        categories[disposition]+=1
        if disposition=='STOP':
            if hard is None: hard=item
        elif rule in ('DIAGNOSTIC_AWARE_V2','DIAGNOSTIC_AWARE_V3',RULE_V4) and disposition in ('INDIVIDUAL_CERTIFICATE_ERROR','INDIVIDUAL_PROTOCOL_ERROR'):
            if rule==RULE_V4: consecutive=0
        elif rule=='DIAGNOSTIC_AWARE_V1' and disposition=='INDIVIDUAL_CERTIFICATE_ERROR': consecutive=0
        else:
            consecutive+=1; peak=max(peak,consecutive)
            if consecutive>=3: threshold=True
    reason=None
    if hard is not None: reason='PAUSED_DIAGNOSTIC_REVIEW'
    elif (consecutive>=3 if rule in ('DIAGNOSTIC_AWARE_V3',RULE_V4) else threshold):
        reason='PAUSED_CONSECUTIVE_INDETERMINATE'
    return {'rule':rule,'trailing_unknown':consecutive,'peak_unknown':peak,
            'threshold_seen':threshold,'categories':dict(categories),
            'decision':reason,'trigger':hard}


def batch_decision(results,consecutive,rule):
    evaluation=batch_evaluation(results,consecutive,rule)
    return evaluation['trailing_unknown'],evaluation['decision'],evaluation['trigger']


def replay_report(report):
    """Offline counterfactual: never grants permission or changes STOP.

    Only the last batch is independently corroborated by recovery_review.
    Earlier batches are report inputs, not a fresh integrity verification.
    """
    out={}
    for rule in ('DIAGNOSTIC_AWARE_V3',RULE_V4,RULE_V5,RULE_V6):
        consecutive=0; records=[]
        for i,b in enumerate(report['batches'],1):
            e=batch_evaluation(b['results'],consecutive,rule)
            consecutive=e['trailing_unknown']
            records.append({'batch':i,'decision':e['decision'],'trailing_unknown':consecutive,
                            'peak_unknown':e['peak_unknown'],'categories':e['categories'],
                            **({'own_health_control_required':e['own_health_control_required'],
                                'control_result':'NOT_EXECUTED_OFFLINE' if e['own_health_control_required'] else 'NOT_REQUIRED'} if rule in sp.INDEPENDENT_RULES else {})})
            if e['decision']: break
        out[rule]={'first_pause_batch':next((r['batch'] for r in records if r['decision']),None),
                   'evaluations':records}
    return {'available':True,'counterfactual_only':True,'network_calls':0,'rules':out}


def corroborated_batch(instance,cat,st,stop,nh,fh,sector='FINTECH',rule=None):
    root=a.private_dir(n.global_root(instance,sector)/'runs',False)
    path=Path(stop['run'])
    if path.name!='summary.json' or path.parent.parent!=root: raise ValueError('Ruta de informe fuera de campaña')
    a.private_dir(path.parent,False)
    raw=a.private_read(path,8_000_000); report=a.parse(raw)
    if (report.get('catalogue_sha256')!=cat['source_sha256'] or report.get('state')!=stop['reason'] or report.get('report')!=str(path) or report.get('native_policy_sha256')!=nh or report.get('frequency_policy_sha256')!=fh): raise ValueError('Informe no corresponde a política y suspensión')
    results=report['batches'][-1]['results']
    if not 1<=len(results)<=pilot.MAX_BATCH or len({i['hostname'] for i in results})!=len(results): raise ValueError('Último lote inválido')
    for i in results:
        host=i['hostname']
        rows=[r for r in st['rows'] if r['hostname']==host and r['catalogue_sha256']==cat['source_sha256'] and r['state']==i['state'] and r.get('failure_diagnostic')==i.get('failure_diagnostic') and r.get('certificate_sha256')==i.get('certificate_sha256') and pilot.utc(report['started_at'])<=pilot.utc(r['finished_at'])<=pilot.utc(stop['at'])]
        if len(rows)!=1 or host not in st['reserved']: raise ValueError('Último lote no corroborado por historial firmado')
        if failure_disposition(i,True)=='STOP' and not (rule==RULE_V6 and non_admissible_address(i)): raise ValueError('Detonante grave requiere revisión específica')
    return {'report_sha256':a.sha(raw),'results':results}


def diagnostic_trigger(instance,cat,st,stop,sector='FINTECH'):
    """Locate a hard stop in the recorded last batch and corroborate signed history."""
    if stop.get('reason')!='PAUSED_DIAGNOSTIC_REVIEW' or st['rejected']:
        raise ValueError('Motivo de suspensión no admisible o historial rechazado')
    root=a.private_dir(n.global_root(instance,sector)/'runs',False)
    path=Path(stop['run'])
    if path.name!='summary.json' or path.parent.parent!=root:
        raise ValueError('Ruta de informe fuera de la campaña')
    a.private_dir(path.parent,False)
    raw=a.private_read(path,8_000_000); report=a.parse(raw)
    if report.get('catalogue_sha256')!=cat['source_sha256'] or report.get('state')!=stop['reason'] or report.get('report')!=str(path):
        raise ValueError('Informe no corresponde a suspensión')
    items=report['batches'][-1]['results']
    rule=report['batches'][-1].get('batch_evaluation',{}).get('rule')
    trigger=next((i for i in items if i['state']!='CLASSIFIED' and (rule_disposition(i,rule) if rule in sp.INDEPENDENT_RULES else failure_disposition(i))=='STOP'),None)
    if not trigger: raise ValueError('Sin detonante diagnóstico en último lote')
    host=trigger['hostname']; d=trigger['failure_diagnostic']
    rows=[r for r in st['rows'] if r['hostname']==host and r['catalogue_sha256']==cat['source_sha256'] and
          r['state']==trigger['state'] and r.get('failure_diagnostic')==d and
          pilot.utc(report['started_at'])<=pilot.utc(r['finished_at'])<=pilot.utc(stop['at'])]
    if len(rows)!=1 or host not in st['reserved']: raise ValueError('Detonante no corroborado por historial')
    return {'hostname':host,'state':trigger['state'],'failure_diagnostic':d,
            'session_attempts':rows[0]['session_attempts'],'finished_at':rows[0]['finished_at'],
            'report_sha256':a.sha(raw),'native_policy_sha256':report['native_policy_sha256'],
            'frequency_policy_sha256':report['frequency_policy_sha256']}


def recover_diagnostic(instance,cat,nh,fh,control_path,expected_stop,excluded_host,reviewer,reference,basis,confirmed,at=None):
    """Narrow operator-reviewed recovery: only a non-admissible DNS destination, permanently excluded.
    Never changes frequency policy, reservations, retry rules, or destination checks.
    """
    if not confirmed: raise ValueError('Revisión efectiva explícita requerida')
    reviewer,reference,basis=map(pilot.text,(reviewer,reference,basis)); at=at or now()
    with a.locked(instance/'native-campaign'):
        with a.locked(instance/'public-tls-pilot'):
            policy,cap=reviewed(instance,cat,nh,fh,at)
            st=sc.snapshot(instance,at); root=a.private_dir(n.global_root(instance,policy['scope']['sector']),False)
            if st['stopped'] or st['rejected']: raise ValueError('Piloto suspendido o historial rechazado')
            marker=root/'STOP'; raw=a.private_read(marker,20000); stop=a.parse(raw)
            if a.sha(raw)!=expected_stop: raise ValueError('STOP cambiado')
            trigger=diagnostic_trigger(instance,cat,st,stop,policy['scope']['sector'])
            if (trigger['native_policy_sha256']!=nh or trigger['frequency_policy_sha256']!=fh or
                trigger['hostname']!=excluded_host or excluded_host not in {i['hostname'] for i in policy['scope']['items']} or
                trigger['failure_diagnostic']['code']!='DNS_ADDRESS_NOT_ADMISSIBLE' or trigger['session_attempts']!=0):
                raise ValueError('Solo se admite revisar y excluir el destino DNS no admisible corroborado')
            c_raw=a.private_read(Path(control_path),20000); c=a.parse(c_raw)
            if (c.get('control_ok') is not True or c.get('control_host')!='i-314.com' or c.get('native_policy_sha256')!=nh or
                c.get('frequency_policy_sha256')!=fh or c.get('catalogue_sha256')!=cat['source_sha256'] or
                not pilot.utc(stop['at'])<=pilot.utc(c['checked_at'])<=at or (at-pilot.utc(c['checked_at'])).total_seconds()>3600):
                raise ValueError('Control propio exitoso y reciente requerido')
            # Explicit exclusion only, preserving any previous exclusions. No policy expansion.
            exclusions=st['excluded']|{excluded_host}
            audit={'engine':ENGINE,'reviewed_at':at.isoformat(),'reviewer':reviewer,'reference':reference,'basis':basis,
                   'native_policy_sha256':nh,'frequency_policy_sha256':fh,'stop_marker_sha256':expected_stop,
                   'stop_marker':stop,'verified_stop_trigger':trigger,'control_sha256':a.sha(c_raw),
                   'excluded_domains_before':sorted(st['excluded']),'excluded_domains':sorted(exclusions),
                   'reserved_count':len(st['reserved']),'network_calls':0,'publication_enabled':False,'retry_enabled':False}
            archive=a.private_dir(root/'recovery'); ident=a.sha(a.canonical(audit)); dest=archive/ident
            dest.mkdir(mode=0o700)
            a.write_atomic(dest/'review.json',a.canonical(audit)); a.write_atomic(dest/'control.json',c_raw)
            if a.sha(a.private_read(marker,20000))!=expected_stop: raise ValueError('STOP cambiado durante revisión')
            a.write_atomic(instance/'public-tls-pilot'/'exclusions.json',a.canonical(sorted(exclusions)),replace=True)
            os.replace(marker,dest/'STOP')
            return {'recovery_sha256':ident,'audit':str(dest),'frequency_policy_sha256':fh,'max_domains_24h':cap,
                    'excluded_domain':excluded_host,'stop_archived':True,'retry_enabled':False,'network_calls':0}


def control(instance,cat,nh,fh):
    """One control session to the operator's own domain; no institutional contact or history change."""
    reviewed(instance,cat,nh,fh,now())
    exe,version=pilot.n.require_openssl()
    ca=pilot.f.CA_BUNDLE.read_bytes()
    raw,body=pilot.capture('i-314.com',exe,version,ca)
    return {'engine':ENGINE,'control_host':'i-314.com','checked_at':now().isoformat(),
            'catalogue_sha256':cat['source_sha256'],'native_policy_sha256':nh,'frequency_policy_sha256':fh,
            'control_ok':raw is not None and body['state']=='CLASSIFIED' and body['parameters']['verified_handshake'] is True,
            'state':body['state'],'parameters':body['parameters'],'failure_diagnostic':body.get('failure_diagnostic'),
            'session_attempts':body['session_attempts'],'publication_enabled':False}


def recover(instance,cat,nh,fh,control_path,expected_stop,reviewer,reference,basis,confirmed,at=None,rule_v2=False,rule_v3=False,rule_v4=False,rule_v5=False,rule_v6=False):
    """Local reviewed transition. Does not run the campaign or retry any host."""
    if not confirmed or sum((rule_v2,rule_v3,rule_v4,rule_v5,rule_v6))>1: raise ValueError('Revisión efectiva explícita y regla única requeridas')
    reviewer,reference,basis=map(pilot.text,(reviewer,reference,basis))
    at=at or now()
    with a.locked(instance/'native-campaign'):
        # Same lock order as the campaign: native then pilot.
        with a.locked(instance/'public-tls-pilot'):
            policy,cap=reviewed(instance,cat,nh,fh,at)
            st=sc.snapshot(instance,at); root=a.private_dir(n.global_root(instance,policy['scope']['sector']),False)
            if st['stopped'] or st['rejected']: raise ValueError('Piloto suspendido o historial rechazado')
            marker=root/'STOP'; raw=a.private_read(marker,20000); stop=a.parse(raw)
            if a.sha(raw)!=expected_stop or stop.get('reason') not in (('PAUSED_CONSECUTIVE_INDETERMINATE','PAUSED_LOCAL_HEALTH') if rule_v5 or rule_v6 else ('PAUSED_CONSECUTIVE_INDETERMINATE',)):
                raise ValueError('STOP cambiado o motivo requiere revisión específica')
            control_raw=a.private_read(Path(control_path),20000); c=a.parse(control_raw)
            if (c.get('control_ok') is not True or c.get('control_host')!='i-314.com' or c.get('native_policy_sha256')!=nh or
                c.get('frequency_policy_sha256')!=fh or c.get('catalogue_sha256')!=cat['source_sha256'] or
                not pilot.utc(stop['at'])<=pilot.utc(c['checked_at'])<=at or (at-pilot.utc(c['checked_at'])).total_seconds()>3600):
                raise ValueError('Control propio exitoso y reciente requerido')
            # New frequency review explicitly documents the revised interpretation of indeterminate.
            verified_batch=corroborated_batch(instance,cat,st,stop,nh,fh,policy['scope']['sector'],RULE_V6 if rule_v6 else None) if rule_v2 or rule_v3 or rule_v4 or rule_v5 or rule_v6 else None
            if (rule_v5 or rule_v6) and independent_batch_evaluation(verified_batch['results'],RULE_V6 if rule_v6 else RULE_V5)['decision']:
                raise ValueError('Detonante no evaluable como fallo individual; revisión específica requerida')
            prop=sp.proposal(instance,cat,nh,cap,at,RULE_V6 if rule_v6 else RULE_V5 if rule_v5 else RULE_V4 if rule_v4 else 'DIAGNOSTIC_AWARE_V3' if rule_v3 else 'DIAGNOSTIC_AWARE_V2' if rule_v2 else True)
            new=sp.register(instance,cat,prop,a.sha(a.canonical(prop)),reviewer,reference,basis,True,at)
            new_hash=new['frequency_policy_sha256']
            audit={'engine':ENGINE,'reviewed_at':at.isoformat(),'reviewer':reviewer,'reference':reference,'basis':basis,
                   'old_frequency_policy_sha256':fh,'frequency_policy_sha256':new_hash,'native_policy_sha256':nh,
                   'verified_stop_batch':verified_batch,'indeterminate_rule':prop.get('indeterminate_rule'),
                   'stop_marker_sha256':expected_stop,'stop_marker':stop,'control_sha256':a.sha(control_raw),
                   'excluded_domains':sorted(st['excluded']),'reserved_count':len(st['reserved']),
                   'verified_certificate_domains':progress(cat,st,policy)['verified_certificate_domains'],
                   'network_calls':0,'publication_enabled':False,'retry_enabled':False}
            archive=a.private_dir(root/'recovery'); ident=a.sha(a.canonical(audit)); dest=archive/ident
            dest.mkdir(mode=0o700)
            a.write_atomic(dest/'review.json',a.canonical(audit)); a.write_atomic(dest/'control.json',control_raw)
            # Preserve original byte-for-byte STOP and only remove the active name once audit exists.
            if a.sha(a.private_read(marker,20000))!=expected_stop: raise ValueError('STOP cambiado durante revisión')
            os.replace(marker,dest/'STOP')
            return {**new,'recovery_sha256':ident,'audit':str(dest),'stop_archived':True,'retry_enabled':False}


def run(instance,cat,nh,fh,confirmed,emit=print):
    if not confirmed: raise ValueError('Confirmación inicial expresa requerida')
    started=now(); start=time.monotonic(); batches=[]; consecutive=0
    # Both CLI variants share this lock; the original pilot also locks reservations and sessions.
    with a.locked(instance/'native-campaign'):
        policy,cap=reviewed(instance,cat,nh,fh,started)
        freq=a.parse(a.private_read(instance/'sustainable-policy'/'policies'/(fh+'.json'),n.MAX_SCOPE))
        rule=freq['proposal'].get('indeterminate_rule')
        root=a.private_dir(n.global_root(instance,policy['scope']['sector']))
        runs=a.private_dir(root/'runs'); run_dir=runs/started.strftime('%Y%m%dT%H%M%S.%fZ'); run_dir.mkdir(mode=0o700)
        checkpoint=run_dir/'summary.json'
        summary={'engine':ENGINE,'started_at':started.isoformat(),'sector':policy['scope']['sector'],'catalogue_sha256':cat['source_sha256'],
                 'native_policy_sha256':nh,'frequency_policy_sha256':fh,'daily_cap':cap,'batches':batches,
                 'publication_enabled':False,'llm_calls':0,'state':'STARTED','report':str(checkpoint)}
        def save(): a.write_atomic(checkpoint,a.canonical(summary),replace=True)
        def compact(v): return {k:val for k,val in v.items() if k!='items'}
        try:
            st=sc.snapshot(instance,now()); v=campaign_progress(instance,cat,st,policy)
            summary['initial']=compact(v); summary['final']=v
            summary['state']='STOPPED_FOR_REVIEW' if v['stopped'] or st['rejected'] else 'STARTED'; save()
            emit(json.dumps({'state':summary['state'],'remaining_24h_slots':max(0,cap-len(st['recent'])),**compact(v)},ensure_ascii=False),flush=True)
            # Fixed initial budget. Never wait for rolling slots or use a second quota.
            budget=max(0,cap-len(st['recent']))
            while True:
                if v['stopped'] or st['rejected'] or (root/'STOP').exists():
                    summary['state']='STOPPED_FOR_REVIEW'; break
                if not pending(v):
                    summary['state']='REVIEWED_FIRST_PASS_COMPLETE'; break
                if not budget or len(st['recent'])>=cap:
                    summary['state']='PILOT_QUOTA_EXHAUSTED'; break
                # No new batch near 24 hours; current batch may finish after the deadline.
                if time.monotonic()-start>=24*3600-180:
                    summary['state']='RUN_WINDOW_COMPLETE'; break
                at=now(); policy,current_cap=reviewed(instance,cat,nh,fh,at)
                if current_cap!=cap: raise ValueError('Cupo modificado')
                plan,reason=n.choose(cat,st,policy,min(pilot.MAX_BATCH,budget),at,cap)
                if plan is None: summary['state']=reason; break
                result=pilot.run(instance,cat,plan,a.sha(a.canonical(plan)),policy['reviewer'],
                    'native-policy:'+nh,policy['basis'],True,frequency_policy=fh)
                batches.append(result)
                reserved=result['reserved']; recorded=result['recorded']; results=result['results']
                if type(reserved) is not int or reserved!=len(plan['items']) or recorded!=len(results) or reserved<1 or recorded>reserved:
                    raise ValueError('Resultado de lote inválido')
                budget-=reserved
                st=sc.snapshot(instance,now()); v=campaign_progress(instance,cat,st,policy); summary['final']=v; save()
                emit(json.dumps({'batch':len(batches),'reserved':reserved,'recorded':recorded,'results':results,
                    'remaining_initial_budget':budget,**compact(v)},ensure_ascii=False),flush=True)
                # The pilot's network guard ended the batch: the workstation lost its network, so the campaign pauses for
                # connectivity (released automatically after a control session) instead of stopping for review.
                if result.get('interrupted')=='LOCAL_NETWORK' and recorded<reserved and not (st['rejected'] or st['stopped'] or (root/'STOP').exists()):
                    summary['state']='PAUSED_LOCAL_HEALTH'
                    a.write_atomic(root/'STOP',a.canonical({'reason':summary['state'],'at':now().isoformat(),'run':str(checkpoint),'trigger':{'local_network_guard':True}}),replace=True)
                    break
                if recorded!=reserved or st['rejected'] or st['stopped'] or (root/'STOP').exists():
                    summary['state']='STOPPED_FOR_REVIEW'; break
                evaluation=batch_evaluation(results,consecutive,rule)
                consecutive,decision,trigger=(evaluation[k] for k in ('trailing_unknown','decision','trigger'))
                result['batch_evaluation']=evaluation
                save()
                # Only V5/V6 policies explicitly reviewed for this check; never contact a failed target.
                if rule in sp.INDEPENDENT_RULES and evaluation['own_health_control_required']:
                    try:
                        with a.locked(instance/'public-tls-pilot'):
                            health=control(instance,cat,nh,fh)
                    except (ValueError,OSError,RuntimeError,TypeError,KeyError) as exc:
                        health={'control_ok':False,'control_host':'i-314.com','error_type':type(exc).__name__}
                    evaluation['own_health_control']=health
                    if health.get('control_ok') is not True:
                        decision=evaluation['decision']='PAUSED_LOCAL_HEALTH'
                    save()
                if decision: summary['state']=decision
                if trigger is not None: summary['stop_trigger']={k:trigger.get(k) for k in ('hostname','state','failure_diagnostic')}
                if summary['state'] in ('PAUSED_CONSECUTIVE_INDETERMINATE','PAUSED_DIAGNOSTIC_REVIEW','PAUSED_LOCAL_HEALTH'):
                    a.write_atomic(root/'STOP',a.canonical({'reason':summary['state'],'at':now().isoformat(),'run':str(checkpoint),**({'trigger':summary['stop_trigger']} if 'stop_trigger' in summary else {})}),replace=True)
                    break
                if budget>0 and pending(v): time.sleep(3)
        except KeyboardInterrupt:
            summary['state']='OPERATOR_INTERRUPTED'
        except Exception as exc:
            summary['state']='STOPPED_FOR_REVIEW'; summary['error']=str(exc)
        finally:
            try: summary['final']=campaign_progress(instance,cat,sc.snapshot(instance,now()),policy)
            except Exception as exc: summary['final_snapshot_error']=str(exc)
            summary['finished_at']=now().isoformat(); save()
        return {**{k:v for k,v in summary.items() if k not in ('batches','final')},
                'batches':len(batches),'final':compact(summary.get('final',{}))}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='cmd',required=True)
    for name in ('status','run','diagnostics','recovery-review','control','recover','recover-diagnostic'):
        q=sub.add_parser(name); q.add_argument('--csv',default='examples/institutions.csv')
        q.add_argument('--native-policy',required=True); q.add_argument('--frequency-policy',required=True)
        if name=='run':q.add_argument('--confirm-campaign',action='store_true')
        elif name in ('recover','recover-diagnostic'):
            for arg in ('control','expect-stop-sha256','reviewer','reference','basis','out'):q.add_argument('--'+arg,required=True)
            q.add_argument('--confirm-recovery',action='store_true')
            if name=='recover-diagnostic':q.add_argument('--exclude-host',required=True)
            else:
                rules=q.add_mutually_exclusive_group()
                rules.add_argument('--rule-v2',action='store_true')
                rules.add_argument('--rule-v3',action='store_true')
                rules.add_argument('--rule-v4',action='store_true')
                rules.add_argument('--rule-v5',action='store_true')
                rules.add_argument('--rule-v6',action='store_true')
        else:q.add_argument('--out')
    args=p.parse_args()
    try:
        if os.environ.get('QMONITOR_MODE','research')!='research':raise ValueError('Solo modo research')
        instance=a.private_dir(Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance')),False)
        cat=campaign.catalogue(a.read_limited(args.csv,campaign.MAX_CSV))
        if args.cmd=='run':
            result=run(instance,cat,args.native_policy,args.frequency_policy,args.confirm_campaign)
        elif args.cmd=='control':
            result=control(instance,cat,args.native_policy,args.frequency_policy)
            if args.out:a.write_atomic(Path(args.out),a.canonical(result))
        elif args.cmd in ('recover','recover-diagnostic'):
            # Require a new output name before mutating the active STOP.
            if os.path.lexists(args.out):raise ValueError('Salida de recuperación ya existe')
            if args.cmd=='recover-diagnostic':
                result=recover_diagnostic(instance,cat,args.native_policy,args.frequency_policy,args.control,args.expect_stop_sha256,args.exclude_host,args.reviewer,args.reference,args.basis,args.confirm_recovery)
            else:
                result=recover(instance,cat,args.native_policy,args.frequency_policy,args.control,args.expect_stop_sha256,args.reviewer,args.reference,args.basis,args.confirm_recovery,rule_v2=args.rule_v2,rule_v3=args.rule_v3,rule_v4=args.rule_v4,rule_v5=args.rule_v5,rule_v6=args.rule_v6)
            a.write_atomic(Path(args.out),a.canonical(result))
        else:
            at=now(); policy,cap=reviewed(instance,cat,args.native_policy,args.frequency_policy,at)
            st=sc.snapshot(instance,at); result={'engine':ENGINE,'sector':policy['scope']['sector'],'daily_cap':cap,
                'remaining_24h_slots':max(0,cap-len(st['recent'])),'network_calls':0,'llm_calls':0,
                'publication_enabled':False,**(recovery_review(instance,cat,st,policy,args.native_policy,args.frequency_policy) if args.cmd=='recovery-review' else diagnostics(instance,cat,st,policy) if args.cmd=='diagnostics' else campaign_progress(instance,cat,st,policy))}
            if args.out:a.write_atomic(Path(args.out),a.canonical(result))
            result.pop('items',None)
        print(json.dumps(result,indent=2,ensure_ascii=False),flush=True)
        if args.cmd=='run' and result['state']!='REVIEWED_FIRST_PASS_COMPLETE':return 2
        if args.cmd=='control' and not result['control_ok']:return 2
    except (ValueError,OSError,KeyError,TypeError,RuntimeError,OverflowError) as exc:p.exit(1,f'Operación rechazada: {exc}\n')
    return 0

if __name__=='__main__':raise SystemExit(main())
