"""Opt-in daily pilot on I-314-owned endpoints. No catalogue scans, AI or publication."""
import argparse
import ipaddress
import json
import os
from datetime import timedelta
from pathlib import Path
from . import attestation as a, native_ledger as l, field_observation as field

INTERVAL = timedelta(hours=24)
MARGIN = timedelta(seconds=60)


def folders(root):
    return tuple(a.private_dir(root / p) for p in ('schedules', 'attempts', 'reports'))


def periodic(instance, host, ref, operator, basis, hours):
    """Create a new authorization, never silently reuse a manual authorization."""
    field.authorize(host, True, l.check_ref(ref))
    basis = l.text(basis)
    with a.locked(instance/'daily-monitor') as root:
        schedules, _, _ = folders(root)
        for s in schedules.glob('*.json'):
            old = l.read_json(s)
            if old['hostname'] == host and eligible(instance, old, l.now()):
                raise ValueError('Ya existe un plan vigente para el dominio; revocar primero')
        auth = l.register(instance/'native-ledger', host, ref, operator,
                          'PERIODIC TLS 24H; '+basis, hours)
        plan = {'schema':1,'hostname':host,'reference':ref,'authorization_sha256':a.sha(a.canonical(auth)),
                'created_at':l.iso(l.now()),'interval_hours':24,'scope':'OWN_ENDPOINT_PERIODIC_TLS_ONLY'}
        a.write_atomic(schedules/l.ref_file(ref), a.canonical(plan))
        return plan


def eligible(instance, plan, now):
    if set(plan) != {'schema','hostname','reference','authorization_sha256','created_at','interval_hours','scope'} or plan['schema']!=1 or plan['interval_hours']!=24 or plan['scope']!='OWN_ENDPOINT_PERIODIC_TLS_ONLY':
        raise ValueError('Plan inválido')
    ref=l.check_ref(plan['reference']);field.authorize(plan['hostname'],True,ref)
    root=instance/'native-ledger'
    auth=l.read_json(root/'authorizations'/l.ref_file(ref))
    start,end=l.validate_auth(auth)
    if auth['reference']!=ref or auth['hostname']!=plan['hostname'] or not auth['basis'].startswith('PERIODIC TLS 24H; ') or a.sha(a.canonical(auth))!=plan['authorization_sha256'] or not start<=l.time_value(plan['created_at'])<end:
        raise ValueError('Autorización del plan alterada o incompatible')
    return not (root/'revocations'/l.ref_file(ref)).exists() and l.time_value(plan['created_at'])<=now and now+MARGIN<end


def last_attempt(attempts, host):
    stamps=[]
    for p in attempts.glob('*.json'):
        v=l.read_json(p)
        if v['hostname']==host:
            stamps.append(l.time_value(v['reserved_at']))
    return max(stamps,default=None)


def tick(instance, enabled=False):
    if not enabled: raise ValueError('Ejecución bloqueada: habilitación explícita requerida')
    root=instance/'daily-monitor'
    if not root.exists(): return []
    rows=[]
    with a.locked(root) as root:
        schedules,attempts,reports=folders(root)
        plans=[l.read_json(p) for p in sorted(schedules.glob('*.json'))]
        active=[p for p in plans if eligible(instance,p,l.now())]
        if len({p['hostname'] for p in active})!=len(active): raise ValueError('Planes activos duplicados')
        for plan in active:
            host=plan['hostname']; now=l.now(); previous=last_attempt(attempts,host)
            if previous is not None and now-previous<INTERVAL:
                rows.append({'hostname':host,'state':'NOT_DUE'});continue
            if not eligible(instance,plan,now): continue
            # Persist before network; interruption consumes the slot, no automatic retries.
            job={'hostname':host,'reference':plan['reference'],'reserved_at':l.iso(now),'state':'RESERVED'}
            jobid=a.sha(a.canonical(job)); dest=attempts/(jobid+'.json'); out=reports/(jobid+'.json')
            a.write_atomic(dest,a.canonical(job))
            try:
                result=l.observe_registered(instance/'native-ledger',plan['reference'],out)
                if not field.verify_report(result): raise ValueError('Informe inconsistente')
                job.update(state='PENDING_REVIEW' if result['verified_handshake'] else 'INDETERMINATE',report_sha256=result['report_sha256'])
            except Exception as exc:
                job.update(state='INDETERMINATE',error=type(exc).__name__)
            job['finished_at']=l.iso(l.now());a.write_atomic(dest,a.canonical(job),replace=True)
            rows.append({**job,'report':str(out) if out.exists() else None})
    return rows


def status(instance):
    root=instance/'daily-monitor'
    result={'plans':0,'attempts':0,'pending_review':0,'indeterminate':0,'interrupted':0,'llm_calls':0,'publication_enabled':False}
    if not root.exists(): return result
    a.private_dir(root,False)
    for p in (root/'schedules').glob('*.json'): result['plans']+=1
    for p in (root/'attempts').glob('*.json'):
        v=l.read_json(p);result['attempts']+=1
        key={'PENDING_REVIEW':'pending_review','INDETERMINATE':'indeterminate','RESERVED':'interrupted'}.get(v['state'])
        if key: result[key]+=1
    return result


def changes(rows):
    """Compare only verified, non-revoked, successful signed observations."""
    previous={};out=[]
    for r in sorted(rows,key=lambda x:(x.get('observed_at',''),x.get('report_sha256',''))):
        if r.get('local_evidence_revoked') or r.get('signature')!='VALID' or r.get('local_key_status') not in ('ACTIVE','RETIRED') or r.get('local_authorization_revoked') is not False or r.get('verified_handshake') is not True:continue
        host=r['hostname'];current={k:r[k] for k in ('key_exchange','authentication')}
        old=previous.get(host)
        if old and old[1]!=current:
            out.append({'hostname':host,'before':old[1],'after':current,'previous_report':old[0],'current_report':r['report_sha256'],'observed_at':r['observed_at']})
        previous[host]=(r['report_sha256'],current)
    return out


def provider_hint(raw, public, expected, registry, expected_registry_sha256):
    """Offline match of an already signed report against a reviewed CIDR snapshot.
    Network-range association only, not TLS termination, institutional attribution or origin proof.
    """
    summary=l.verify(raw,public,expected)
    if not summary['verified_handshake']: raise ValueError('Sesión no concluyente')
    if a.sha(registry)!=expected_registry_sha256: raise ValueError('SHA-256 del registro no coincide')
    data=a.parse(registry)
    if set(data)!={'schema','reviewer','license_ref','source_url','valid_from','valid_until','ranges'} or data['schema']!=1: raise ValueError('Registro de rangos inválido')
    l.text(data['reviewer']);l.text(data['license_ref'])
    from urllib.parse import urlsplit
    u=urlsplit(data['source_url'])
    if u.scheme!='https' or not u.hostname or u.username or u.password:raise ValueError('Fuente HTTPS explícita requerida')
    observed=l.time_value(summary['observed_at']);start=l.time_value(data['valid_from']);end=l.time_value(data['valid_until'])
    if not start<=observed<=end or not start<end<=start+timedelta(days=90):raise ValueError('Registro fuera de vigencia para la observación')
    if not isinstance(data['ranges'],list) or not 1<=len(data['ranges'])<=20000:raise ValueError('Rangos inválidos')
    artifact=a.parse(a.unb64(a.parse(raw)['artifact_b64'])); report=a.parse(a.unb64(artifact['report_b64']));ip=field.public_address(report['selected_address'])
    matches=set()
    for item in data['ranges']:
        if set(item)!={'provider','cidr'}:raise ValueError('Rango inválido')
        provider=l.text(item['provider']);net=ipaddress.ip_network(item['cidr'],strict=True)
        field.public_address(str(net.network_address));field.public_address(str(net.broadcast_address))
        if ip.version==net.version and ip in net:matches.add(provider)
    return {'report_sha256':summary['report_sha256'],'registry_sha256':expected_registry_sha256,'source_url':data['source_url'],'license_ref':data['license_ref'],'network_association':next(iter(matches)) if len(matches)==1 else None,'state':'NETWORK_RANGE_MATCH' if len(matches)==1 else ('CONFLICT' if matches else 'UNKNOWN'),'attribution':'UNDETERMINED','origin_protection':'UNKNOWN','publication_eligible':False}


def main():
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest='cmd',required=True)
    s.add_parser('status');s.add_parser('changes')
    q=s.add_parser('authorize-periodic');q.add_argument('--host',choices=field.TARGETS,required=True);q.add_argument('--ref',required=True);q.add_argument('--operator',required=True);q.add_argument('--basis',required=True);q.add_argument('--hours',type=int,default=168);q.add_argument('--confirm-periodic-authorized',action='store_true')
    q=s.add_parser('tick');q.add_argument('--allow-network',action='store_true')
    q=s.add_parser('provider-hint');q.add_argument('bundle');q.add_argument('--public-key',required=True);q.add_argument('--expect-key-id',required=True);q.add_argument('--registry',required=True);q.add_argument('--expect-registry-sha256',required=True)
    v=p.parse_args()
    try:
        if os.environ.get('QMONITOR_MODE','research')!='research':raise ValueError('Solo modo research')
        instance=Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance'))
        if v.cmd=='status':r=status(instance)
        elif v.cmd=='changes':r=changes(l.history(instance/'native-ledger',instance/'attestation'))
        elif v.cmd=='provider-hint':r=provider_hint(a.read_limited(v.bundle,a.MAX_BUNDLE),a.read_limited(v.public_key,100_000),v.expect_key_id,a.read_limited(v.registry,2_000_000),v.expect_registry_sha256)
        elif v.cmd=='tick':r=tick(instance,v.allow_network and os.environ.get('QMONITOR_ENABLE_DAILY')=='1')
        else:
            if not v.confirm_periodic_authorized:raise ValueError('Confirmación de alcance periódico requerida')
            instance.mkdir(mode=0o700,parents=True,exist_ok=True);r=periodic(instance,v.host,v.ref,v.operator,v.basis,v.hours)
        print(json.dumps(r,ensure_ascii=False,indent=2))
    except Exception as e:p.exit(1,f'Operación rechazada: {e}\n')

if __name__=='__main__':main()
