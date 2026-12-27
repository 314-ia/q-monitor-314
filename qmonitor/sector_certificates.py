"""Private sector certificate coverage and next reviewed TLS pilot plan (offline only)."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from . import attestation as a, campaign, core, public_tls_pilot as pilot
from . import field_observation as field

ENGINE = 'SECTOR-CERTIFICATES-1.0'


def snapshot(instance, now):
    root = instance / 'public-tls-pilot'
    if root.exists():
        a.private_dir(root, False)
    # Per-batch coverage: the verification cache of public_tls_pilot (2026-12-26).
    rows, rejected, _ = pilot.verified_history(instance, cache=True)
    batches = root / 'batches'
    recent, reserved, last = [], set(), {}
    if batches.exists():
        a.private_dir(batches, False)
        # Reuse original validation and rolling quota. Include interrupted
        # reservations in the first-pass exclusion, even after expiry.
        recent = pilot.reservations(batches, now)
        for batch in batches.iterdir():
            record = a.parse(a.private_read(batch / 'reservation.json', 20000))
            reserved.update(record['hosts'])
            # When each site was last reserved: what a reviewed renewal names and replaces.
            for host in record['hosts']:
                if host not in last or pilot.utc(record['reserved_at']) > pilot.utc(last[host]):
                    last[host] = record['reserved_at']
    return {'rows': rows, 'rejected': rejected, 'reserved': reserved, 'last_attempt': last,
            'recent': recent, 'excluded': pilot.exclusions(root),
            'stopped': (root / 'STOP').exists()}


def coverage(cat, state, sector='FINTECH'):
    enabled = [r for r in cat['enabled'] if r['sector'] == sector]
    if not enabled:
        raise ValueError('Sector sin instituciones habilitadas')
    hosts = {r['domain'] for r in enabled}
    current, historical = {}, set()
    for r in state['rows']:
        host = r['hostname']
        if host not in hosts:
            continue
        # Same catalogue, or an earlier edition of it that only grew at the end (campaign.bound).
        if not campaign.bound(cat, r['catalogue_sha256'], host):
            historical.add(host)
            continue
        # Existing signature, DER integrity and replay checked by verified_history.
        previous = current.get(host)
        if previous is None or r['finished_at'] > previous['finished_at']:
            current[host] = r
        elif r['finished_at'] == previous['finished_at'] and r != previous:
            raise ValueError('Observaciones simultáneas contradictorias; revisar historial')
    captured = {h:r for h,r in current.items() if r['state'] == 'CLASSIFIED'}
    attempted = state['reserved'] | {r['hostname'] for r in state['rows']}
    countries = sorted({r['country'] for r in enabled})
    items = []
    for h in sorted(hosts):
        associations = cat['groups'][h]
        cs = sorted({r['country'] for r in associations})
        r = captured.get(h)
        if r is not None:
            status = 'VERIFIED_CERTIFICATE'
        elif h in field.TARGETS:
            status = 'CONTROL_ENDPOINT_EXCLUDED'
        elif h in state['excluded']:
            status = 'POLICY_EXCLUDED'
        elif h in attempted:
            status = 'PREVIOUS_ATTEMPT_REVIEW_REQUIRED'
        elif len(cs) != 1:
            status = 'CROSS_COUNTRY_REVIEW_REQUIRED'
        else:
            status = 'PENDING_FIRST_PASS'
        items.append({'hostname':h, 'countries':cs,
                      'institution_ids':sorted(x['id'] for x in associations),
                      'status':status,
                      'certificate_sha256':r['certificate_sha256'] if r else None,
                      'observed_at':r['finished_at'] if r else None,
                      'subject_public_key':r['inspection']['subject_public_key'] if r else None,
                      'issuer_signature_algorithm':r['inspection']['issuer_signature_algorithm'] if r else None})
    states = dict(Counter(i['status'] for i in items))
    by_country = {}
    for c in countries:
        ch = {r['domain'] for r in enabled if r['country']==c}
        by_country[c] = {'domains':len(ch), 'verified_certificate_domains':len(ch & captured.keys()),
                         'pending_first_pass':sum(i['hostname'] in ch and i['status']=='PENDING_FIRST_PASS' for i in items)}
    return {'engine':ENGINE, 'sector':sector, 'catalogue_sha256':cat['source_sha256'],
            'enabled_institutions':len(enabled), 'unique_domains':len(hosts),
            'verified_certificate_domains':len(captured),
            'unique_verified_certificates':len({r['certificate_sha256'] for r in captured.values()}),
            'coverage_percent':100*len(captured)/len(hosts),
            'subject_key_algorithms':dict(Counter(r['inspection']['subject_public_key']['algorithm'] or 'UNRECOGNIZED' for r in captured.values())),
            'issuer_signature_algorithms':dict(Counter(r['inspection']['issuer_signature_algorithm']['algorithm'] or 'UNRECOGNIZED' for r in captured.values())),
            'historical_other_catalogue_domains':len(historical), 'rejected_pilot_records_or_batches':state['rejected'],
            'states':states, 'countries':by_country, 'remaining_24h_slots':max(0,pilot.MAX_BATCH-len(state['recent'])),
            'stopped':state['stopped'], 'items':items,
            'network_calls':0, 'llm_calls':0, 'publication_enabled':False,
            'limitations':['LATEST_VERIFIED_PILOT_RECORD_CURRENT_CATALOGUE_ONLY','NOT_CURRENT_VALIDITY_OR_POPULATION_ESTIMATE',
                           'CERTIFICATE_OID_NOT_TLS_NEGOTIATION','NO_ORIGIN_OR_INSTITUTIONAL_DEPLOYMENT_INFERENCE']}


def next_plan(cat, state, country, sector, limit, now):
    if type(limit) is not int or not 1 <= limit <= pilot.MAX_BATCH:
        raise ValueError('Límite de piloto: 1–5')
    if state['stopped'] or state['rejected']:
        raise ValueError('Piloto suspendido o historial rechazado; revisar antes de preparar otro lote')
    view = coverage(cat,state,sector)
    slots = min(limit, view['remaining_24h_slots'])
    if not slots:
        raise ValueError('Sin cupo en ventana móvil de 24 horas')
    excluded = {i['hostname'] for i in view['items'] if i['status'] != 'PENDING_FIRST_PASS'}
    excluded |= state['excluded'] | state['reserved'] | set(state['recent'])
    return pilot.prepare(cat,country,sector,slots,excluded,now)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='cmd',required=True)
    for name in ('status','prepare-next'):
        q=sub.add_parser(name); q.add_argument('--csv',default='examples/institutions.csv'); q.add_argument('--sector',default='FINTECH')
        q.add_argument('--out',required=(name=='prepare-next'))
        if name=='prepare-next':
            q.add_argument('--country',required=True); q.add_argument('--limit',type=int,default=3)
    args=p.parse_args()
    try:
        if os.environ.get('QMONITOR_MODE','research')!='research':
            raise ValueError('Solo modo research')
        instance=Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance'))
        a.private_dir(instance,False)
        cat=campaign.catalogue(a.read_limited(args.csv,campaign.MAX_CSV))
        now=datetime.now(timezone.utc); state=snapshot(instance,now)
        if args.cmd=='status':
            result=coverage(cat,state,args.sector)
            if args.out: a.write_atomic(Path(args.out),a.canonical(result))
            result={k:v for k,v in result.items() if k!='items'}
        else:
            plan=next_plan(cat,state,args.country,args.sector,args.limit,now)
            raw=a.canonical(plan); a.write_atomic(Path(args.out),raw)
            result={**plan,'plan_sha256':a.sha(raw)}
        print(json.dumps(result,indent=2,ensure_ascii=False))
    except (ValueError,OSError,KeyError,TypeError,RuntimeError,OverflowError) as exc:
        p.exit(1,f'Operación rechazada: {exc}\n')

if __name__=='__main__': main()
