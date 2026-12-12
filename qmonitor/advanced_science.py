"""Private descriptive statistics from independently verified local ledgers.
No network, scoring of institutions, publication or model inference.
"""
import argparse
import json
import os
from collections import Counter, defaultdict
from datetime import timedelta
from pathlib import Path
from . import attestation as a, campaign as c, campaign_evidence as e, native_ledger as l

SCHEMA = 'qmonitor-descriptive-indicators-v1'
EXCHANGE = {'HYBRID_PQC_OBSERVED', 'CLASSICAL_OBSERVED'}
AUTH = {'ML_DSA_OBSERVED', 'CLASSICAL_OBSERVED'}
UNKNOWN = 'INDETERMINATE'


def ratio(n, d):
    return {'numerator': n, 'denominator': d, 'percent': round(100*n/d, 4) if d else None}


def select(rows, domains, as_of, days, source, catalogue_sha):
    """Latest eligible signed record per hostname; conflicting equal-time records are unknown."""
    if source not in ('native', 'imported'):
        raise ValueError('Unknown source')
    cutoff = as_of - timedelta(days=days)
    counts = Counter()
    candidates = defaultdict(list)
    for r in rows:
        if (r.get('local_evidence_revoked') or r.get('signature') != 'VALID' or r.get('local_key_status') not in ('ACTIVE', 'RETIRED')
            or (source == 'native' and r.get('local_authorization_revoked') is not False)
            or (source == 'imported' and (r.get('catalogue_sha256') != catalogue_sha or r.get('native_capture_verified') is not False or r.get('source_kind') not in ('OWNER_SUPPLIED', 'AUTHORIZED_OPERATOR_SUPPLIED')))):
            counts['excluded_integrity_or_scope'] += 1
            continue
        host = r.get('hostname')
        if not isinstance(host, str) or host not in domains:
            counts['outside_enabled_catalogue'] += 1
            continue
        try:
            t = l.time_value(r['observed_at'])
        except (ValueError, TypeError, KeyError):
            counts['excluded_invalid_time'] += 1
            continue
        if t > as_of:
            counts['excluded_future'] += 1
            continue
        if t < cutoff:
            counts['excluded_stale'] += 1
            continue
        x, y = r.get('key_exchange'), r.get('authentication')
        if not r.get('verified_handshake') is True:
            x = y = UNKNOWN
        x = x if isinstance(x,str) and x in EXCHANGE else UNKNOWN
        y = y if isinstance(y,str) and y in AUTH else UNKNOWN
        candidates[host].append((t, x, y))
        counts['eligible_records_in_window'] += 1
    selected = {}
    for host, items in candidates.items():
        latest = max(x[0] for x in items)
        classes = {(x, y) for t, x, y in items if t == latest}
        if len(classes) > 1:
            counts['conflicting_latest_domains'] += 1
            selected[host] = (UNKNOWN, UNKNOWN)
        else:
            selected[host] = next(iter(classes))
    return selected, {k: counts[k] for k in ('excluded_integrity_or_scope','outside_enabled_catalogue','excluded_invalid_time','excluded_future','excluded_stale','eligible_records_in_window','conflicting_latest_domains')}


def cell(domains, selected):
    observations = [selected[d] for d in sorted(domains) if d in selected]
    n = len(domains)
    x = Counter(x for x, y in observations)
    y = Counter(y for x, y in observations)
    joint = [(x,y) for x,y in observations if x in EXCHANGE and y in AUTH]
    hybrid = x['HYBRID_PQC_OBSERVED']; classic = x['CLASSICAL_OBSERVED']
    mldsa = y['ML_DSA_OBSERVED']; authclassic = y['CLASSICAL_OBSERVED']
    gap = sum(x == 'HYBRID_PQC_OBSERVED' and y == 'CLASSICAL_OBSERVED' for x,y in joint)
    hybrid_joint = sum(x == 'HYBRID_PQC_OBSERVED' for x,y in joint)
    return {'domains': n, 'domains_with_recent_record': len(observations), 'domains_without_recent_record': n-len(observations),
            'exchange': {'hybrid': hybrid, 'classical': classic, 'indeterminate_recent': x[UNKNOWN]},
            'authentication': {'ml_dsa': mldsa, 'classical': authclassic, 'indeterminate_recent': y[UNKNOWN]},
            'joint_conclusive': len(joint), 'hybrid_with_classical_auth': gap,
            'MCI_exchange': ratio(hybrid+classic,n), 'MCI_authentication': ratio(mldsa+authclassic,n),
            'PQAI_exchange_observed': ratio(hybrid,hybrid+classic), 'PQAI_authentication_observed': ratio(mldsa,mldsa+authclassic),
            'PQAG_hybrid_with_classical_auth': ratio(gap,hybrid_joint)}


def compute(cat, native, imported, as_of, days=30):
    if type(days) is not int or not 1 <= days <= 365:
        raise ValueError('Ventana: 1–365 días')
    as_of = l.time_value(l.iso(as_of))
    domains = {r['domain'] for r in cat['enabled']}
    result = {'schema':SCHEMA, 'as_of_utc':l.iso(as_of), 'window_days':days,
              'catalogue_sha256':cat['source_sha256'], 'enabled_institutions':len(cat['enabled']),
              'unique_domains':len(domains), 'shared_domains':sum(len(cat['groups'][d])>1 for d in domains),
              'sources':{}, 'publication_enabled':False, 'network_execution_enabled':False, 'llm_calls':0,
              'limitations':['DESCRIPTIVE_NONPROBABILITY_SAMPLE','CURRENT_LOCAL_VERIFICATION_STATE_NOT_HISTORICAL_TRUST_SNAPSHOT','UNTRUSTED_OBSERVATION_TIMESTAMPS','ENDPOINT_NOT_INSTITUTION','IMPORTED_ASSERTIONS_NOT_NATIVE_CAPTURE','NO_PROVIDER_OR_ORIGIN_INFERENCE','NO_POOLED_ADOPTION_RATE','NO_POPULATION_ESTIMATE']}
    strata = {}
    for dim in ('region','country','sector'):
        groups = defaultdict(set)
        for row in cat['enabled']:
            groups[row[dim]].add(row['domain'])
        strata[dim] = dict(sorted(groups.items()))
    for source, rows in [('native',native),('imported',imported)]:
        selected, quality = select(rows,domains,as_of,days,source,cat['source_sha256'])
        result['sources'][source] = {'overall':cell(domains,selected),'record_quality':quality,
            'strata':{dim:{k:cell(ds,selected) for k,ds in groups.items()} for dim,groups in strata.items()}}
    return result


def load(instance, csv_path, as_of=None, days=30):
    cat = c.catalogue(a.read_limited(csv_path,c.MAX_CSV))
    native = l.history(instance/'native-ledger',instance/'attestation')
    imported = e.history(instance,cat)
    return compute(cat,native,imported,as_of if as_of is not None else l.now(),days)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='cmd',required=True)
    q = sub.add_parser('status');q.add_argument('--csv',default='examples/institutions.csv');q.add_argument('--days',type=int,default=30);q.add_argument('--as-of',help='UTC ISO-8601 (opcional)')
    v = p.parse_args()
    try:
        if os.environ.get('QMONITOR_MODE','research') != 'research':raise ValueError('Solo research')
        instance = Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance'))
        as_of = l.time_value(v.as_of) if v.as_of else l.now()
        if as_of > l.now():raise ValueError('Fecha de corte futura')
        print(json.dumps(load(instance,v.csv,as_of,v.days),ensure_ascii=False,indent=2,allow_nan=False))
    except (ValueError,OSError,KeyError,TypeError,AttributeError,OverflowError,RecursionError) as exc:p.exit(1,f'Operación rechazada: {exc}\n')

if __name__ == '__main__':main()
