"""Private paired-window descriptive TLS change analysis; no network or publication."""
import argparse
import json
import os
from collections import Counter, defaultdict
from datetime import timedelta
from pathlib import Path
from . import advanced_science as s, attestation as a, campaign as c, campaign_evidence as e, native_ledger as l

SCHEMA = 'qmonitor-paired-temporal-indicators-v1'
MISSING = 'MISSING'
STATES = (MISSING, s.UNKNOWN, 'CLASSICAL_OBSERVED', 'PQC_OBSERVED')


def split(rows, start, midpoint, end):
    old, recent = [], []
    q = Counter()
    for r in rows:
        try:
            t = l.time_value(r['observed_at'])
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
            q['invalid_or_missing_time'] += 1
            continue
        if t < start:
            q['before_window'] += 1
        elif t > end:
            q['after_cutoff'] += 1
        elif t < midpoint:
            old.append(r)
        else:
            recent.append(r)
    return old, recent, {k:q[k] for k in ('invalid_or_missing_time','before_window','after_cutoff')}


def dimension(domains, old, recent, index, positive, days):
    def state(selected, host):
        if host not in selected:
            return MISSING
        v = selected[host][index]
        return 'PQC_OBSERVED' if v == positive else v
    matrix = {x:{y:0 for y in STATES} for x in STATES}
    for host in domains:
        matrix[state(old,host)][state(recent,host)] += 1
    classic, pqc = STATES[2:]
    gain, loss = matrix[classic][pqc], matrix[pqc][classic]
    stable_c, stable_p = matrix[classic][classic], matrix[pqc][pqc]
    paired = gain + loss + stable_c + stable_p
    n = len(domains)
    # Equal denominator in both windows. Rates are descriptive net differences,
    # not time-to-event, hazard, or a population migration estimate.
    delta = round(100*(gain-loss)/paired,4) if paired else None
    return {'matrix':matrix,'catalogue_domains':n,'paired_conclusive':paired,
            'unpaired_or_indeterminate':n-paired,'paired_coverage':s.ratio(paired,n),
            'classical_to_pqc':gain,'pqc_to_classical':loss,
            'stable_classical':stable_c,'stable_pqc':stable_p,
            'baseline_pqc_paired':s.ratio(stable_p+loss,paired),
            'recent_pqc_paired':s.ratio(stable_p+gain,paired),
            'gain_among_baseline_classical':s.ratio(gain,stable_c+gain),
            'loss_among_baseline_pqc':s.ratio(loss,stable_p+loss),
            'net_change_percentage_points':delta,
            'net_change_pp_per_30_days':round(100*(gain-loss)*30/(paired*days),4) if paired else None}


def cell(domains, old, recent, days):
    return {'exchange':dimension(domains,old,recent,0,'HYBRID_PQC_OBSERVED',days),
            'authentication':dimension(domains,old,recent,1,'ML_DSA_OBSERVED',days)}


def compute(cat, native, imported, as_of, days=30):
    if type(days) is not int or not 1 <= days <= 180:
        raise ValueError('Ventana individual: 1–180 días')
    as_of = l.time_value(l.iso(as_of))
    mid = as_of-timedelta(days=days)
    start = mid-timedelta(days=days)
    domains = {r['domain'] for r in cat['enabled']}
    strata = {}
    for dim in ('region','country','sector'):
        groups = defaultdict(set)
        for r in cat['enabled']:
            groups[r[dim]].add(r['domain'])
        strata[dim] = dict(sorted(groups.items()))
    # Separate imported provenance categories. Unknown kinds cannot enter either.
    imported = list(imported)
    kinds = ('OWNER_SUPPLIED','AUTHORIZED_OPERATOR_SUPPLIED')
    result = {'schema':SCHEMA,'as_of_utc':l.iso(as_of),'window_days':days,
              'baseline_start_utc':l.iso(start),'recent_start_utc':l.iso(mid),
              'catalogue_sha256':cat['source_sha256'],'unique_domains':len(domains),
              'enabled_institutions':len(cat['enabled']),
              'excluded_imported_unknown_provenance':sum(r.get('source_kind') not in kinds for r in imported),
              'sources':{},'publication_enabled':False,'network_execution_enabled':False,'llm_calls':0,
              'limitations':['PAIRED_DESCRIPTIVE_NONPROBABILITY_SAMPLE','FIXED_CURRENT_CATALOGUE','CURRENT_LOCAL_VERIFICATION_STATE','UNTRUSTED_OBSERVATION_TIMESTAMPS','NO_EVENT_TIME_OR_CAUSAL_INFERENCE','PROFILE_OBSERVATION_NOT_SUPPORT_TEST','NO_PROVIDER_OR_ORIGIN_INFERENCE','IMPORTED_ASSERTIONS_NOT_NATIVE_CAPTURE','NO_POOLED_RATE','NO_POPULATION_ESTIMATE']}
    for name, source, rows in [('native','native',native),('imported_owner','imported',[r for r in imported if r.get('source_kind')==kinds[0]]),('imported_operator','imported',[r for r in imported if r.get('source_kind')==kinds[1]])]:
        old, recent, q = split(rows,start,mid,as_of)
        # The explicit split gives a nonoverlapping half-open baseline, and
        # selects only the latest record per domain even if inconclusive.
        before, bq = s.select(old,domains,mid,days,source,cat['source_sha256'])
        after, aq = s.select(recent,domains,as_of,days,source,cat['source_sha256'])
        result['sources'][name] = {'overall':cell(domains,before,after,days),
            'time_quality':q,'baseline_quality':bq,'recent_quality':aq,
            'strata':{dim:{k:cell(ds,before,after,days) for k,ds in groups.items()} for dim,groups in strata.items()}}
    return result


def load(instance, csv_path, as_of=None, days=30):
    cat = c.catalogue(a.read_limited(csv_path,c.MAX_CSV))
    return compute(cat,l.history(instance/'native-ledger',instance/'attestation'),e.history(instance,cat),as_of if as_of is not None else l.now(),days)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='cmd',required=True)
    q = sub.add_parser('status');q.add_argument('--csv',default='examples/institutions.csv');q.add_argument('--days',type=int,default=30);q.add_argument('--as-of')
    v = p.parse_args()
    try:
        if os.environ.get('QMONITOR_MODE','research') != 'research':raise ValueError('Solo research')
        instance = Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance'))
        now = l.now();as_of = l.time_value(v.as_of) if v.as_of else now
        if as_of > now:raise ValueError('Fecha de corte futura')
        print(json.dumps(load(instance,v.csv,as_of,v.days),ensure_ascii=False,indent=2,allow_nan=False))
    except (ValueError,OSError,KeyError,TypeError,AttributeError,OverflowError,RecursionError) as exc:p.exit(1,f'Operación rechazada: {exc}\n')

if __name__ == '__main__':main()
