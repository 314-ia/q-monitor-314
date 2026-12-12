"""Read-only presentation of verified TLS observations, never an institutional deployment claim."""
import csv
import io
from collections import Counter, defaultdict
from datetime import timedelta
from . import campaign, public_pilot_science as science, advanced_science as s, algorithm_intelligence as alg, public_tls_pilot as p, native_ledger as ledger, core


def catalogue_names(raw):
    return {r['institution_id']: r['institution_name'] for _,r in core.rows_csv(raw,core.REG_FIELDS)}


def enriched_cell(domains, selected):
    v = s.cell(domains, selected)
    v['hybrid_catalogue'] = s.ratio(v['exchange']['hybrid'], v['domains'])
    v['unknown_exchange'] = v['domains'] - v['MCI_exchange']['numerator']
    v['any_pqc_count'] = sum(1 for d in domains if d in selected and (selected[d][0] == 'HYBRID_PQC_OBSERVED' or selected[d][1] == 'ML_DSA_OBSERVED'))
    v['any_pqc_catalogue'] = s.ratio(v['any_pqc_count'], v['domains'])
    return v


def build(cat, rows, cut, country='', sector='', region='', *, names=None, rejected=0, days=30):
    names = names or {}
    associations = [r for r in cat['enabled'] if (not country or r['country']==country) and (not sector or r['sector']==sector) and (not region or r['region']==region)]
    scoped = {**cat, 'enabled':associations}
    domains = {r['domain'] for r in associations}
    selected, parameters, quality = science._select(scoped, [r for r in rows if r['hostname'] in domains], cut, days)
    # Certificate details come only from the same newest eligible observation.
    # Equal-time disagreement in certificate or record content suppresses details.
    latest = {}
    for r in rows:
        host = r['hostname']
        if host not in selected or not campaign.bound(cat, r['catalogue_sha256'], host): continue
        when = p.utc(r['finished_at'])
        if not cut-timedelta(days=days) <= when <= cut: continue
        previous = latest.get(host)
        if previous is None or when > previous[0]: latest[host] = (when, r)
        elif when == previous[0] and previous[1] != r: latest[host] = (when, None)
    groups = defaultdict(list)
    for a in associations: groups[a['domain']].append(a)
    entries = []
    for host, aa in sorted(groups.items()):
        x,y = selected.get(host,(s.UNKNOWN,s.UNKNOWN))
        group,sig,cipher = parameters.get(host,(None,None,None))
        when,r = latest.get(host,(None,None))
        cert = (r.get('inspection') or {}) if r and r['state']=='CLASSIFIED' and r.get('parameters',{}).get('verified_handshake') is True and x in s.EXCHANGE and y in s.AUTH else {}
        entries.append({'domain':host,'names':sorted({names.get(a['id'],a['id']) for a in aa}),
            'institution_ids':sorted({a['id'] for a in aa}),'countries':sorted({a['country'] for a in aa}), 'sectors':sorted({a['sector'] for a in aa}),
            'exchange':x,'authentication':y,'group':group,'signature':sig,'cipher':cipher,
            'observed_at':ledger.iso(when) if when else None,'state':r['state'] if r else ('AMBIGUOUS' if when else 'NO_RECENT_RECORD'),
            'certificate_sha256':r.get('certificate_sha256') if cert else None,
            'subject_key':(cert.get('subject_public_key') or {}).get('algorithm'), 'issuer_signature':(cert.get('issuer_signature_algorithm') or {}).get('algorithm'),
            'not_before':cert.get('not_before_utc'),'not_after':cert.get('not_after_utc')})
    dimensions = {}
    for dim in ('country','region','sector'):
        dd = defaultdict(set)
        for a in associations: dd[a[dim]].add(a['domain'])
        dimensions[dim] = {k:enriched_cell(ds,selected) for k,ds in sorted(dd.items())}
    # Sort observed rates first, unknowns last; show denominator and coverage.
    for dim, cells in dimensions.items():
        dimensions[dim] = dict(sorted(cells.items(), key=lambda item: (item[1]['PQAI_exchange_observed']['percent'] is None, -(item[1]['PQAI_exchange_observed']['percent'] or 0), -item[1]['MCI_exchange']['numerator'], item[0])))
    # Country × industry: respect all current filters. Shared domains non-additive.
    matrix = defaultdict(set)
    for a in associations: matrix[a['country'],a['sector']].add(a['domain'])
    cell = enriched_cell(domains,selected)
    linked = sum(1 for a in associations if selected.get(a['domain'],(None,None))[0]=='HYBRID_PQC_OBSERVED' or selected.get(a['domain'],(None,None))[1]=='ML_DSA_OBSERVED')
    return {'cell':cell,'as_of_utc':ledger.iso(cut),'window_days':days,'rejected_records_or_batches':rejected,
            'catalogue_sha256':cat['source_sha256'],'institutions':len(associations),'linked_pqc_associations':s.ratio(linked,len(associations)),
            'strata':dimensions,'matrix':{c:{sec:enriched_cell(ds,selected) for (cc,sec),ds in sorted(matrix.items()) if cc==c} for c in dimensions['country']},
            'algorithms':alg.cell(domains,parameters),'entries':entries,
            'unique_certificates':len({e['certificate_sha256'] for e in entries if e['certificate_sha256']}),
            'certificate_algorithms':{k:dict(sorted(Counter(e[k] for e in entries if e[k]).items())) for k in ('subject_key','issuer_signature')},
            'quality':dict(quality),'publication_eligible':False,'network_calls':0,'llm_calls':0}


def matching(entries, query):
    q = query.strip().casefold()
    return [e for e in entries if not q or q in ' '.join([e['domain'],*e['names'],*e['institution_ids']]).casefold()]


def export_csv(view):
    def safe(value):
        if isinstance(value,list): value='; '.join(value)
        if value is None: return ''
        value=str(value)
        return "'"+value if value.lstrip().startswith(('=','+','-','@')) or value.startswith(('\t','\r','\n')) else value
    fields=['domain','names','institution_ids','countries','sectors','state','exchange','authentication','group','signature','cipher','observed_at','certificate_sha256','subject_key','issuer_signature','not_before','not_after']
    extra=['as_of_utc','window_days','catalogue_sha256','publication_eligible','source']
    out=io.StringIO(newline=''); w=csv.writer(out); w.writerow(fields+extra)
    for e in view['entries']:
        w.writerow([safe(e[k]) for k in fields]+[safe(view[k]) for k in extra[:-1]]+['SIGNED_LOCAL_TLS_ENDPOINT'])
    return out.getvalue()
