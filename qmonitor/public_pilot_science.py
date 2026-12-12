"""Private, read-only descriptive indicators from the signed public TLS pilot."""
from collections import Counter, defaultdict
from datetime import timedelta
from . import campaign, public_tls_pilot as p, advanced_science as s, algorithm_intelligence as alg


def _select(cat, rows, cut, days=30):
    if type(days) is not int or not 1 <= days <= 365:
        raise ValueError('Ventana 1–365 días')
    domains = {r['domain'] for r in cat['enabled']}
    candidates = defaultdict(list)
    quality = Counter()
    for r in rows:  # only supplied by verified_history in load()
        host = r['hostname']
        if not campaign.bound(cat, r['catalogue_sha256'], host):
            quality['catalogue_mismatch'] += 1; continue
        if host not in domains:
            quality['outside_catalogue'] += 1; continue
        t = p.utc(r['finished_at'])
        if t > cut:
            quality['future'] += 1; continue
        if t < cut - timedelta(days=days):
            quality['stale'] += 1; continue
        params = r['parameters'] if r['state'] == 'CLASSIFIED' else {}
        x = params.get('key_exchange'); y = params.get('authentication')
        classes = (x if x in s.EXCHANGE else s.UNKNOWN, y if y in s.AUTH else s.UNKNOWN)
        if params.get('verified_handshake') is not True:
            classes = (s.UNKNOWN, s.UNKNOWN)
        candidates[host].append((t, classes, alg.parameters(params, classes)))
        quality['eligible_records'] += 1
    selected = {}; parameters = {}
    for host, records in candidates.items():
        newest = max(r[0] for r in records)
        latest = {(classes, values) for t, classes, values in records if t == newest}
        if len(latest) != 1:
            selected[host] = (s.UNKNOWN, s.UNKNOWN); parameters[host] = (None, None, None)
            quality['conflicting_latest_domains'] += 1
        else:
            selected[host], parameters[host] = next(iter(latest))
    return selected, parameters, quality


def compute(cat, rows, cut, days=30):
    selected, parameters, quality = _select(cat, rows, cut, days)
    domains = {r['domain'] for r in cat['enabled']}
    strata = {k: defaultdict(set) for k in ('country', 'region', 'sector')}
    matrix = defaultdict(set)
    for r in cat['enabled']:
        for k in strata: strata[k][r[k]].add(r['domain'])
        matrix[(r['country'], r['sector'])].add(r['domain'])
    return {'scope':p.SCOPE, 'window_days':days, 'catalogue_sha256':cat['source_sha256'],
            'quality':{k:quality[k] for k in ('catalogue_mismatch','outside_catalogue','future','stale','eligible_records','conflicting_latest_domains')},
            'overall':s.cell(domains, selected), 'algorithm_intelligence':alg.cell(domains, parameters),
            'strata':{k:{v:s.cell(ds, selected) for v, ds in sorted(g.items())} for k,g in strata.items()},
            'country_sector':[{'country':c,'sector':sec,**s.cell(ds,selected)} for (c,sec),ds in sorted(matrix.items())],
            'publication_eligible':False, 'network_calls':0, 'llm_calls':0,
            'limitations':['PILOT_NOT_POPULATION_ESTIMATE','EXACT_CATALOGUE_BINDING','CURRENT_LOCAL_KEY_TRUST','NO_INDEPENDENT_TIMESTAMP','CLIENT_PROFILE_DEPENDENT','NO_ORIGIN_OR_PROVIDER_INFERENCE','NO_PEER_CERTIFICATE_REVOCATION_CHECK','ENDPOINT_NOT_INSTITUTION','SHARED_DOMAINS_NON_ADDITIVE']}


def load(instance, cat, cut, days=30):
    rows, rejected, reserved = p.verified_history(instance)
    return {**compute(cat, rows, cut, days), 'valid_signed_records':len(rows),
            'rejected_records_or_batches':rejected,'reserved_slots':reserved}


def dashboard_cell(cat, rows, cut, country='', sector='', region='', days=30):
    """Apply intersection filters to enabled domain associations; retain original hash."""
    scoped = {**cat, 'enabled': [r for r in cat['enabled']
              if (not country or r['country'] == country)
              and (not sector or r['sector'] == sector)
              and (not region or r['region'] == region)]}
    hosts = {r['domain'] for r in scoped['enabled']}
    return compute(scoped, [r for r in rows if r['hostname'] in hosts], cut, days)['overall']


def dashboard(instance, csv_path, country='', sector='', region=''):
    from . import campaign, attestation, native_ledger
    from . import cryptographic_dashboard as view
    raw = attestation.read_limited(csv_path, campaign.MAX_CSV)
    cat = campaign.catalogue(raw)
    rows, rejected, _ = p.verified_history(instance)
    cut = native_ledger.now()
    return view.build(cat, rows, cut, country, sector, region, names=view.catalogue_names(raw), rejected=rejected)
