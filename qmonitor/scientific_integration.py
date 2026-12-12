"""Read-only private inventory and explicit local exclusion of signed observations."""
import argparse
from collections import Counter, defaultdict
from contextlib import closing
from datetime import timedelta, date
import json
import os
from pathlib import Path
import re
import sqlite3
from . import attestation as a, campaign as c, campaign_evidence as e, native_ledger as l, core, monitor, document_acquisition as d, collect, advanced_science as s, evidence_revocation as rev

from . import algorithm_intelligence as algorithms, public_pilot_science

SCHEMA='qmonitor-integrated-evidence-v1'
CONTROL_HOSTS=frozenset({'i-314.com'})


def documentary(instance,cat,cut):
    path=instance/'research.sqlite3'; counts=Counter(); claims=Counter(); docs=set(); qualified=defaultdict(set); qualified_specific=set()
    if not path.exists():return {'database_present':False,'states':{},'claims':{},'linked_institutions':0,'metrics':documentary_metrics(cat,{},set())}
    identities={r['id']:r for r in cat['enabled']}
    try: policy=collect.load_policy(instance)
    except (ValueError,OSError,TypeError,AttributeError,KeyError): policy=None
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.row_factory=sqlite3.Row; monitor.check_research(db)
        rows=db.execute('''SELECT e.*,i.domain,i.country,i.sector,i.region,i.enabled,r.decision,r.reviewed_at FROM evidence e JOIN institutions i ON i.id=e.institution_id LEFT JOIN reviews r ON r.id=(SELECT max(id) FROM reviews WHERE evidence_id=e.id)''')
        for r in rows:
            if r['claim'] not in ('DEPLOYMENT_REPORTED','PILOT','PLANNED','RESEARCH_PARTICIPATION'):
                counts['other_legacy_evidence']+=1;continue
            counts['documentary_records']+=1
            try:
                if core.digest({k:r[k] for k in core.EV_FIELDS})!=r['digest']:raise ValueError('digest')
                obs=date.fromisoformat(r['observed_on']); imp=l.time_value(r['imported_at'])
                if obs>cut.date() or imp>cut:counts['future']+=1;continue
                if not r['decision']:counts['pending_review']+=1;continue
                if l.time_value(r['reviewed_at'])>cut:counts['future']+=1;continue
                if r['decision']!='APPROVED':counts['rejected']+=1;continue
                if (cut.date()-obs).days>core.DOC_DAYS:counts['stale']+=1;continue
                match=identities.get(r['institution_id'])
                if not r['enabled'] or not match or any(match[k]!=r[k] for k in ('domain','country','sector','region')):counts['outside_catalogue']+=1;continue
                m=re.search(r' \| DOC-ID ([a-f0-9]{64})\Z',r['scope'])
                if not m:counts['approved_unlinked']+=1;continue
                report,raw=d.load(d.private_dir(instance/'document-acquisition'),m[1]); inst=report['institution']
                if (inst['id'],inst['domain'],inst['country'],report['source_ref'],report['observed_on'])!=(r['institution_id'],r['domain'],r['country'],r['source_ref'],r['observed_on']) or r['excerpt'] not in raw.decode('utf-8-sig') or not r['excerpt'].strip():raise ValueError('binding')
                counts['approved_archive_linked']+=1;claims[r['claim']]+=1;docs.add(r['institution_id'])
                # Separate current-policy documentary indicators; never used by TLS metrics.
                if core.ALGORITHMS.get(r['algorithm']) not in ('HYBRID','PQC_KEM','PQC_SIG','DOCUMENTARY_UNSPECIFIED'):
                    counts['metric_non_pqc']+=1;continue
                try:
                    if policy is None: raise ValueError('policy unavailable')
                    approved=d.policy_allows_existing(instance/'document-acquisition',report,policy)
                    if approved['license_ref']!=r['license_ref']:raise ValueError('license changed')
                except (ValueError,OSError,TypeError,KeyError,AttributeError,RecursionError):counts['metric_policy_unconfirmed']+=1;continue
                if r['claim']=='RESEARCH_PARTICIPATION' and (r['algorithm']!='PQC_UNSPECIFIED' or r['function']!='UNSPECIFIED' or r['attribution']!='UNKNOWN'):
                    counts['metric_non_pqc']+=1;continue
                qualified[r['claim']].add(r['institution_id'])
                if r['algorithm']!='PQC_UNSPECIFIED':qualified_specific.add(r['institution_id'])
            except (ValueError,OSError,KeyError,TypeError,AttributeError,OverflowError,RecursionError):counts['integrity_or_link_failed']+=1
    return {'database_present':True,'states':dict(sorted(counts.items())),'claims':dict(sorted(claims.items())),'linked_institutions':len(docs),'metrics':documentary_metrics(cat,qualified,qualified_specific)}


def documentary_metrics(cat, qualified, specific):
    """Non-exclusive institution counts; documentation coverage, never adoption."""
    claim_types=('DEPLOYMENT_REPORTED','PILOT','PLANNED','RESEARCH_PARTICIPATION')
    any_ids=set().union(*(qualified.get(k,set()) for k in claim_types))
    def cell(ids):
        n=len(ids);covered=len(ids&any_ids)
        return {'institutions':n,'with_eligible_documentary_evidence':covered,
                'without_eligible_documentary_evidence':n-covered,
                'documentary_coverage':s.ratio(covered,n),
                'claims':{k:len(ids&qualified.get(k,set())) for k in claim_types},
                'with_named_pqc_algorithm':len(ids&specific&any_ids)}
    groups={dim:defaultdict(set) for dim in ('region','country','sector')};matrix=defaultdict(set)
    for r in cat['enabled']:
        for dim in groups:groups[dim][r[dim]].add(r['id'])
        matrix[(r['country'],r['sector'])].add(r['id'])
    return {'schema':'qmonitor-documentary-coverage-v2','window_days':core.DOC_DAYS,
            'overall':cell({r['id'] for r in cat['enabled']}),
            'strata':{dim:{k:cell(ids) for k,ids in sorted(g.items())} for dim,g in groups.items()},
            'country_sector':[{'country':c,'sector':sec,**cell(ids)} for (c,sec),ids in sorted(matrix.items())],
            'limitations':['CURRENT_LOCAL_POLICY_AND_REVIEW','ARCHIVE_LINK_NOT_SOURCE_AUTHENTICATION','CLAIMS_OVERLAP','DOCUMENTARY_COVERAGE_NOT_ADOPTION','NO_TLS_INFERENCE','NO_POPULATION_ESTIMATE','PRIVATE_NOT_APPROVED_FOR_PUBLICATION']}


def technical_strata(cat, selected):
    """Endpoint-level strata, deduplicated within cells, not additive across cells."""
    groups={dim:defaultdict(set) for dim in ('region','country','sector')}
    matrix=defaultdict(set)
    for r in cat['enabled']:
        for dim in groups: groups[dim][r[dim]].add(r['domain'])
        matrix[(r['country'],r['sector'])].add(r['domain'])
    return {'strata':{dim:{k:s.cell(ds,selected) for k,ds in sorted(g.items())} for dim,g in groups.items()},
            'country_sector':[{'country':country,'sector':sector,**s.cell(ds,selected)} for (country,sector),ds in sorted(matrix.items())],
            'limitations':['ENDPOINT_NOT_INSTITUTION','SHARED_DOMAINS_NON_ADDITIVE','DESCRIPTIVE_NONPROBABILITY_SAMPLE','NO_POOLED_ADOPTION']}


def control_cohort(cat,native,cut,days):
    """Fixed own-domain control; never infer or enlarge the institutional catalogue."""
    if type(days) is not int or not 1<=days<=365: raise ValueError('Ventana 1–365 días')
    overlap=CONTROL_HOSTS & {r['domain'] for r in cat['enabled']}
    hosts=CONTROL_HOSTS-overlap
    rows=[r for r in native if r.get('hostname') in hosts]
    selected,quality=s.select(rows,hosts,cut,days,'native',cat['source_sha256'])
    return {'scope':'PRIVATE_CONTROL_COHORT_ONLY','configured_domains':sorted(CONTROL_HOSTS),
            'excluded_catalogue_overlap':sorted(overlap),'domains':sorted(hosts),
            'records':len(rows),'quality':quality,'classification':selected,'metrics':s.cell(hosts,selected),
            'algorithm_intelligence':algorithms.compute(rows,hosts,cut,days,'native',cat['source_sha256']),
            'publication_eligible':False,'limitations':['CONTROL_NOT_INSTITUTIONAL_SAMPLE','CURRENT_LOCAL_TRUST','UNTRUSTED_OBSERVATION_TIMESTAMPS','NO_ORIGIN_OR_PROVIDER_INFERENCE']}


def inventory(cat,native,imported,cut,days=30):
    if type(days) is not int or not 1<=days<=365:raise ValueError('Ventana 1–365 días')
    domains={r['domain'] for r in cat['enabled']}; sources={}; selections={}
    for name,rows in [('native',native),('imported',imported)]:
        selected,quality=s.select(rows,domains,cut,days,name,cat['source_sha256']);selections[name]=selected
        sources[name]={'records':len(rows),'individually_excluded':sum(r.get('local_evidence_revoked') is True for r in rows),'quality':quality,'overall':s.cell(domains,selected),**technical_strata(cat,selected),'algorithm_intelligence':algorithms.compute(rows,domains,cut,days,name,cat['source_sha256'])}
    common=set(selections['native'])&set(selections['imported']); discordance=Counter()
    for host in common:
        for j,(dim,allowed) in enumerate((('exchange',s.EXCHANGE),('authentication',s.AUTH))):
            x,y=selections['native'][host][j],selections['imported'][host][j]
            if x in allowed and y in allowed:discordance[dim+'_comparable']+=1;discordance[dim+'_different']+=int(x!=y)
    return {'schema':SCHEMA,'as_of_utc':l.iso(cut),'window_days':days,'catalogue_sha256':cat['source_sha256'],'institutions':len(cat['enabled']),'domains':len(domains),'sources':sources,'control_cohort':control_cohort(cat,native,cut,days),'cross_source':{'overlapping_domains':len(common),**{k:discordance[k] for k in ('exchange_comparable','exchange_different','authentication_comparable','authentication_different')}},'publication_enabled':False,'network_calls':0,'llm_calls':0,'limitations':['CURRENT_LOCAL_TRUST','DIFFERENT_OBSERVATION_TIMES_MAY_EXPLAIN_DISCORDANCE','NO_POOLED_ADOPTION','DOCUMENTARY_CLAIMS_NOT_HANDSHAKES','NO_AUTOMATIC_PUBLICATION']}


def load(instance,csv_path,as_of=None,days=30):
    cat=c.catalogue(a.read_limited(csv_path,c.MAX_CSV));cut=as_of if as_of is not None else l.now()
    result=inventory(cat,l.history(instance/'native-ledger',instance/'attestation',include_algorithms=True),e.history(instance,cat),cut,days)
    result['documentary']=documentary(instance,cat,cut)
    result['public_tls_pilot']=public_pilot_science.load(instance,cat,cut,days)
    return result


def exclude(instance,cat,source,ident,reviewer,reason,confirmed=False):
    if confirmed is not True:raise ValueError('Confirmación explícita requerida')
    p=rev.marker(instance,source,ident);reviewer=l.text(reviewer);reason=l.text(reason)
    # Same source lock used by signing/publishing. No record or key deletion.
    store=instance/('native-ledger' if source=='native' else 'campaign-evidence')
    if not (store/'records').is_dir():raise ValueError('Evidencia no encontrada')
    with a.locked(store):
        rows=l.history(instance/'native-ledger',instance/'attestation') if source=='native' else e.history(instance,cat)
        field='report_sha256' if source=='native' else 'record_id'
        if not any(r.get(field)==ident for r in rows):raise ValueError('Evidencia no encontrada')
        with a.locked(p.parent):
            a.write_atomic(p,a.canonical({'schema':1,'source':source,'id':ident,'reviewer':reviewer,'reason':reason,'excluded_at':l.iso(l.now()),'decision':'EXCLUDED_LOCAL'}))
    return {'id':ident,'source':source,'state':'EXCLUDED_LOCAL','existing_publications_unchanged':True}


def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True)
    q=sub.add_parser('status');q.add_argument('--csv',default='examples/institutions.csv');q.add_argument('--days',type=int,default=30)
    q=sub.add_parser('exclude');q.add_argument('--csv',default='examples/institutions.csv');q.add_argument('--source',choices=('native','imported'),required=True);q.add_argument('--id',required=True);q.add_argument('--reviewer',required=True);q.add_argument('--reason',required=True);q.add_argument('--confirm-exclude',action='store_true')
    v=p.parse_args()
    try:
        if os.environ.get('QMONITOR_MODE','research')!='research':raise ValueError('Solo research')
        root=Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance'))
        if v.cmd=='status':r=load(root,v.csv,days=v.days)
        else:r=exclude(root,c.catalogue(a.read_limited(v.csv,c.MAX_CSV)),v.source,v.id,v.reviewer,v.reason,v.confirm_exclude)
        print(json.dumps(r,ensure_ascii=False,indent=2,allow_nan=False))
    except (ValueError,OSError,KeyError,TypeError,AttributeError,OverflowError,RecursionError,sqlite3.Error) as exc:p.exit(1,f'Operación rechazada: {exc}\n')

if __name__=='__main__':main()
