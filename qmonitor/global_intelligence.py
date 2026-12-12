"""Private geographical view of verified, source-separated endpoint observations."""
import argparse
import json
import os
from pathlib import Path
from . import advanced_science as s, attestation as a, campaign as c, campaign_evidence as e, core, native_ledger as l, dependency_science as dep

SCHEMA='qmonitor-global-intelligence-v1'
METRICS={'exchange':'PQAI_exchange_observed','authentication':'PQAI_authentication_observed','coverage':'MCI_exchange','auth_coverage':'MCI_authentication','gap':'PQAG_hybrid_with_classical_auth'}
COLORS={'EMPTY':'#383b3e','MISSING':'#465e79','INDETERMINATE':'#8d7956','NOT_APPLICABLE':'#66636e','ZERO':'#636b78','POSITIVE':'#58b5a3'}


def validate(source,metric,days,country,region,sector):
    if source not in ('native','imported') or metric not in METRICS or type(days) is not int or not 1<=days<=365:raise ValueError('Fuente, indicador o ventana inválida')
    if (country and country not in core.ISO_COUNTRIES) or (region and region not in core.REGIONS) or (sector and sector not in core.SECTORS):raise ValueError('Filtro inválido')


def describe(rows,selected,metric):
    domains={r['domain'] for r in rows}; result=s.cell(domains,selected); value=result[METRICS[metric]]
    if not domains:state='EMPTY'
    elif not result['domains_with_recent_record']:state='MISSING'
    elif metric in ('exchange','coverage') and not result['MCI_exchange']['numerator']:state='INDETERMINATE'
    elif metric in ('authentication','auth_coverage') and not result['MCI_authentication']['numerator']:state='INDETERMINATE'
    elif value['percent'] is None:state='NOT_APPLICABLE' if result['MCI_exchange']['numerator'] and not result['exchange']['hybrid'] else 'INDETERMINATE'
    elif value['numerator']==0:state='ZERO'
    else:state='POSITIVE'
    return {'institutions':len(rows),'statistics':result,'value':value,'state':state,'color':COLORS[state]}


def compute(cat,native,imported,cut,source='native',metric='exchange',days=30,country='',region='',sector='',provider_selected=None):
    validate(source,metric,days,country,region,sector)
    rows=cat['enabled']; domains={r['domain'] for r in rows}
    selected,quality=s.select(native if source=='native' else imported,domains,cut,days,source,cat['source_sha256'])
    filtered=[r for r in rows if (not country or r['country']==country) and (not region or r['region']==region) and (not sector or r['sector']==sector)]
    # Fixed map/table reference: all catalogue countries, even when filtered out.
    countries={k:describe([r for r in filtered if r['country']==k],selected,metric) for k in sorted({r['country'] for r in rows})}
    regions={k:describe([r for r in filtered if r['region']==k],selected,metric) for k in core.REGIONS if any(r['region']==k for r in rows)}
    matrix={k:{sk:describe([r for r in filtered if r['country']==k and r['sector']==sk],selected,metric) for sk in core.SECTORS} for k in countries}
    summary=describe(filtered,selected,metric)
    return {'schema':SCHEMA,'as_of_utc':l.iso(cut),'catalogue_sha256':cat['source_sha256'],'window_days':days,'source':source,'metric':metric,'filters':{'country':country,'region':region,'sector':sector},'catalogue_institutions':len(rows),'catalogue_domains':len(domains),'summary':summary,'countries':countries,'regions':regions,'matrix':matrix,'record_quality_global':quality,'provider':dep.cell({r['domain'] for r in filtered},provider_selected) if source=='native' and provider_selected is not None else None,'publication_enabled':False,'network_calls':0,'llm_calls':0}


def load(instance,csv_path,source='native',metric='exchange',days=30,country='',region='',sector=''):
    validate(source,metric,days,country,region,sector)
    cat=c.catalogue(a.read_limited(csv_path,c.MAX_CSV));cut=l.now();provider_selected=None
    native=l.history(instance/'native-ledger',instance/'attestation') if source=='native' else []
    imported=e.history(instance,cat) if source=='imported' else []
    if source=='native':
        rp,pin=dep.configured_registry(instance)
        reg=dep.registry(a.read_limited(rp,dep.LIMIT),pin) if rp is not None else None
        provider_selected,_=dep.select(dep.verified_rows(instance),{r['domain'] for r in cat['enabled']},cut,days,reg)
    return compute(cat,native,imported,cut,source,metric,days,country,region,sector,provider_selected)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('command',choices=['status']);p.add_argument('--csv',default='examples/institutions.csv');p.add_argument('--source',choices=['native','imported'],default='native');p.add_argument('--metric',choices=list(METRICS),default='exchange');p.add_argument('--days',type=int,default=30);p.add_argument('--country',default='');p.add_argument('--region',default='');p.add_argument('--sector',default='');v=p.parse_args()
    try:
        if os.environ.get('QMONITOR_MODE','research')!='research':raise ValueError('Solo research')
        root=Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance'))
        info=load(root,v.csv,v.source,v.metric,v.days,v.country,v.region,v.sector)
        print(json.dumps(info,ensure_ascii=False,indent=2,allow_nan=False))
    except (ValueError,OSError,KeyError,TypeError,AttributeError,OverflowError,RecursionError) as exc:p.exit(1,f'Operación rechazada: {exc}\n')

if __name__=='__main__':main()
