"""Private descriptive concentration of reviewed IP-range associations; offline only."""
import argparse
import ipaddress
import json
import math
import os
from collections import Counter, defaultdict
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlsplit
from . import advanced_science as s, attestation as a, campaign as c, native_ledger as l, field_observation as f

SCHEMA = 'qmonitor-network-concentration-v1'
LIMIT = 2_000_000
STATES = ('MATCH','NO_MATCH','CONFLICT','NO_REGISTRY','OUTSIDE_REGISTRY_VALIDITY','INCONCLUSIVE','MISSING')


def registry(raw, expected):
    if not isinstance(expected,str) or not a.HEX.fullmatch(expected) or a.sha(raw)!=expected:
        raise ValueError('SHA-256 del registro no coincide')
    obj=a.parse(raw)
    if not isinstance(obj,dict) or set(obj)!={'schema','reviewer','license_ref','source_url','valid_from','valid_until','ranges'} or type(obj['schema']) is not int or obj['schema']!=1:
        raise ValueError('Registro inválido')
    l.text(obj['reviewer']);l.text(obj['license_ref'])
    u=urlsplit(obj['source_url'])
    if u.scheme!='https' or not u.hostname or u.username or u.password:raise ValueError('Fuente HTTPS requerida')
    start,end=l.time_value(obj['valid_from']),l.time_value(obj['valid_until'])
    if not start<end<=start+timedelta(days=90):raise ValueError('Vigencia de registro inválida')
    if not isinstance(obj['ranges'],list) or not 1<=len(obj['ranges'])<=20000:raise ValueError('Rangos inválidos')
    ranges=set()
    for item in obj['ranges']:
        if not isinstance(item,dict) or set(item)!={'provider','cidr'}:raise ValueError('Rango inválido')
        provider=l.text(item['provider'])
        if provider!=item['provider'] or any(ord(x)<32 for x in provider):raise ValueError('Etiqueta canónica requerida')
        net=ipaddress.ip_network(item['cidr'],strict=True)
        f.public_address(str(net.network_address));f.public_address(str(net.broadcast_address))
        ranges.add((provider,net))
    return {'sha256':expected,'start':start,'end':end,'ranges':tuple(sorted(ranges,key=lambda x:(x[0],str(x[1]))))}


def classify(row,t,reg):
    if row.get('verified_handshake') is not True:return ('INCONCLUSIVE',None,False)
    hybrid=row.get('key_exchange')=='HYBRID_PQC_OBSERVED'
    if reg is None:return ('NO_REGISTRY',None,hybrid)
    if not reg['start']<=t<=reg['end']:return ('OUTSIDE_REGISTRY_VALIDITY',None,hybrid)
    try:ip=ipaddress.ip_address(f.public_address(row['selected_address']))
    except (ValueError,KeyError,TypeError):return ('INCONCLUSIVE',None,hybrid)
    providers={name for name,net in reg['ranges'] if ip.version==net.version and ip in net}
    if len(providers)==1:return ('MATCH',next(iter(providers)),hybrid)
    return ('CONFLICT' if providers else 'NO_MATCH',None,hybrid)


def select(rows,domains,as_of,days,reg):
    groups=defaultdict(list);quality=Counter()
    for row in rows:
        if row.get('local_evidence_revoked') or row.get('signature')!='VALID' or row.get('local_key_status') not in ('ACTIVE','RETIRED') or row.get('local_authorization_revoked') is not False:
            quality['excluded_integrity_or_scope']+=1;continue
        host=row.get('hostname')
        if host not in domains:quality['outside_scope']+=1;continue
        try:t=l.time_value(row['observed_at'])
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError):quality['invalid_time']+=1;continue
        if not as_of-timedelta(days=days)<=t<=as_of:quality['outside_window']+=1;continue
        groups[host].append((t,classify(row,t,reg)));quality['eligible_records']+=1
    selected={}
    for host,items in groups.items():
        latest=max(t for t,_ in items);values={v for t,v in items if t==latest}
        if len(values)>1:
            quality['latest_conflicts']+=1;selected[host]=('CONFLICT',None,False)
        else:selected[host]=next(iter(values))
    return selected,{k:quality[k] for k in ('excluded_integrity_or_scope','outside_scope','invalid_time','outside_window','eligible_records','latest_conflicts')}


def concentration(counts):
    n=sum(counts.values());shares=sorted(counts.items(),key=lambda x:(-x[1],x[0]));p=[v/n for _,v in shares] if n else []
    entropy=-sum(x*math.log2(x) for x in p) if n else None
    return {'matched_domains':n,'distinct_provider_labels':len(shares),'hhi_10000':round(10000*sum(x*x for x in p),4) if n else None,
            'shannon_bits':round(entropy,6) if n else None,'effective_provider_labels':round(2**entropy,6) if n else None,
            'cr1':s.ratio(shares[0][1] if n else 0,n),'cr3':s.ratio(sum(v for _,v in shares[:3]),n),
            'shares':[{'provider_label':k,'domains':v,'share':s.ratio(v,n)} for k,v in shares]}


def cell(domains,selected):
    states=Counter();all_matches=Counter();hybrid_matches=Counter();hybrid=0
    for host in domains:
        state,provider,pqc=selected.get(host,('MISSING',None,False));states[state]+=1;hybrid+=int(pqc)
        if state=='MATCH':
            all_matches[provider]+=1
            if pqc:hybrid_matches[provider]+=1
    return {'domains':len(domains),'states':{k:states[k] for k in STATES},'association_coverage':s.ratio(states['MATCH'],len(domains)),
            'hybrid_observed_domains':hybrid,'hybrid_association_coverage':s.ratio(sum(hybrid_matches.values()),hybrid),
            'all_matched':concentration(all_matches),'hybrid_matched':concentration(hybrid_matches)}


def compute(cat,rows,as_of,days=30,reg=None):
    if type(days) is not int or not 1<=days<=365:raise ValueError('Ventana: 1–365 días')
    as_of=l.time_value(l.iso(as_of));domains={r['domain'] for r in cat['enabled']};pilot=set(f.TARGETS)-domains
    selected,quality=select(rows,domains|pilot,as_of,days,reg)
    strata={}
    for dim in ('region','country','sector'):
        groups=defaultdict(set)
        for row in cat['enabled']:groups[row[dim]].add(row['domain'])
        strata[dim]={k:cell(v,selected) for k,v in sorted(groups.items())}
    return {'schema':SCHEMA,'as_of_utc':l.iso(as_of),'window_days':days,'catalogue_sha256':cat['source_sha256'],'enabled_institutions':len(cat['enabled']),
            'registry_sha256':reg['sha256'] if reg else None,'registry_valid_from':l.iso(reg['start']) if reg else None,'registry_valid_until':l.iso(reg['end']) if reg else None,
            'catalogue':cell(domains,selected),'pilot_outside_catalogue':cell(pilot,selected),'strata':strata,'quality':quality,
            'publication_enabled':False,'network_execution_enabled':False,'llm_calls':0,'limitations':['IP_RANGE_ASSOCIATION_ONLY','NO_PQC_DEPLOYMENT_ATTRIBUTION','NO_ORIGIN_OR_INSTITUTION_INFERENCE','NO_SOVEREIGNTY_SCORE','NO_MARKET_SHARE_ESTIMATE','CONDITIONAL_ON_MATCHED_DOMAINS','NO_IMPORTED_OR_DOCUMENTARY_POOLING','CURRENT_LOCAL_TRUST','UNTRUSTED_OBSERVATION_TIMESTAMPS','REGISTRY_REVIEW_ASSERTED_NOT_INDEPENDENTLY_VERIFIED','NONPROBABILITY_SAMPLE']}


def verified_rows(instance):
    root=instance/'native-ledger';folder=root/'records';keyroot=instance/'attestation'
    if not folder.exists():return []
    rows=[]
    for path in sorted(a.private_dir(folder,False).glob('*.json')):
        if not a.HEX.fullmatch(path.stem):continue
        try:
            raw=a.private_read(path,a.MAX_BUNDLE);r=l.local_verify(raw,keyroot)
            if r['report_sha256']!=path.stem:raise ValueError('Nombre no coincide')
            artifact=a.parse(a.unb64(a.parse(raw)['artifact_b64']));report=a.parse(a.unb64(artifact['report_b64']))
            r['local_authorization_revoked']=(root/'revocations'/l.ref_file(artifact['authorization']['reference'])).exists()
            from . import evidence_revocation as rev
            r['local_evidence_revoked']=rev.excluded(instance,'native',path.stem)
            r['selected_address']=report['selected_address'];rows.append(r)
        except (ValueError,OSError,TypeError,KeyError,AttributeError,OverflowError,RecursionError):rows.append({'signature':'UNVERIFIED'})
    return rows


def load(instance,csv_path,as_of=None,days=30,registry_path=None,expected_registry_sha256=None):
    if (registry_path is None)!=(expected_registry_sha256 is None):raise ValueError('Registro y huella deben proporcionarse juntos')
    reg=registry(a.read_limited(registry_path,LIMIT),expected_registry_sha256) if registry_path is not None else None
    cat=c.catalogue(a.read_limited(csv_path,c.MAX_CSV))
    return compute(cat,verified_rows(instance),as_of if as_of is not None else l.now(),days,reg)


def configured_registry(instance):
    # Fixed local path; explicit pinned hash from operator environment. Never fetch.
    pin=os.environ.get('QMONITOR_PROVIDER_REGISTRY_SHA256')
    return (instance/'provider-ranges.json',pin) if pin is not None else (None,None)


def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True)
    q=sub.add_parser('status');q.add_argument('--csv',default='examples/institutions.csv');q.add_argument('--days',type=int,default=30);q.add_argument('--as-of');q.add_argument('--registry');q.add_argument('--expect-registry-sha256')
    v=p.parse_args()
    try:
        if os.environ.get('QMONITOR_MODE','research')!='research':raise ValueError('Solo research')
        instance=Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance'));now=l.now();cut=l.time_value(v.as_of) if v.as_of else now
        if cut>now:raise ValueError('Fecha de corte futura')
        rp,pin=(v.registry,v.expect_registry_sha256) if v.registry is not None or v.expect_registry_sha256 is not None else configured_registry(instance)
        print(json.dumps(load(instance,v.csv,cut,v.days,rp,pin),ensure_ascii=False,indent=2,allow_nan=False))
    except (ValueError,OSError,TypeError,KeyError,AttributeError,OverflowError,RecursionError) as exc:p.exit(1,f'Operación rechazada: {exc}\n')

if __name__=='__main__':main()
