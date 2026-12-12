"""Offline campaign readiness. No network, executable jobs, approvals or publication."""
import argparse
import hashlib
import json
import os
from collections import Counter, defaultdict
from datetime import timedelta
from pathlib import Path
from . import core, monitor, attestation as a, native_ledger as ledger

MAX_CSV = 4_000_000
MAX_PILOT = 10
SCHEMA = 'qmonitor-campaign-review-v1'


class Lineage:
    """Earlier editions of a catalogue that only grew at the end.

    An earlier edition is a byte prefix of the current file that ends at a line break, so its
    SHA-256 is recomputed from the current file alone: no ledger or declaration is trusted, and
    an edit, removal or reordering of any earlier row leaves no earlier edition at all.
    """
    def __init__(self, raw):
        self._raw=raw; self._ends=None; self._groups={}

    def groups(self, digest):
        """Associations by domain in the earlier edition with this hash, or None if it is not one."""
        if self._ends is None:
            ends={}; h=hashlib.sha256(); start=0
            while True:
                end=self._raw.find(b'\n',start)+1
                if not end: break
                h.update(self._raw[start:end]); start=end
                if end<len(self._raw): ends[h.copy().hexdigest()]=end
            self._ends=ends
        if digest not in self._groups:
            end=self._ends.get(digest) if isinstance(digest,str) else None
            try: self._groups[digest]=None if end is None else catalogue(self._raw[:end])['groups']
            except ValueError: self._groups[digest]=None
        return self._groups[digest]


def bound(cat, digest, host):
    """Whether a signed record made under catalogue `digest` is still evidence for `host` in `cat`.

    It is when the catalogue is the same file, or an earlier edition of it (see Lineage) that already
    listed the site with rows that are all unchanged today. Rows added later, for the same site or for
    others, do not alter what was observed. Reviewed scopes and policies never use this: they stay
    bound to the exact file that was reviewed.
    """
    if digest==cat['source_sha256']: return True
    lineage=cat.get('lineage')
    earlier=lineage.groups(digest) if lineage is not None else None
    current=cat['groups'].get(host)
    return bool(earlier and current and earlier.get(host) and all(row in current for row in earlier[host]))


def catalogue(raw):
    if len(raw)>MAX_CSV or b'SYNTHETIC://' in raw or b'DEMO-' in raw:
        raise ValueError('Catálogo sintético o demasiado grande')
    with core.managed_connect(':memory:') as db:
        core.init(db)
        count=core.import_registry(db,raw)
        monitor.check_research(db)
        rows=[dict(r) for r in db.execute('SELECT id,domain,country,region,sector,enabled FROM institutions ORDER BY id')]
    groups=defaultdict(list)
    for row in rows:
        groups[row['domain']].append(row)
    enabled=[r for r in rows if r['enabled']==1]
    if not enabled: raise ValueError('Sin instituciones habilitadas')
    return {'source_sha256':a.sha(raw),'records':count,'enabled':enabled,'groups':dict(groups),'lineage':Lineage(bytes(raw))}


def summarize(cat, history=()):
    enabled=cat['enabled']; domains={r['domain'] for r in enabled}; groups=cat['groups']
    # Signed, successful, non-revoked local records only. Historical, not current readiness.
    seen=set(); outside=set(); excluded=0
    for r in history:
        if r.get('local_evidence_revoked') or r.get('signature')!='VALID' or r.get('local_key_status') not in ('ACTIVE','RETIRED') or r.get('local_authorization_revoked') is not False or r.get('verified_handshake') is not True:
            excluded+=1;continue
        host=r.get('hostname')
        if not isinstance(host,str) or not core.valid_domain(host): excluded+=1;continue
        (seen if host in domains else outside).add(host)
    strata={}
    for dimension in ('region','country','sector'):
        table={}
        for row in enabled:
            cell=table.setdefault(row[dimension],{'institutions':0,'domains':set()})
            cell['institutions']+=1;cell['domains'].add(row['domain'])
        strata[dimension]={k:{'institutions':v['institutions'],'unique_domains':len(v['domains']),'domains_with_signed_history':len(v['domains']&seen)} for k,v in sorted(table.items())}
    return {'source_sha256':cat['source_sha256'],'records':cat['records'],'enabled':len(enabled),'unique_domains':len(domains),'shared_domains':sum(len(groups[d])>1 for d in domains),'domain_repetitions':len(enabled)-len(domains),'countries':len(strata['country']),'regions':len(strata['region']),'sectors':len(strata['sector']),'domains_with_signed_history':len(seen),'domains_without_signed_history':len(domains-seen),'outside_catalogue_signed_hosts':len(outside),'excluded_history_records':excluded,'strata':strata,'network_execution_enabled':False,'publication_enabled':False,'llm_calls':0}


def prepare(cat, review, at):
    if not isinstance(review,dict) or set(review)!={'schema','catalogue_sha256','reviewer','items'} or review['schema']!=SCHEMA or review['catalogue_sha256']!=cat['source_sha256']:
        raise ValueError('Revisión inválida o catálogo modificado')
    reviewer=ledger.text(review['reviewer']); items=review['items']
    if not isinstance(items,list) or not 1<=len(items)<=MAX_PILOT:raise ValueError('Piloto: 1–10 dominios seleccionados explícitamente')
    seen=set();refs=set(); normalized=[]
    for item in items:
        if not isinstance(item,dict) or set(item)!={'domain','institution_ids','reference','basis','jurisdiction_review','hosting_review','valid_from','valid_until'}:
            raise ValueError('Campos de revisión incorrectos')
        d=item['domain']; ref=ledger.check_ref(item['reference'])
        if not isinstance(d,str) or not core.valid_domain(d) or d in seen or d not in cat['groups'] or ref in refs:raise ValueError('Dominio o referencia desconocida/duplicada')
        rows=cat['groups'][d]
        if not any(r['enabled'] for r in rows):raise ValueError('Dominio deshabilitado')
        # Include ALL catalogue associations, including disabled ones, to avoid silently omitting jurisdictions.
        ids=item['institution_ids']
        if not isinstance(ids,list) or any(not isinstance(x,str) for x in ids) or len(ids)!=len(set(ids)) or set(ids)!={r['id'] for r in rows}:raise ValueError('Revisar todas las asociaciones del dominio')
        start=ledger.time_value(item['valid_from']);end=ledger.time_value(item['valid_until'])
        if not start<=at<end or end>start+timedelta(days=30):raise ValueError('Revisión fuera de vigencia o superior a 30 días')
        jurisdictions=item['jurisdiction_review']
        if not isinstance(jurisdictions,dict) or set(jurisdictions)!={r['country'] for r in rows}:raise ValueError('Revisión por cada jurisdicción obligatoria')
        normalized.append({'domain':d,'institution_ids':sorted(ids),'reference':ref,'basis':ledger.text(item['basis']),'hosting_review':ledger.text(item['hosting_review']),'jurisdiction_review':{k:ledger.text(v) for k,v in sorted(jurisdictions.items())},'valid_from':ledger.iso(start),'valid_until':ledger.iso(end)})
        seen.add(d);refs.add(ref)
    return {'schema':'qmonitor-offline-pilot-review-v1','catalogue_sha256':cat['source_sha256'],'created_at':ledger.iso(at),'reviewer':reviewer,'items':sorted(normalized,key=lambda x:x['domain']),'state':'DOCUMENTED_REVIEW_ONLY','network_execution_enabled':False,'publication_enabled':False,'llm_calls':0}


def save(instance, cat, review, at, confirmed=False):
    if not confirmed:raise ValueError('Confirmación expresa de registro de revisión requerida')
    plan=prepare(cat,review,at)
    # A record of review is not a network authorization or a runnable job.
    raw=a.canonical(plan); digest=a.sha(raw)
    with a.locked(instance/'campaign-review') as root:
        a.write_atomic(root/(digest+'.json'),raw)
    return {'review_sha256':digest,'domains_documented':len(plan['items']),'state':plan['state'],'network_execution_enabled':False,'publication_enabled':False}


def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True)
    q=sub.add_parser('status');q.add_argument('--csv',default='examples/institutions.csv')
    q=sub.add_parser('record-review');q.add_argument('--csv',default='examples/institutions.csv');q.add_argument('--review',required=True);q.add_argument('--confirm-review-record',action='store_true')
    v=p.parse_args()
    try:
        if os.environ.get('QMONITOR_MODE','research')!='research':raise ValueError('Solo modo research')
        instance=Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance'))
        cat=catalogue(a.read_limited(v.csv,MAX_CSV))
        if v.cmd=='status': result=summarize(cat,ledger.history(instance/'native-ledger',instance/'attestation'))
        else:
            review=a.parse(a.read_limited(v.review,200_000))
            if not instance.is_dir():raise ValueError('Inicializar instancia research primero')
            result=save(instance,cat,review,ledger.now(),v.confirm_review_record)
        print(json.dumps(result,ensure_ascii=False,indent=2))
    except (ValueError,OSError,KeyError,TypeError,OverflowError,RecursionError) as e:p.exit(1,f'Operación rechazada: {e}\n')

if __name__=='__main__':main()
