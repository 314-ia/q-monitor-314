"""Controlled acquisition of third-party TLS datasets. Never probes catalogue endpoints."""
import argparse, hashlib, http.client, ipaddress, json, os, re, socket, ssl, sqlite3, stat, tempfile, time
from collections import defaultdict, Counter
from contextlib import closing, contextmanager
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit
import fcntl
from . import core, collect, monitor, deterministic

ROOT=collect.ROOT
VERSION='FEED-1.0'
MAX_ROWS=1000
MAX_STORAGE=256_000_000
MAX_FEEDS=20


def load_feeds(root):
    p=Path(root)/'feeds.json'
    if not p.exists(): return {}
    obj=deterministic.strict_json(collect.read_file(p))
    if not isinstance(obj,dict) or set(obj)!={'schema','feeds'} or type(obj['schema']) is not int or obj['schema']!=1 or not isinstance(obj['feeds'],dict) or len(obj['feeds'])>MAX_FEEDS: raise ValueError('Configuración feeds v1 inválida')
    return obj['feeds']


def catalogue(root):
    p=Path(root)/'research.sqlite3'
    if not p.is_file(): raise ValueError('Importar el CSV en RESEARCH primero')
    with closing(sqlite3.connect(p.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.row_factory=sqlite3.Row;monitor.check_research(db)
        rows=[dict(r) for r in db.execute('SELECT id,domain,country,enabled FROM institutions ORDER BY id')]
    if not any(r['enabled'] for r in rows): raise ValueError('Catálogo RESEARCH vacío')
    return rows


def plan(root,feed):
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}',feed): raise ValueError('ID feed inválido')
    f=load_feeds(root).get(feed)
    if not isinstance(f,dict) or set(f)!={'enabled','url','countries','network_allowed','approval_ref'} or f['enabled'] is not True: raise ValueError('Feed inexistente o deshabilitado')
    if type(f['network_allowed']) is not bool or not isinstance(f['approval_ref'],str) or not f['approval_ref'].strip() or len(f['approval_ref'])>400: raise ValueError('Aprobación específica del feed requerida')
    url=f['url']; countries=f['countries']
    if not isinstance(url,str) or not core.valid_url(url) or len(url)>350 or any(ord(c)<33 or ord(c)>126 for c in url) or '\\' in url: raise ValueError('URL HTTPS fija inválida')
    u=urlsplit(url)
    if u.query or u.fragment or not core.valid_domain(u.hostname) or not u.path or u.path=='/': raise ValueError('URL fija sin parámetros, credenciales ni fragmentos; ruta de archivo requerida')
    if not isinstance(countries,list) or not countries or any(not isinstance(c,str) or c not in core.ISO_COUNTRIES for c in countries) or len(set(countries))!=len(countries): raise ValueError('Jurisdicciones explícitas requeridas')
    policy=collect.load_policy(root); rows=catalogue(root)
    for c in countries: collect.check_ref(url,collect.permit(policy,'tls_dataset',c))
    for r in rows:
        d=r['domain'];h=u.hostname
        if h==d or h.endswith('.'+d) or d.endswith('.'+h): raise ValueError('Host del feed coincide con dominio del catálogo: contacto directo bloqueado')
    return f,policy,rows


def public_addresses(host):
    addresses=[]
    for result in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM):
        address=ipaddress.ip_address(result[4][0]); check=address.ipv4_mapped if isinstance(address,ipaddress.IPv6Address) and address.ipv4_mapped else address
        if not check.is_global or check.is_multicast or check.is_reserved or check.is_loopback or check.is_link_local: raise ValueError('DNS no público: feed bloqueado')
        if str(address) not in addresses: addresses.append(str(address))
    if not addresses: raise ValueError('DNS sin direcciones')
    return addresses


class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self,host,ip):
        super().__init__(host,443,timeout=10,context=ssl.create_default_context());self.ip=ip
    def connect(self):
        s=socket.create_connection((self.ip,443),self.timeout)
        try: self.sock=self._context.wrap_socket(s,server_hostname=self.host)
        except BaseException: s.close();raise


def download(url):
    u=urlsplit(url); ip=public_addresses(u.hostname)[0]; start=time.monotonic()
    with closing(PinnedHTTPS(u.hostname,ip)) as conn:
        conn.request('GET',u.path,headers={'Accept':'application/json','Accept-Encoding':'identity','User-Agent':'Q-MONITOR-314/0.6.2 research feed','Connection':'close'})
        with closing(conn.getresponse()) as response:
            if response.status!=200: raise ValueError(f'HTTP {response.status}: sin redirecciones ni reintentos')
            if response.headers.get_content_type()!='application/json' or response.headers.get('Content-Encoding','identity').lower()!='identity': raise ValueError('Solo JSON sin compresión')
            length=response.headers.get('Content-Length')
            if length is not None and (not length.isdecimal() or int(length)>collect.MAX_FILE): raise ValueError('Tamaño de feed inválido')
            data=bytearray()
            while True:
                if time.monotonic()-start>30: raise ValueError('Tiempo de descarga excedido')
                block=response.read1(min(65536,collect.MAX_FILE+1-len(data)))
                if not block: break
                data.extend(block)
                if len(data)>collect.MAX_FILE: raise ValueError('Feed supera 4 MB')
            if length is not None and len(data)!=int(length): raise ValueError('Descarga incompleta')
            return bytes(data)


def classify(raw,f,policy,rows):
    obj=deterministic.strict_json(raw)
    if not isinstance(obj,dict) or set(obj)!={'schema','observations'} or type(obj['schema']) is not int or obj['schema']!=1 or not isinstance(obj['observations'],list) or len(obj['observations'])>MAX_ROWS: raise ValueError('Dataset TLS v1: máximo 1000 observaciones')
    index=defaultdict(list)
    for r in rows:
        if r['enabled']:index[r['domain']].append(r)
    results=[];seen=set()
    for i,item in enumerate(obj['observations'],1):
        record={'row':i}
        try:
            if not isinstance(item,dict) or not isinstance(item.get('hostname'),str) or not core.valid_domain(item['hostname']): raise ValueError('Hostname inválido')
            d=item['hostname'];record['domain']=d
            # Do not interpret a repeated record ID with changed content as independent evidence.
            rid=item.get('record_id');ref=item.get('source_ref')
            if not isinstance(rid,str) or not rid.strip() or len(rid)>160 or not isinstance(ref,str): raise ValueError('Identificador y fuente obligatorios')
            ids=(d,ref,rid);h=core.digest(item)
            if ids in seen: record['status']='REPEATED_RECORD_REVIEW';results.append(record);continue
            seen.add(ids)
            insts=index.get(d,[])
            if not insts:record['status']='OUTSIDE_CATALOGUE'
            elif len(insts)!=1:record.update(status='SHARED_DOMAIN_REVIEW',institution_ids=[r['id'] for r in insts])
            elif insts[0]['country'] not in f['countries']:record['status']='JURISDICTION_BLOCKED'
            else:
                inst=insts[0];p=collect.permit(policy,'tls_dataset',inst['country'])
                # Keep the full artifact separately; candidate references derived from one observation.
                one=json.dumps({'schema':1,'observations':[item]},sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()
                candidates=collect.tls_rows(inst,p,one)
                record.update(institution_id=inst['id'],status='CANDIDATES_PENDING_REVIEW' if candidates else 'NO_RECOGNIZED_EVIDENCE',observation_sha256=h,normalized_artifact_sha256=collect.hash_bytes(one),candidates=candidates)
        except (ValueError,TypeError,KeyError,AttributeError,UnicodeError) as e:record.update(status='REJECTED',reason=str(e)[:250])
        results.append(record)
    # Repeated IDs are quarantined in their entirety, including the original occurrence.
    keys=Counter((x.get('hostname'),x.get('source_ref'),x.get('record_id')) for x in obj['observations'] if isinstance(x,dict) and all(isinstance(x.get(k),str) for k in ('hostname','source_ref','record_id')))
    for r,item in zip(results,obj['observations']):
        if isinstance(item,dict) and all(isinstance(item.get(k),str) for k in ('hostname','source_ref','record_id')) and keys[(item['hostname'],item['source_ref'],item['record_id'])]>1:
            r.pop('candidates',None);r['status']='REPEATED_RECORD_REVIEW'
    return results


@contextmanager
def store_lock(root):
    p=Path(root)/'feed_acquisition';p.mkdir(mode=0o700,exist_ok=True)
    if p.is_symlink() or not p.is_dir() or p.stat().st_mode&0o077: raise ValueError('Almacén privado 0700 requerido')
    fd=os.open(p/'.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);yield p


def run(root,feed,local=None,allow_network=False):
    root=Path(root);f,policy,rows=plan(root,feed)
    if local is None and (not allow_network or f['network_allowed'] is not True):raise ValueError('Red deshabilitada: se requiere autorización del feed y --allow-network')
    with store_lock(root) as store:
        if local is None:raw=download(f['url'])
        else:raw=collect.read_file(local)
        # Re-check identity and policy after acquisition; never accept under changed approvals.
        if (f,policy,rows)!=plan(root,feed):raise ValueError('Catálogo o política cambió durante adquisición')
        source_hash=collect.hash_bytes(raw); fingerprint=core.digest([VERSION,deterministic.RULESET,feed,f,policy,rows,source_hash])
        dest=store/fingerprint
        if dest.exists():
            if dest.is_symlink():raise ValueError('Almacén alterado')
            old=deterministic.strict_json(collect.read_file(dest/'report.json'));digest=old.pop('report_sha256')
            if old['fingerprint']!=fingerprint or digest!=core.digest(old) or collect.hash_bytes(collect.read_file(dest/'source.json'))!=source_hash: raise ValueError('Paquete anterior alterado')
            return {'status':'UNCHANGED','fingerprint':fingerprint,'counts':old['counts'],'llm_calls':0}
        results=classify(raw,f,policy,rows);counts=dict(Counter(r['status'] for r in results))
        report={'schema':1,'engine':VERSION,'fingerprint':fingerprint,'feed':feed,'source_url':f['url'],'source_sha256':source_hash,'feed_sha256':core.digest(f),'policy_sha256':core.digest(policy),'catalogue_sha256':core.digest(rows),'acquired_at':core.utc(),'acquisition_method':'LOCAL_IMPORT' if local is not None else 'APPROVED_HTTPS_FEED','counts':counts,'results':results,'llm_calls':0,'status':'PRIVATE_DRAFT_NOT_APPROVED','limitation':'Observaciones de terceros declaradas por la fuente; no medición propia, no aprobación, no publicación, no inferencia de ausencia.'}
        report['report_sha256']=core.digest(report)
        encoded=json.dumps(report,ensure_ascii=False,indent=2,allow_nan=False).encode()
        if len(encoded)>collect.MAX_FILE:raise ValueError('Informe supera 4 MB; dividir dataset en origen')
        used=sum(p.stat().st_size for p in store.glob('*/*') if p.is_file())
        if used+len(raw)+len(encoded)>MAX_STORAGE:raise ValueError('Almacén lleno; revisión requerida')
        with tempfile.TemporaryDirectory(dir=store,prefix='.staging-') as tmp:
            t=Path(tmp)/'bundle';t.mkdir(mode=0o700)
            for name,data in [('source.json',raw),('report.json',encoded)]:
                fd=os.open(t/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,'wb') as stream:stream.write(data);stream.flush();os.fsync(stream.fileno())
            t.rename(dest)
        return {'status':'ACQUIRED_PRIVATE_DRAFT','fingerprint':fingerprint,'counts':counts,'report_sha256':report['report_sha256'],'llm_calls':0}


def status(root):
    root=Path(root);feeds=load_feeds(root);return {'engine':VERSION,'configured_feeds':len(feeds),'enabled_feeds':sum(isinstance(f,dict) and f.get('enabled') is True for f in feeds.values()),'network_opt_in':True,'llm_calls':0,'research_db_present':(root/'research.sqlite3').is_file(),'stored_bundles':sum(p.is_dir() and not p.name.startswith('.') for p in (root/'feed_acquisition').glob('*')),'note':'Habilitado no implica autorización vigente; plan valida antes de cada adquisición.'}


def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True);sub.add_parser('status');a=sub.add_parser('plan');a.add_argument('feed');a=sub.add_parser('run');a.add_argument('feed');g=a.add_mutually_exclusive_group(required=True);g.add_argument('--file');g.add_argument('--allow-network',action='store_true');args=p.parse_args();root=Path(os.environ.get('QMONITOR_INSTANCE',ROOT/'instance'))
    try:
        if args.cmd=='status': result=status(root)
        elif args.cmd=='plan':
            f,policy,rows=plan(root,args.feed);result={'feed':args.feed,'source_url':f['url'],'countries':f['countries'],'network_allowed':f['network_allowed'],'catalogue_records':len(rows),'status':'PLAN_VALIDATED_NO_NETWORK'}
        else:result=run(root,args.feed,args.file,args.allow_network)
        print(json.dumps(result,ensure_ascii=False,indent=2))
    except (ValueError,TypeError,KeyError,AttributeError,OSError,sqlite3.Error,http.client.HTTPException) as e:p.exit(1,'Operación rechazada: '+str(e)+'\n')
if __name__=='__main__':main()
