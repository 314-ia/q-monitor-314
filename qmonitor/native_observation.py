"""Native TLS observation pilot. Only self-created loopback lab; no target input."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import subprocess
import tempfile
import time
from datetime import datetime, timezone

PROFILE = 'X25519MLKEM768:X25519'
CASES = [('hybrid_rsa','X25519MLKEM768','rsa:2048'), ('classical_rsa','X25519','rsa:2048'), ('hybrid_mldsa','X25519MLKEM768','ML-DSA-65')]
ENV = {'PATH':'/usr/bin:/bin','LC_ALL':'C','LANG':'C'}

def sha(data): return hashlib.sha256(data).hexdigest()
def canonical(obj): return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf-8')
def now(): return datetime.now(timezone.utc).isoformat()

def peer_matches(peer, expected_hostname):
    """The verified name is the one asked for, or the single-label wildcard that covers it."""
    hostname=expected_hostname.lower()
    return bool(peer and (peer.lower()==hostname or (peer.startswith('*.') and peer.count('*')==1 and hostname.count('.')==peer.count('.') and hostname.split('.',1)[1]==peer[2:].lower())))

# Standard ML-KEM groups of TLS 1.3 (FIPS 203): the three hybrids and, since 0.9.22, ML-KEM alone. A record made with
# any of them carries the class HYBRID_PQC_OBSERVED, which since then means "ML-KEM key exchange observed, hybrid or
# pure"; the `group` field says which. No record made before 0.9.22 can name a pure group: it was never offered.
ML_KEM_GROUPS=frozenset({'X25519MLKEM768','SecP256r1MLKEM768','SecP384r1MLKEM1024','MLKEM512','MLKEM768','MLKEM1024'})

def parse_summary(raw, returncode, expected_hostname="localhost"):
    text=raw.decode('utf-8','replace')
    def field(label):
        vals=re.findall(r'^'+re.escape(label)+r':[ \t]*([^\r\n]+)$',text,re.M)
        return vals[0].strip() if len(vals)==1 else None
    protocol=field('Protocol version'); group=field('Negotiated TLS1.3 group'); sig=field('Signature type'); cipher=field('Ciphersuite')
    # OpenSSL 3.5 reports classical key exchange via Peer Temp Key instead.
    temp=field('Peer Temp Key')
    if not group and temp and not re.search(r'^Negotiated TLS1.3 group:',text,re.M):
        m=re.fullmatch(r'(X25519|X448|secp256r1|secp384r1|secp521r1|P-256|P-384|P-521), [0-9]+ bits',temp)
        if m: group=m.group(1)
    elif group and temp: group=None
    peer=field('Verified peername')
    # OpenSSL may report the matching wildcard SAN rather than the requested hostname.
    peer_ok=peer_matches(peer,expected_hostname)
    ok=(returncode==0 and 'CONNECTION ESTABLISHED' in text.splitlines() and field('Verification')=='OK' and peer_ok and protocol=='TLSv1.3' and bool(cipher and group and sig))
    hybrid=ML_KEM_GROUPS
    exchange=('HYBRID_PQC_OBSERVED' if group in hybrid else 'CLASSICAL_OBSERVED' if group in {'X25519','X448','secp256r1','secp384r1','secp521r1','P-256','P-384','P-521'} else 'INDETERMINATE') if ok else 'INDETERMINATE'
    auth=('ML_DSA_OBSERVED' if sig.lower() in {'mldsa44','mldsa65','mldsa87','ml-dsa-44','ml-dsa-65','ml-dsa-87'} else 'CLASSICAL_OBSERVED' if sig.lower().startswith(('rsa_pss_','rsa_pkcs1_','ecdsa_','ed25519','ed448')) else 'INDETERMINATE') if ok else 'INDETERMINATE'
    return {'verified_handshake':bool(ok),'protocol':protocol,'cipher':cipher,'group':group,'handshake_signature_scheme':sig,'key_exchange':exchange,'authentication':auth}

def invoke(args, timeout=12):
    return subprocess.run(args,input=b'',capture_output=True,timeout=timeout,env=ENV,check=False)

def require_openssl():
    exe=shutil.which('openssl',path=ENV['PATH'])
    if not exe: raise ValueError('OpenSSL no disponible en /usr/bin o /bin')
    r=invoke([exe,'version']); version=r.stdout.decode().strip()
    m=re.match(r'OpenSSL (\d+)\.(\d+)',version)
    if r.returncode or not m or tuple(map(int,m.groups()))<(3,5): raise ValueError('Se requiere OpenSSL 3.5 o superior')
    return exe,version

def wait_accept(server):
    deadline=time.monotonic()+5; seen=b''
    while time.monotonic()<deadline:
        if not select.select([server.stdout],[],[],max(0,deadline-time.monotonic()))[0]: break
        chunk=os.read(server.stdout.fileno(),4096)
        if not chunk: break
        seen+=chunk
        if b'ACCEPT' in seen.splitlines(): return
        if len(seen)>65536: break
    raise RuntimeError('El servidor de laboratorio no inició: '+seen.decode('utf-8','replace')[:400])

def lab_case(exe,folder,name,group,keytype):
    cert=folder/(name+'.crt'); key=folder/(name+'.key')
    r=invoke([exe,'req','-x509','-newkey',keytype,'-nodes','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-days','1','-keyout',str(key),'-out',str(cert)])
    if r.returncode: raise RuntimeError('No se pudo crear certificado de laboratorio: '+r.stderr.decode('utf-8','replace')[-400:])
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
    server=subprocess.Popen([exe,'s_server','-accept',f'127.0.0.1:{port}','-cert',str(cert),'-key',str(key),'-tls1_3','-groups',group,'-www','-naccept','1'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,env=ENV)
    try:
        wait_accept(server)
        started=now()
        r=invoke([exe,'s_client','-connect',f'127.0.0.1:{port}','-servername','localhost','-verify_hostname','localhost','-verify_return_error','-CAfile',str(cert),'-no-CApath','-no-CAstore','-tls1_3','-groups',PROFILE,'-brief','-no_ign_eof'])
        summary=parse_summary(r.stderr,r.returncode)
        transcript=r.stderr.decode('utf-8','replace')
        return {'case':name,'started_at':started,'finished_at':now(),'server_group_config':group,'server_key_config':keytype,'trust_anchor_pem_sha256':sha(cert.read_bytes()),'client_groups':PROFILE,'returncode':r.returncode,'transcript':transcript,'transcript_sha256':sha(transcript.encode()),**summary}
    finally:
        if server.poll() is None: server.terminate()
        try: server.communicate(timeout=3)
        except subprocess.TimeoutExpired: server.kill();server.communicate()

def run_lab():
    exe,version=require_openssl()
    with tempfile.TemporaryDirectory(prefix='qmonitor-tls-lab-') as tmp:
        rows=[lab_case(exe,Path(tmp),*case) for case in CASES]
    expected=[('HYBRID_PQC_OBSERVED','CLASSICAL_OBSERVED'),('CLASSICAL_OBSERVED','CLASSICAL_OBSERVED'),('HYBRID_PQC_OBSERVED','ML_DSA_OBSERVED')]
    passed=all(row['verified_handshake'] and (row['key_exchange'],row['authentication'])==exp for row,exp in zip(rows,expected))
    body={'schema':1,'engine':'NATIVE-LAB-1.0','scope':'LOCAL_LOOPBACK_LAB_ONLY','publication_eligible':False,'institutional_evidence':False,'openssl':version,'created_at':now(),'llm_calls':0,'external_connections':0,'acceptance_pass':passed,'observations':rows}
    return {**body,'report_sha256':sha(canonical(body))}

def write_report(path, report):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f: f.write(canonical(report)+b'\n')

def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='cmd',required=True);sub.add_parser('status'); lab=sub.add_parser('lab');lab.add_argument('--out',required=True);a=p.parse_args()
    try:
        if a.cmd=='status':
            _,version=require_openssl();print(json.dumps({'engine':'NATIVE-LAB-1.0','openssl':version,'scope':'LOCAL_LOOPBACK_LAB_ONLY','external_targets_enabled':False,'llm_calls':0},indent=2));return
        report=run_lab();write_report(a.out,report)
        print(json.dumps({'acceptance_pass':report['acceptance_pass'],'report_sha256':report['report_sha256'],'observations':[{k:r[k] for k in ('case','verified_handshake','group','handshake_signature_scheme','key_exchange','authentication')} for r in report['observations']]},indent=2))
        if not report['acceptance_pass']: p.exit(2,'Resultado de laboratorio no conforme.\n')
    except (ValueError,OSError,RuntimeError,subprocess.TimeoutExpired) as exc: p.exit(1,'Operación rechazada: '+str(exc)+'\n')
if __name__=='__main__': main()
