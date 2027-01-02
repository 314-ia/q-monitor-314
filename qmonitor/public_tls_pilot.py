"""Bounded public HTTPS TLS observation pilot; research only, never a scanner.
No HTTP requests, alternate ports, endpoint discovery, retries, or publication.
One session per site. Since 0.9.22 its hello admits TLS 1.2 and 1.3 and lists every ML-KEM group of the library.
Since 0.9.23 a domain whose own address never opens port 443 is looked for under www: still one session, one hello.
"""
import argparse
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from . import attestation as a, campaign, core, field_observation as f
from . import certificate_intelligence as ci, native_observation as n

ENGINE = 'PUBLIC-TLS-PILOT-1.0'
SCOPE = 'PUBLIC_HTTPS_TLS13_PILOT_PRIVATE'
MAX_BATCH = 5
# OpenSSL names an elliptic-curve exchange with its kind first ("Peer Temp Key: ECDH, prime256v1, 256 bits"). Only the
# three NIST curves of TLS 1.3 are accepted in that form; each is recorded under its TLS name.
ECDH_CURVES = {'prime256v1':'secp256r1','secp384r1':'secp384r1','secp521r1':'secp521r1'}
# Single allowlist for reviewed global campaigns; order preserves legacy quota ceilings.
# A new sector is appended at the end: the cumulative ceilings of the earlier ones depend only on what precedes them.
GLOBAL_CAMPAIGN_SECTORS = ('FINTECH','BANKING','HEALTH','OIL_GAS','GOV','ENERGY','TELECOM','TECH')
MAX_OUTPUT = 1_000_000
# Client profiles. A record names the profile it was made with, and is verified under that profile's rules.
#   LEGACY_PROFILE  until 0.9.21. TLS 1.3 only, the library's default groups: X25519MLKEM768 was the only ML-KEM group
#                   offered, so a server that accepts only another one (ML-KEM-1024, a NIST-curve hybrid) was read as
#                   classical or left without a group; and a server without TLS 1.3 could only answer with an alert.
#   PROFILE         since 0.9.22. Still one session and one hello per site, with the same two key shares
#                   (X25519MLKEM768 and X25519). The hello admits TLS 1.2 and 1.3 and lists every ML-KEM group of
#                   OpenSSL 3.5, hybrid and pure, then the classical groups in the library's own order. The list is
#                   written out, so a change of the library's defaults cannot change what is offered.
LEGACY_PROFILE = 'OPENSSL_DEFAULT_GROUPS_TLS13_ONLY_NO_HTTP'
PROFILE = 'OPENSSL_MLKEM_GROUPS_TLS12_TLS13_NO_HTTP'
PROFILES = (LEGACY_PROFILE, PROFILE)
GROUPS = ('*X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM768:MLKEM1024:MLKEM512'
          '/*X25519:secp256r1/X448:secp384r1:secp521r1/ffdhe2048:ffdhe3072')
# A verified session in which the server chose TLS 1.2 although TLS 1.3 was offered. It is recorded as a terminal
# observation with this code and nothing else: no ML-KEM group and no ML-DSA signature exists outside TLS 1.3.
TLS12_CODE = 'TLS12_NEGOTIATED'


def utc(value):
    t = datetime.fromisoformat(value)
    if t.utcoffset() != timedelta(0): raise ValueError('UTC requerida')
    return t


def text(value):
    if not isinstance(value, str) or not value.strip() or len(value)>1000 or any(ord(c)<32 for c in value):
        raise ValueError('Texto de revisión inválido')
    return value.strip()


def select(cat, country, sector, limit, excluded=()):
    if (not re.fullmatch('[A-Z]{2}',country) and country!='MULTI') or type(limit) is not int or not 1<=limit<=MAX_BATCH:
        raise ValueError('País o límite inválido (1–5)')
    if country=='MULTI' and sector not in GLOBAL_CAMPAIGN_SECTORS: raise ValueError('MULTI fuera de sector habilitado')
    if sector not in {r['sector'] for r in cat['enabled'] if country=='MULTI' or r['country']==country}:
        raise ValueError('Sector/país sin cobertura')
    if any(not core.valid_domain(h) for h in excluded): raise ValueError('Exclusión inválida')
    items=[]
    for host, rows in sorted(cat['groups'].items()):
        if host in excluded or host in f.TARGETS or not core.valid_domain(host): continue
        countries=sorted({r['country'] for r in rows})
        if (len(countries)<2 if country=='MULTI' else countries!=[country]): continue
        if not any(r['enabled'] and r['sector']==sector for r in rows): continue
        items.append({'hostname':host,'port':443,'institution_ids':sorted(r['id'] for r in rows),**({'countries':countries} if country=='MULTI' else {})})
    if not items: raise ValueError('Sin candidatos en el alcance')
    return items[:limit]


def prepare(cat,country,sector,limit,excluded=(),now=None):
    now=now or datetime.now(timezone.utc)
    excluded=sorted(set(excluded))
    return {'engine':ENGINE,'scope':SCOPE,'catalogue_sha256':cat['source_sha256'],
            'country':country,'sector':sector,'limit':limit,'excluded':excluded,
            'created_at':now.isoformat(),'expires_at':(now+timedelta(hours=24)).isoformat(),
            'items':select(cat,country,sector,limit,excluded),'publication_eligible':False,
            'network_execution_enabled':False,'llm_calls':0,
            'limitations':['COUNTRY_IS_CATALOGUE_LABEL_NOT_LEGAL_JURISDICTION','NOT_REPRESENTATIVE','REVIEW_REQUIRED_BEFORE_RUN']}


def validate_plan(plan,cat,now):
    start=utc(plan['created_at'])
    if not start<=now<utc(plan['expires_at']): raise ValueError('Plan vencido o futuro')
    if plan!=prepare(cat,plan['country'],plan['sector'],plan['limit'],plan['excluded'],start):
        raise ValueError('Plan alterado o catálogo modificado')


def resolve(host):
    if not core.valid_domain(host): raise ValueError('Hostname inválido')
    r=n.invoke(['/usr/bin/getent','ahosts',host],timeout=8)
    if r.returncode: raise ValueError('Resolución fallida')
    if len(r.stdout)>65536: raise ValueError('Salida DNS demasiado grande')
    ips={f.public_address(line.split()[0]) for line in r.stdout.decode('ascii').splitlines() if line.split()}
    if not ips: raise ValueError('Sin direcciones públicas')
    # Reject mixed private/public DNS in the comprehension above. One address, no fallback.
    return str(sorted(ips,key=lambda ip:(ip.version,int(ip)))[0])


def command(exe,host,address,ca):
    if not core.valid_domain(host): raise ValueError('Hostname inválido')
    ip=f.public_address(address)
    endpoint=f'[{ip}]:443' if ip.version==6 else f'{ip}:443'
    return [exe,'s_client','-connect',endpoint,'-servername',host,
            '-verify_hostname',host,'-verify_return_error','-CAfile',str(ca),
            '-no-CApath','-no-CAstore','-min_protocol','TLSv1.2','-max_protocol','TLSv1.3','-groups',GROUPS,
            '-showcerts','-no_ign_eof','-no_ticket']


def decode_session(raw,rc,host):
    """Extract only selected summary lines and the leaf DER; no session secrets persisted."""
    if rc!=0: raise ValueError('TLS no verificado')
    if not raw: raise ValueError('Salida TLS ausente')
    if len(raw)>MAX_OUTPUT: raise ValueError('Salida TLS demasiado grande')
    s=raw.decode('utf-8','strict'); lines=s.splitlines()
    # Accept harmless horizontal whitespace differences, never missing or duplicate
    # identity, verification, or negotiation fields. Normalize only the selected lines.
    def field(label, pattern, error):
        candidates=[line for line in lines if re.match(r'^'+re.escape(label)+r'[ \t]*:',line)]
        if len(candidates)!=1: raise ValueError(error)
        m=re.fullmatch(re.escape(label)+r'[ \t]*:[ \t]*('+pattern+r')[ \t]*',candidates[0])
        if not m: raise ValueError(error)
        return m.group(1)
    field('Verification','OK','Verificación TLS no concluyente')
    protocol=field('Protocol',r'TLSv1\.[23]','Protocolo TLS ambiguo o ausente')
    if protocol=='TLSv1.2':
        # OpenSSL prints a TLS 1.2 session differently: the verify code sits inside the session block, and the "New,"
        # line names the version the cipher comes from. Every selected line is still required exactly once, and the
        # verified name must be the one asked for. Anything else stays a format failure, as before.
        codes=[line for line in lines if 'Verify return code' in line]
        if len(codes)!=1 or not re.fullmatch(r'[ \t]+Verify return code[ \t]*:[ \t]*0 \(ok\)[ \t]*',codes[0]):
            raise ValueError('Verificación TLS no concluyente')
        ciphers=[line for line in lines if re.match(r'^New,',line)]
        if len(ciphers)!=1 or not re.fullmatch(r'New,[ \t]*(?:SSLv3|TLSv1(?:\.[0-2])?)(?:/SSLv3)?,[ \t]*Cipher is[ \t]+[A-Za-z0-9_-]+[ \t]*',ciphers[0]):
            raise ValueError('Cifrado TLS ambiguo o ausente')
        if any(re.match(r'^Negotiated TLS1\.3 group[ \t]*:',line) for line in lines): raise ValueError('Grupo TLS ambiguo o ausente')
        if not n.peer_matches(field('Verified peername',r'[A-Za-z0-9.*-]+','Identidad TLS ambigua o ausente'),host):
            raise ValueError('Identidad TLS ambigua o ausente')
        raise ValueError('TLS 1.2 negociado')
    field('Verify return code',r'0 \(ok\)','Verificación TLS no concluyente')
    cipher_lines=[line for line in lines if re.match(r'^New,',line)]
    if len(cipher_lines)!=1: raise ValueError('Cifrado TLS ambiguo o ausente')
    m=re.fullmatch(r'New,[ \t]*TLSv1\.3,[ \t]*Cipher is[ \t]+([A-Za-z0-9_]+)[ \t]*',cipher_lines[0])
    if not m: raise ValueError('Cifrado TLS ambiguo o ausente')
    cipher=m.group(1)
    peer=field('Verified peername',r'[A-Za-z0-9.*-]+','Identidad TLS ambigua o ausente')
    sig=field('Peer signature type',r'[A-Za-z0-9_-]+','Firma TLS ambigua o ausente')
    groups=[line for line in lines if re.match(r'^(Negotiated TLS1\.3 group|Peer Temp Key)[ \t]*:',line)]
    if len(groups)!=1 or len(groups[0])>150: raise ValueError('Grupo TLS ambiguo o ausente')
    gm=re.fullmatch(r'(Negotiated TLS1\.3 group|Peer Temp Key)[ \t]*:[ \t]*(ECDH,[ \t]*)?([A-Za-z0-9_-]+)(?:,[ \t]*([0-9]+) bits)?[ \t]*',groups[0])
    if not gm or ((gm.group(1)=='Peer Temp Key') != (gm.group(4) is not None)) or (gm.group(2) and (gm.group(1)!='Peer Temp Key' or gm.group(3) not in ECDH_CURVES)):
        raise ValueError('Formato de grupo no reconocido')
    name=ECDH_CURVES[gm.group(3)] if gm.group(2) else gm.group(3)
    group=gm.group(1)+': '+name+((', '+gm.group(4)+' bits') if gm.group(4) else '')
    summary='\n'.join(['CONNECTION ESTABLISHED','Protocol version: '+protocol,'Ciphersuite: '+cipher,
                      'Signature type: '+sig,'Verification: OK','Verified peername: '+peer,group])+'\n'
    params=n.parse_summary(summary.encode(),0,host)
    if not params['verified_handshake']: raise ValueError('Clasificador TLS no concluyente')
    if lines.count('Certificate chain')!=1 or lines.count('Server certificate')!=1:
        raise ValueError('Cadena de certificados ambigua')
    start=lines.index('Certificate chain'); end=lines.index('Server certificate')
    if end<=start+1 or lines[end-1]!='---': raise ValueError('Cadena de certificados ambigua')
    chain='\n'.join(lines[start+1:end-1])
    if not re.search(r'^\s*0 s:',chain,re.M): raise ValueError('Certificado hoja no identificado')
    pem=re.search(r'-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----',chain)
    if not pem: raise ValueError('Certificado hoja ausente')
    der=ssl.PEM_cert_to_DER_cert(pem.group())
    if len(der)>ci.MAX_CERT: raise ValueError('Certificado demasiado grande')
    inspection=ci.inspect(der,host,'https://'+host+'/')
    return der,summary,params,inspection


# Only fixed, non-secret labels are persisted. Never store raw openssl transcripts:
# s_client output can contain resumption material and untrusted peer data.
FAILURE_CODES = {
    'Hostname inválido':'INVALID_HOSTNAME', 'Resolución fallida':'DNS_RESOLUTION_FAILED',
    'Salida DNS demasiado grande':'DNS_OUTPUT_LIMIT', 'Sin direcciones públicas':'DNS_NO_PUBLIC_ADDRESS',
    'El resolver devolvió una dirección no admitida para este piloto.':'DNS_ADDRESS_NOT_ADMISSIBLE',
    'TLS no verificado':'TLS_PROCESS_FAILED', 'Salida TLS ausente':'TLS_OUTPUT_EMPTY',
    'Salida TLS demasiado grande':'TLS_OUTPUT_LIMIT', 'Resumen TLS ambiguo o ausente':'TLS_SUMMARY_MISSING_OR_AMBIGUOUS',
    'Verificación TLS no concluyente':'TLS_VERIFICATION_INCONCLUSIVE',
    'Protocolo TLS ambiguo o ausente':'TLS_PROTOCOL_MISSING_OR_AMBIGUOUS',
    'Cifrado TLS ambiguo o ausente':'TLS_CIPHER_MISSING_OR_AMBIGUOUS',
    'Identidad TLS ambigua o ausente':'TLS_PEERNAME_MISSING_OR_AMBIGUOUS',
    'Firma TLS ambigua o ausente':'TLS_SIGNATURE_MISSING_OR_AMBIGUOUS',
    'Grupo TLS ambiguo o ausente':'TLS_GROUP_MISSING_OR_AMBIGUOUS',
    'Formato de grupo no reconocido':'TLS_GROUP_FORMAT_UNRECOGNIZED',
    'Clasificador TLS no concluyente':'TLS_CLASSIFIER_INCONCLUSIVE',
    'Cadena de certificados ambigua':'CERT_CHAIN_AMBIGUOUS',
    'Certificado hoja no identificado':'CERT_LEAF_UNIDENTIFIED', 'Certificado hoja ausente':'CERT_LEAF_MISSING',
    'Certificado demasiado grande':'CERT_SIZE_LIMIT',
    'TLS 1.2 negociado':TLS12_CODE,
}
# These are hints from the client, not proven remote causes or authorization conclusions.
TLS_HINTS = {
    'certificate verify failed':'CERTIFICATE_VERIFY_FAILED',
    'hostname mismatch':'HOSTNAME_MISMATCH', 'certificate has expired':'CERTIFICATE_EXPIRED',
    'unable to get local issuer certificate':'ISSUER_UNAVAILABLE',
    'alert protocol version':'ALERT_PROTOCOL_VERSION', 'alert handshake failure':'ALERT_HANDSHAKE_FAILURE',
    'alert access denied':'ALERT_ACCESS_DENIED', 'connection refused':'CONNECTION_REFUSED',
    'connection reset by peer':'CONNECTION_RESET', 'connection timed out':'CONNECTION_TIMEOUT',
    'unexpected eof while reading':'UNEXPECTED_EOF', 'no peer certificate available':'NO_PEER_CERTIFICATE',
    'network is unreachable':'NETWORK_UNREACHABLE',
}

def failure_diagnostic(exc,stage,result):
    if isinstance(exc,subprocess.TimeoutExpired): code='PROCESS_TIMEOUT'
    elif isinstance(exc,UnicodeError): code='OUTPUT_ENCODING_ERROR'
    elif isinstance(exc,OSError): code='LOCAL_OS_ERROR'
    else: code=FAILURE_CODES.get(str(exc),'UNCLASSIFIED_VALUE_ERROR')
    hints=[]; rc=None
    if result is not None:
        rc=result.returncode if type(result.returncode) is int else None
        # Inspect bounded stderr only; save matched fixed labels, never arbitrary text.
        if stage in ('TLS_PROCESS','TLS_DECODE') and isinstance(result.stderr,bytes):
            content=result.stderr[:65536].decode('utf-8','replace').lower()
            hints=sorted({v for k,v in TLS_HINTS.items() if k in content})
    if code==TLS12_CODE: hints=[]   # a verified session, not a failure of the client: no hint applies
    return {'schema':1,'stage':stage,'code':code,'process_returncode':rc,'client_hints':hints}

# A domain with no address of its own often publishes its website only under www. When the name of the domain does not
# resolve, or resolves to no address at all, the collector looks up www.<domain> once and the session (still a single
# one) goes there; the record keeps the domain as hostname and says where the session went (served_hostname).
# Never for an address refused by the pilot's rules, and never from a name that already starts with www.
# Added in place on 2026-12-12 at the operator's request; records without served_hostname verify exactly as before.
WWW_WHEN = ('Resolución fallida','Sin direcciones públicas')
def www_name(host):
    name='www.'+host
    return name if not host.startswith('www.') and core.valid_domain(name) else None

# Since 0.9.23 the same happens when the domain has an address but its port 443 never opens: the connection is refused,
# or the client is stopped at the time limit without having connected. No TLS byte has been sent in either case, so
# the session (still the only one, with the only hello) goes to www.<domain>, and only when that name leads to
# another public address: the same address is never tried twice. The record says what came first (domain_attempt:
# the address of the domain, and REFUSED or NO_ANSWER). When www does not exist, is not admissible or has the same
# address, the record is the one of before. A connection that opens and then stays mute, is reset or fails in TLS
# is a session: nothing else is tried.
DOMAIN_RESULTS = ('REFUSED','NO_ANSWER')
# s_client writes the first mark on stderr once connect() has returned (apps/lib/s_socket.c, OpenSSL 3.2 and later) and
# the second on stdout, which a pipe may hold back. tests/test_www_silent_v0923.py checks both against the library.
TCP_OPENED = (b'Connecting to ',b'CONNECTED(')

def never_opened(ended):
    """REFUSED or NO_ANSWER when the client never got a TCP connection; None when it did, or when in doubt.
    `ended` is the finished process, or the TimeoutExpired that stopped it."""
    seen=b''.join(x[:65536] for x in (ended.stdout,ended.stderr) if isinstance(x,bytes))
    if any(mark in seen for mark in TCP_OPENED): return None
    if isinstance(ended,subprocess.TimeoutExpired): return 'NO_ANSWER'
    return 'REFUSED' if ended.returncode and b'connection refused' in seen.lower() else None

def www_elsewhere(host,address):
    """(www.<domain>, its address) when that name exists and leads to another public address; None otherwise."""
    name=www_name(host)
    if name is None: return None
    try: other=resolve(name)
    except (ValueError,OSError,subprocess.TimeoutExpired,UnicodeError): return None
    return None if other==address else (name,other)

def capture(host,exe,version,ca_bytes):
    started=n.now(); attempts=0; address=None; served=host
    body={'hostname':host,'port':443,'started_at':started,'client_openssl':version,'client_profile':PROFILE,
          'ca_bundle_sha256':a.sha(ca_bytes),'http_requests':0,'llm_calls':0,'publication_eligible':False,
          'origin_protection':'UNKNOWN','attribution':'UNDETERMINED'}
    raw=None; stage='DNS'; result=None
    try:
        try: address=resolve(host)
        except ValueError as exc:
            if str(exc) not in WWW_WHEN or www_name(host) is None: raise
            served=body['served_hostname']=www_name(host)
            address=resolve(served)
        stage='LOCAL_SETUP'
        with tempfile.TemporaryDirectory(prefix='qmonitor-public-tls-') as t:
            ca=Path(t)/'ca.pem'; a.write_atomic(ca,ca_bytes)
            args=command(exe,served,address,ca)
            stage='TLS_PROCESS'; attempts=1; late=None
            try: result=n.invoke(args,timeout=15); closed=never_opened(result)
            except subprocess.TimeoutExpired as exc: late=exc; closed=never_opened(exc)
            other=www_elsewhere(host,address) if closed and served==host else None
            if other:
                body['domain_attempt']={'address':address,'result':closed}
                served,address=other; body['served_hostname']=served
                result=None; stage='LOCAL_SETUP'; args=command(exe,served,address,ca)
                stage='TLS_PROCESS'; result=n.invoke(args,timeout=15)
            elif late is not None: raise late
            stage='TLS_DECODE'
            raw,summary,params,inspection=decode_session(result.stdout,result.returncode,served)
        body.update(state='CLASSIFIED',certificate_sha256=a.sha(raw),summary=summary,
                    parameters=params,inspection=inspection,failure=None)
    except (ValueError,OSError,subprocess.TimeoutExpired,UnicodeError) as exc:
        raw=None
        body.update(state='TLS_INDETERMINATE' if attempts else 'DNS_INDETERMINATE',certificate_sha256=None,
                    summary=None,parameters=None,inspection=None,failure=type(exc).__name__,
                    failure_diagnostic=failure_diagnostic(exc,stage,result))
    body.update(finished_at=n.now(),selected_address=address if attempts else None,session_attempts=attempts)
    return raw,body


def active_key(instance):
    root=instance/'attestation'; state=a.state(root); kid=state['active']
    if not kid or not a.HEX.fullmatch(kid): raise ValueError('Clave ML-DSA activa requerida')
    path=a.private_dir(root/'keys'/kid,False)
    public=a.private_read(path/'public.pem',10000)
    if a.key_id(public)!=kid: raise ValueError('Clave pública no coincide')
    private=a.private_read(path/'private.pem',20000)
    # Verify key availability before touching the network.
    a.verify_bytes(public,b'QMONITOR PUBLIC TLS PILOT',a.sign_bytes(private,b'QMONITOR PUBLIC TLS PILOT'))
    return kid,private,public


def seal(body,kid,private,public):
    body={**body,'key_id':kid,'engine':ENGINE,'scope':SCOPE}
    msg=a.canonical(body); sig=a.sign_bytes(private,msg); a.verify_bytes(public,msg,sig)
    return {'body':body,'report_sha256':a.sha(msg),'signature_b64':a.b64(sig)}


def put_object(root,der):
    digest=a.sha(der); path=root/(digest+'.der')
    if path.exists():
        if a.private_read(path,ci.MAX_CERT)!=der: raise ValueError('Objeto existente alterado')
    else: a.write_atomic(path,der)
    return digest


def verify_record(instance,env,plan,review,objects,now=None):
    now=now or datetime.now(timezone.utc)
    body=env['body']; msg=a.canonical(body); kid=body['key_id']
    if set(env)!={'body','report_sha256','signature_b64'} or env['report_sha256']!=a.sha(msg): raise ValueError('Hash inválido')
    state=a.state(instance/'attestation')
    if not a.HEX.fullmatch(kid) or state['keys'].get(kid,{}).get('status') not in ('ACTIVE','RETIRED'): raise ValueError('Clave no confiable o revocada')
    public=a.private_read(instance/'attestation'/'keys'/kid/'public.pem',10000)
    if _key_id(public)!=kid: raise ValueError('Clave pública alterada')
    a.verify_bytes(public,msg,a.unb64(env['signature_b64']))
    if (body['engine']!=ENGINE or body['scope']!=SCOPE or body['plan_sha256']!=a.sha(a.canonical(plan)) or
        body['review_sha256']!=a.sha(a.canonical(review)) or body['hostname'] not in {r['hostname'] for r in plan['items']} or
        body['port']!=443 or body['publication_eligible'] is not False or body['http_requests']!=0 or body['llm_calls']!=0 or
        body['client_profile'] not in PROFILES or body['origin_protection']!='UNKNOWN' or body['attribution']!='UNDETERMINED' or
        not utc(plan['created_at'])<=utc(review['reviewed_at'])<=utc(body['started_at'])<=utc(body['finished_at'])<=now or
        utc(body['started_at'])>=utc(plan['expires_at']) or not a.HEX.fullmatch(body['ca_bundle_sha256'])):
        raise ValueError('Alcance, tiempo o perfil inválido')
    served=body.get('served_hostname',body['hostname'])
    if 'served_hostname' in body and served!=www_name(body['hostname']): raise ValueError('Nombre servido inválido')
    if 'domain_attempt' in body:
        # Only in a record of the profile in force whose one session went to www, at another address, after the
        # domain's own address never opened; fixed labels and a public address, nothing else.
        d=body['domain_attempt']
        if (not isinstance(d,dict) or set(d)!={'address','result'} or d['result'] not in DOMAIN_RESULTS or not isinstance(d['address'],str) or
            'served_hostname' not in body or body['client_profile']!=PROFILE or body['session_attempts']!=1 or
            d['address']==body['selected_address'] or str(f.public_address(d['address']))!=d['address']):
            raise ValueError('Intento previo inválido')
    if body['session_attempts']==1: f.public_address(body['selected_address'])
    elif body['session_attempts']!=0 or body['selected_address'] is not None: raise ValueError('Intentos inválidos')
    if body['state']=='CLASSIFIED':
        digest=body['certificate_sha256']
        if not a.HEX.fullmatch(digest) or body['session_attempts']!=1 or body['failure'] is not None: raise ValueError('Captura inválida')
        der=a.private_read(objects/(digest+'.der'),ci.MAX_CERT)
        if a.sha(der)!=digest or ci.verify(der,body['inspection'])['status']!='REPLAY_PASS' or body['inspection']['hostname']!=served or body['inspection']['source_ref_declared']!='https://'+served+'/': raise ValueError('Certificado alterado')
        parsed=n.parse_summary(body['summary'].encode(),0,served)
        if parsed!=body['parameters'] or parsed['verified_handshake'] is not True: raise ValueError('Resumen alterado')
    elif body['state'] in ('TLS_INDETERMINATE','DNS_INDETERMINATE'):
        if any(body[k] is not None for k in ('certificate_sha256','summary','parameters','inspection')) or not body['failure'] or (body['state']=='DNS_INDETERMINATE')!=(body['session_attempts']==0): raise ValueError('Fallo inconsistente')
    else: raise ValueError('Estado inválido')
    if 'failure_diagnostic' in body:
        d=body['failure_diagnostic']
        if (body['state']=='CLASSIFIED' or not isinstance(d,dict) or set(d)!={'schema','stage','code','process_returncode','client_hints'} or
            type(d['schema']) is not int or d['schema']!=1 or d['stage'] not in ('DNS','LOCAL_SETUP','TLS_PROCESS','TLS_DECODE') or
            d['code'] not in set(FAILURE_CODES.values())|{'PROCESS_TIMEOUT','OUTPUT_ENCODING_ERROR','LOCAL_OS_ERROR','UNCLASSIFIED_VALUE_ERROR'} or
            (d['process_returncode'] is not None and type(d['process_returncode']) is not int) or
            not isinstance(d['client_hints'],list) or any(h not in TLS_HINTS.values() for h in d['client_hints'])):
            raise ValueError('Diagnóstico inválido')
        # The TLS 1.2 observation exists only in the profile that offers TLS 1.2, and only in its one exact shape.
        if d['code']==TLS12_CODE and (body['client_profile']!=PROFILE or body['state']!='TLS_INDETERMINATE' or d['stage']!='TLS_DECODE' or
                                      d['process_returncode']!=0 or d['client_hints'] or body['session_attempts']!=1):
            raise ValueError('Diagnóstico inválido')
    return body


def reservations(batches,now):
    recent=[]
    for p in batches.iterdir():
        a.private_dir(p,False)
        d=a.parse(a.private_read(p/'reservation.json',20000))
        t=utc(d['reserved_at'])
        if t>now or not isinstance(d['hosts'],list) or not 1<=len(d['hosts'])<=MAX_BATCH or len(set(d['hosts']))!=len(d['hosts']) or any(not core.valid_domain(h) for h in d['hosts']): raise ValueError('Reserva inválida')
        if now-t<timedelta(hours=24): recent.extend(d['hosts'])
    return recent


def exclusions(root):
    p=root/'exclusions.json'
    if not p.exists(): return set()
    d=a.parse(a.private_read(p,100000))
    if not isinstance(d,list) or any(not isinstance(h,str) or not core.valid_domain(h) for h in d): raise ValueError('Exclusiones inválidas')
    return set(d)


# Local network guard (added in place on 2026-12-15 at the operator's request). A failure that a broken network of this
# workstation would also cause (no name resolution, a timeout, a refused or unreachable connection) is checked against one
# control session to the operator's own domain before it is recorded. If that control fails too, the failure is ours, not
# the site's: nothing is recorded for that site, the batch ends and the campaign pauses for connectivity. The site stays
# reserved and unrecorded, like one an interrupted batch did not reach. No site is retried and nothing else changes.
CONTROL_HOST='i-314.com'
NETWORK_CODES={'DNS_RESOLUTION_FAILED','DNS_NO_PUBLIC_ADDRESS','PROCESS_TIMEOUT'}
NETWORK_HINTS={'CONNECTION_REFUSED','CONNECTION_RESET','CONNECTION_TIMEOUT','NETWORK_UNREACHABLE'}

def network_doubt(body):
    d=body.get('failure_diagnostic')
    if body.get('state')=='CLASSIFIED' or not isinstance(d,dict): return False
    return d.get('code') in NETWORK_CODES or bool(NETWORK_HINTS & set(d.get('client_hints') or []))

def local_network_ok(exe,version,ca):
    try:
        raw,body=capture(CONTROL_HOST,exe,version,ca)
    except Exception:
        return False
    return raw is not None and body.get('state')=='CLASSIFIED' and (body.get('parameters') or {}).get('verified_handshake') is True


def first_attempt_only(hosts,batches,renewals):
    """A revised frequency never authorizes reattempts.

    A site reserved before may be contacted again only as a renewal named in the reviewed scope,
    and only while the session named there is still its last one: once per review, never a retry.
    """
    last={}
    for b in batches.iterdir():
        d=a.parse(a.private_read(b/'reservation.json',20000))
        for h in d['hosts']:
            if h not in last or utc(d['reserved_at'])>utc(last[h]): last[h]=d['reserved_at']
    if any(h in last and renewals.get(h)!=last[h] for h in hosts): raise ValueError('Primer intento ya reservado')


def run(instance,cat,plan,expected,reviewer,reference,basis,confirmed=False,frequency_policy=None):
    if not confirmed: raise ValueError('Confirmación explícita del método revisado requerida')
    digest=a.sha(a.canonical(plan))
    if expected!=digest: raise ValueError('Hash de plan no coincide')
    reviewer,reference,basis=map(text,(reviewer,reference,basis))
    validate_plan(plan,cat,datetime.now(timezone.utc))
    a.private_dir(instance,False)
    root=instance/'public-tls-pilot'
    with a.locked(root):
        now=datetime.now(timezone.utc); validate_plan(plan,cat,now)
        if (root/'STOP').exists(): raise ValueError('Adquisición suspendida')
        objects=a.private_dir(root/'objects'); batches=a.private_dir(root/'batches')
        hosts=[r['hostname'] for r in plan['items']]
        recent=reservations(batches,now)
        cap=MAX_BATCH
        if plan['country']=='MULTI' and frequency_policy is None: raise ValueError('MULTI requiere política global revisada')
        if frequency_policy is not None:
            from . import sustainable_policy as sp
            if not reference.startswith('native-policy:'): raise ValueError('Política de frecuencia requiere campaña nativa')
            native_hash=reference.removeprefix('native-policy:')
            cap=sp.authorize(instance,cat,frequency_policy,native_hash,now,plan)
            # A revised frequency never authorizes reattempts; renewals come only from the reviewed scope.
            first_attempt_only(hosts,batches,sp.renewals(instance,cat,native_hash,now))
        if set(hosts)&(set(recent)|exclusions(root)) or len(recent)+len(hosts)>cap:
            raise ValueError('Límite de piloto, cooldown de 24h o exclusión')
        # A private key must already exist; no generation or rotation by this module.
        exe,version=n.require_openssl(); ca=f.CA_BUNDLE.read_bytes()
        if not ca or len(ca)>8_000_000: raise ValueError('Bundle CA inválido')
        with a.locked(instance/'attestation'):
            kid,private,public=active_key(instance)
        dest=batches/digest; dest.mkdir(mode=0o700)  # never replay the same plan
        review={'reviewed_at':now.isoformat(),'reviewer':reviewer,'reference':reference,'basis':basis,
                'status':'OPERATOR_METHOD_REVIEW_DECLARED_NOT_LEGAL_CERTIFICATION','publication_eligible':False}
        if frequency_policy is not None: review['frequency_policy_sha256']=frequency_policy
        a.write_atomic(dest/'plan.json',a.canonical(plan)); a.write_atomic(dest/'review.json',a.canonical(review))
        a.write_atomic(dest/'reservation.json',a.canonical({'reserved_at':now.isoformat(),'hosts':hosts}))
        results=[]; interrupted=None
        for i,host in enumerate(hosts):
            if i: time.sleep(3)
            if (root/'STOP').exists() or host in exclusions(root) or datetime.now(timezone.utc)>=utc(plan['expires_at']): break
            if frequency_policy is not None:
                sp.authorize(instance,cat,frequency_policy,native_hash,datetime.now(timezone.utc),plan)
            # Check current key state before each contact; signed history remains private.
            with a.locked(instance/'attestation'):
                if a.state(instance/'attestation')['active']!=kid: raise ValueError('Clave activa cambió')
                raw,body=capture(host,exe,version,ca)
                if network_doubt(body) and not local_network_ok(exe,version,ca):
                    interrupted='LOCAL_NETWORK'; break
                if raw is not None: put_object(objects,raw)
                body.update(plan_sha256=digest,review_sha256=a.sha(a.canonical(review)))
                env=seal(body,kid,private,public)
                verify_record(instance,env,plan,review,objects)
                a.write_atomic(dest/(str(i)+'.json'),a.canonical(env))
            results.append({'hostname':host,'state':body['state'],'parameters':body['parameters'],'certificate_sha256':body['certificate_sha256'],
                            **({'failure_diagnostic':body['failure_diagnostic']} if 'failure_diagnostic' in body else {})})
        return {'engine':ENGINE,'plan_sha256':digest,'reserved':len(hosts),'recorded':len(results),
                'results':results,'publication_enabled':False,'llm_calls':0,**({'interrupted':interrupted} if interrupted else {})}


# A batch plan lists every catalogue domain outside the batch ('excluded'), so it grows with the catalogue: at 7162 rows
# it passed the old 100 kB read limit and the engine could not read back a batch it had just written (2026-12-16). The
# limit is raised in place; no record or verification rule changes.
MAX_PLAN=8_000_000

# Verification cache (added in place on 2026-12-26 at the operator's request). A campaign recomputes coverage after
# every batch, and re-verifying the whole signed history each time (two OpenSSL processes per record) had become
# most of the night: about 170 s of CPU per batch of 5 sites at 11,000 records. Two changes, neither of which
# accepts a record that the full verification would reject:
#  * the SPKI digest of a public key is computed once per process and key, not once per record (same bytes, same
#    digest); this also speeds up the full verification;
#  * verified_history(instance, cache=True), used only by the per-batch coverage (sector_certificates.snapshot),
#    skips the ML-DSA signature and replay checks of a batch that has already verified clean with exactly the same
#    files: the private file verified-batches.json keeps, per batch, the sha256 of its name and of every file read
#    (plan, review, reservation and each record). Any changed, added or missing file means a full verification of
#    that batch. The whole cache is void when the keyring, a public key, the verifier's code or the OpenSSL build
#    changes. A batch with any rejected record is never cached. Even on a cache hit the key must still be ACTIVE or
#    RETIRED and every certificate object must still match its digest. Pause release, publication and the
#    scientific reports keep the full verification (cache=False, the default).
CACHE_SCHEMA='QM-VERIFIED-BATCHES-1'
CACHE_FILE='verified-batches.json'
MAX_CACHE=50_000_000
_KEY_IDS={}


def _key_id(public):
    digest=a.sha(public)
    if digest not in _KEY_IDS: _KEY_IDS[digest]=a.key_id(public)
    return _KEY_IDS[digest]


def _verify_context(instance,keyring):
    keys={}
    for kid in sorted(keyring['keys']):
        try: keys[kid]=a.sha(a.private_read(instance/'attestation'/'keys'/kid/'public.pem',10000))
        except (ValueError,OSError): keys[kid]=None
    code={m.__name__:a.sha(Path(m.__file__).read_bytes()) for m in (a,ci,n,f,core,sys.modules[__name__])}
    return a.sha(a.canonical({'schema':CACHE_SCHEMA,'keyring':keyring,'public_keys':keys,'code':code,
                              'openssl':a.run('version','-a').decode('utf-8','replace')}))


def _load_cache(root,context):
    try:
        d=a.parse(a.private_read(root/CACHE_FILE,MAX_CACHE))
        if (isinstance(d,dict) and d.get('schema')==CACHE_SCHEMA and d.get('context')==context and isinstance(d.get('batches'),dict)):
            return {k:v for k,v in d['batches'].items() if isinstance(k,str) and isinstance(v,str) and a.HEX.fullmatch(v)}
    except (ValueError,OSError,KeyError,TypeError): pass
    return {}


def _batch_fingerprint(name,files):
    return a.sha(a.canonical([name,[[k,a.sha(v)] for k,v in files]]))


def _replay_cached(env,keyring,objects):
    # The signature and replay of these exact bytes passed before; key status and objects are checked again.
    body=env['body']
    if set(env)!={'body','report_sha256','signature_b64'} or keyring['keys'].get(body['key_id'],{}).get('status') not in ('ACTIVE','RETIRED'):
        raise ValueError('Clave no confiable o revocada')
    if body['state']=='CLASSIFIED':
        digest=body['certificate_sha256']
        if not a.HEX.fullmatch(digest) or a.sha(a.private_read(objects/(digest+'.der'),ci.MAX_CERT))!=digest: raise ValueError('Certificado alterado')
    return body


def verified_history(instance,cache=False):
    root=instance/'public-tls-pilot'; rows=[]; rejected=0; reserved=0
    if (root/'batches').exists():
        a.private_dir(root,False); batches=a.private_dir(root/'batches',False); objects=a.private_dir(root/'objects',False)
        if cache:
            keyring=a.state(instance/'attestation'); context=_verify_context(instance,keyring)
            known=_load_cache(root,context); clean={}
        for p in sorted(batches.iterdir()):
            try:
                a.private_dir(p,False)
                raw={name:a.private_read(p/name,limit) for name,limit in (('plan.json',MAX_PLAN),('review.json',20000),('reservation.json',20000))}
                plan=a.parse(raw['plan.json']); review=a.parse(raw['review.json']); reservation=a.parse(raw['reservation.json'])
                records=hit=fingerprint=None
                if cache:
                    # Read every record once: what is fingerprinted is exactly what is verified. On any trouble here the
                    # batch falls back to the uncached path below, with its usual per-record accounting.
                    try:
                        records={}
                        for i in range(len(reservation['hosts'])):
                            q=p/(str(i)+'.json')
                            if q.exists(): records[i]=a.private_read(q,MAX_OUTPUT)
                        fingerprint=_batch_fingerprint(p.name,[*sorted(raw.items()),*[(str(i)+'.json',b) for i,b in sorted(records.items())]])
                        hit=known.get(p.name)==fingerprint
                    except (ValueError,OSError,KeyError,TypeError,OverflowError): records=fingerprint=None; hit=False
                if (not hit and p.name!=a.sha(a.canonical(plan))) or reservation['hosts']!=[r['hostname'] for r in plan['items']] or reservation['reserved_at']!=review['reviewed_at']: raise ValueError('Lote inválido')
                reserved+=len(reservation['hosts']); bad=0
                for i,host in enumerate(reservation['hosts']):
                    if records is not None:
                        if i not in records: continue
                    elif not (p/(str(i)+'.json')).exists(): continue
                    try:
                        env=a.parse(records[i] if records is not None else a.private_read(p/(str(i)+'.json'),MAX_OUTPUT))
                        body=_replay_cached(env,keyring,objects) if hit else verify_record(instance,env,plan,review,objects)
                        if body['hostname']!=host: raise ValueError('Registro fuera de posición')
                        rows.append({**body, "catalogue_sha256": plan["catalogue_sha256"]})
                    except (ValueError,OSError,KeyError,TypeError,OverflowError): rejected+=1; bad+=1
                if cache and fingerprint is not None and not bad: clean[p.name]=fingerprint
            except (ValueError,OSError,KeyError,TypeError,OverflowError): rejected+=1
        if cache and clean!=known:
            try: a.write_atomic(root/CACHE_FILE,a.canonical({'schema':CACHE_SCHEMA,'context':context,'batches':clean}),replace=True)
            except OSError: pass
    return rows, rejected, reserved


def history(instance):
    rows, rejected, reserved = verified_history(instance)
    # One latest record per host, never infer from older records after failure.
    latest={}
    for r in sorted(rows,key=lambda x:x['finished_at']): latest[r['hostname']]=r
    good=[r for r in latest.values() if r['state']=='CLASSIFIED']
    def dist(key): return dict(Counter(r['parameters'][key] for r in good if r['parameters'][key] is not None))
    return {'engine':ENGINE,'scope':SCOPE,'reserved_slots':reserved,'valid_signed_records':len(rows),'rejected_records_or_batches':rejected,
            'latest_domains':len(latest),'latest_classified_domains':len(good),'states':dict(Counter(r['state'] for r in latest.values())),
            'group_distribution':dist('group'),'handshake_signature_distribution':dist('handshake_signature_scheme'),
            'cipher_distribution':dist('cipher'),'unique_certificates':len({r['certificate_sha256'] for r in rows if r['state']=='CLASSIFIED'}),
            'publication_enabled':False,'network_calls':0,'llm_calls':0,'limitations':['PILOT_NOT_POPULATION_ESTIMATE','CURRENT_LOCAL_KEY_TRUST','NO_INDEPENDENT_TIMESTAMP','NO_ORIGIN_OR_PROVIDER_INFERENCE','NO_REVOCATION_CHECK_OF_PEER_CERTIFICATE']}


def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='cmd',required=True)
    q=sub.add_parser('prepare'); q.add_argument('--csv',default='examples/institutions.csv');q.add_argument('--country',required=True);q.add_argument('--sector',required=True);q.add_argument('--limit',type=int,default=3);q.add_argument('--exclude',action='append',default=[]);q.add_argument('--out',required=True)
    q=sub.add_parser('run');q.add_argument('--csv',default='examples/institutions.csv');q.add_argument('--plan',required=True);q.add_argument('--expect-plan-sha256',required=True);q.add_argument('--reviewer',required=True);q.add_argument('--review-reference',required=True);q.add_argument('--review-basis',required=True);q.add_argument('--confirm-reviewed-method',action='store_true')
    sub.add_parser('history')
    args=p.parse_args()
    try:
        if os.environ.get('QMONITOR_MODE','research')!='research': raise ValueError('Solo modo research')
        instance=Path(os.environ.get('QMONITOR_INSTANCE',Path(__file__).resolve().parents[1]/'instance'))
        if args.cmd=='history': result=history(instance)
        else:
            cat=campaign.catalogue(a.read_limited(args.csv,campaign.MAX_CSV))
            if args.cmd=='prepare':
                plan=prepare(cat,args.country,args.sector,args.limit,args.exclude); raw=a.canonical(plan);a.write_atomic(Path(args.out),raw)
                result={**plan,'plan_sha256':a.sha(raw)}
            else:
                plan=a.parse(a.private_read(Path(args.plan),MAX_PLAN));result=run(instance,cat,plan,args.expect_plan_sha256,args.reviewer,args.review_reference,args.review_basis,args.confirm_reviewed_method)
        print(json.dumps(result,indent=2,ensure_ascii=False))
    except (ValueError,OSError,KeyError,TypeError,RuntimeError,subprocess.TimeoutExpired) as exc: p.exit(1,f'Operación rechazada: {exc}\n')

if __name__=='__main__': main()
