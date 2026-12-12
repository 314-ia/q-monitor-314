"""Manually authorized, single-session TLS pilot on I-314's own public services.
No catalogue input, no arbitrary hosts, no HTTP, no scheduler or publication.
"""
import argparse
import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from . import native_observation as native

TARGETS = ('i-314.com', 'qlab.i-314.com')
CA_BUNDLE = Path('/etc/ssl/certs/ca-certificates.crt')
ENGINE = 'NATIVE-FIELD-1.0'


def authorize(host, confirmed, reference):
    if host not in TARGETS:
        raise ValueError('Hostname fuera del alcance fijo del piloto I-314.')
    if not confirmed or not isinstance(reference, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._/-]{2,79}', reference):
        raise ValueError('Se requiere confirmación de autorización y referencia interna válida.')


def public_address(value):
    ip = ipaddress.ip_address(value)
    if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_unspecified or ip.is_loopback or ip.is_link_local or getattr(ip, 'ipv4_mapped', None):
        raise ValueError('El resolver devolvió una dirección no admitida para este piloto.')
    return ip


def resolve(host):
    if host not in TARGETS:
        raise ValueError('Hostname fuera del piloto.')
    result = native.invoke(['/usr/bin/getent', 'ahosts', host], timeout=8)
    if result.returncode or len(result.stdout) > 65536:
        raise ValueError('No se pudo resolver el hostname en el sistema.')
    ips = set()
    for line in result.stdout.decode('ascii', 'strict').splitlines():
        fields = line.split()
        if fields:
            ips.add(public_address(fields[0]))
    if not ips:
        raise ValueError('El resolver no devolvió direcciones admitidas.')
    return [str(x) for x in sorted(ips, key=lambda x:(x.version, int(x)))]


def command(exe, host, address, ca):
    if host not in TARGETS:
        raise ValueError('Hostname fuera del piloto.')
    ip = public_address(address)
    endpoint = f'[{ip}]:443' if ip.version == 6 else f'{ip}:443'
    return [exe, 's_client', '-connect', endpoint, '-servername', host,
            '-verify_hostname', host, '-verify_return_error', '-CAfile', str(ca),
            '-no-CApath', '-no-CAstore', '-tls1_3', '-groups', native.PROFILE,
            '-brief', '-no_ign_eof', '-no_ticket']


def observe(host, confirmed, reference):
    authorize(host, confirmed, reference)  # before any network or process invocation
    exe, version = native.require_openssl()
    ca_bytes = CA_BUNDLE.read_bytes()
    if not ca_bytes or len(ca_bytes) > 8_000_000:
        raise ValueError('Bundle CA local ausente o de tamaño inesperado.')
    started = native.now()
    addresses = resolve(host)
    address = addresses[0]  # exactly one session, IPv4 preferred, no fallback
    with tempfile.TemporaryDirectory(prefix='qmonitor-field-') as temp:
        ca = Path(temp)/'ca.pem'; ca.write_bytes(ca_bytes)
        try:
            result = native.invoke(command(exe, host, address, ca), timeout=15)
            rc, raw, failure = result.returncode, result.stderr, None
        except subprocess.TimeoutExpired as exc:
            rc, raw, failure = None, exc.stderr or b'', 'TIMEOUT'
    parsed = native.parse_summary(raw, rc if rc is not None else -1, host)
    body = {'schema':1, 'engine':ENGINE, 'scope':'I314_OWN_PUBLIC_ENDPOINT_PILOT',
            'publication_eligible':False, 'institutional_evidence':False,
            'authorization_ref':reference, 'operator_confirmed_authorization':True,
            'hostname':host, 'port':443, 'resolved_addresses':addresses, 'selected_address':address,
            'started_at':started, 'finished_at':native.now(), 'openssl':version,
            'ca_bundle_sha256':native.sha(ca_bytes), 'client_groups':native.PROFILE,
            'protocol_profile':'TLSv1.3 only', 'returncode':rc, 'failure':failure,
            'session_attempts':1, 'http_requests':0, 'llm_calls':0,
            'attribution':'UNDETERMINED', 'origin_protection':'UNKNOWN',
            'transcript':raw.decode('utf-8','replace'),
            'transcript_b64':base64.b64encode(raw).decode('ascii'), 'transcript_sha256':native.sha(raw),
            **parsed}
    return {**body, 'report_sha256':native.sha(native.canonical(body))}


def verify_report(report):
    """Checksum and parser consistency only; not authenticity or authorization proof."""
    if not isinstance(report, dict): return False
    try:
        body = dict(report); digest = body.pop('report_sha256')
        if digest != native.sha(native.canonical(body)): return False
        if body['schema'] != 1 or body['engine'] != ENGINE or body['scope'] != 'I314_OWN_PUBLIC_ENDPOINT_PILOT': return False
        if body['publication_eligible'] is not False or body['institutional_evidence'] is not False: return False
        if body['attribution'] != 'UNDETERMINED' or body['origin_protection'] != 'UNKNOWN': return False
        if body['session_attempts'] != 1 or body['http_requests'] != 0 or body['llm_calls'] != 0: return False
        authorize(body['hostname'], body['operator_confirmed_authorization'] is True, body['authorization_ref'])
        if body['port'] != 443 or body['client_groups'] != native.PROFILE or body['protocol_profile'] != 'TLSv1.3 only': return False
        if body['selected_address'] not in body['resolved_addresses']: return False
        for value in body['resolved_addresses']: public_address(value)
        raw = base64.b64decode(body['transcript_b64'], validate=True)
        if body['transcript_sha256'] != native.sha(raw) or body['transcript'] != raw.decode('utf-8','replace'): return False
        parsed = native.parse_summary(raw, body['returncode'] if body['returncode'] is not None else -1, body['hostname'])
        return all(body.get(key) == val for key,val in parsed.items())
    except (KeyError, TypeError, ValueError, OverflowError): return False


def save_observation(path, host, confirmed, reference):
    authorize(host, confirmed, reference)
    # Reserve exclusively before contacting the service; never overwrite existing files.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        # On interruption an incomplete file is retained; verification rejects it.
        report = observe(host, confirmed, reference)
        f.write(native.canonical(report)+b'\n'); f.flush(); os.fsync(f.fileno())
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='cmd',required=True)
    sub.add_parser('status')
    obs=sub.add_parser('observe'); obs.add_argument('--host',choices=TARGETS,required=True)
    obs.add_argument('--confirm-authorized',action='store_true'); obs.add_argument('--authorization-ref',required=True); obs.add_argument('--out',required=True)
    check=sub.add_parser('verify-report'); check.add_argument('path')
    a=p.parse_args()
    try:
        if a.cmd=='status':
            _,version=native.require_openssl(); print(json.dumps({'engine':ENGINE,'openssl':version,'pilot_hosts':TARGETS,'automatic_execution':False,'third_party_campaigns':False,'llm_calls':0},indent=2)); return
        if a.cmd=='verify-report':
            path=Path(a.path)
            if path.stat().st_size>2_000_000: raise ValueError('Informe demasiado grande')
            valid=verify_report(json.loads(path.read_text(encoding='utf-8')))
            print(json.dumps({'integrity_and_parser_consistency':valid,'authenticated_signature':False},indent=2))
            if not valid: p.exit(2,'Informe no conforme.\n')
            return
        report=save_observation(a.out,a.host,a.confirm_authorized,a.authorization_ref)
        print(json.dumps({k:report[k] for k in ('hostname','verified_handshake','protocol','cipher','group','handshake_signature_scheme','key_exchange','authentication','attribution','failure','report_sha256')},indent=2))
        if not report['verified_handshake']: p.exit(2,'Sesión no concluyente; no equivale a ausencia de PQC.\n')
    except (ValueError,OSError,RuntimeError,subprocess.TimeoutExpired) as exc: p.exit(1,'Operación rechazada: '+str(exc)+'\n')

if __name__=='__main__': main()
