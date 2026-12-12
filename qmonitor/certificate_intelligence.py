"""Offline X.509 parameter inspection. No network, institutional inference or metric writes."""
import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from . import core, collect
from .document_acquisition import bounded
from .native_observation import sha, canonical, write_report

LEGACY_ENGINE = 'CERTIFICATE-INTELLIGENCE-1.0'
ENGINE = 'CERTIFICATE-INTELLIGENCE-1.1'
MAX_CERT = 256_000
ML_DSA = {f'2.16.840.1.101.3.4.3.{i}': f'ML-DSA-{n}' for i, n in [(17,44),(18,65),(19,87)]}
SLH_DSA = {oid: name for oid, name in collect.SIG_OIDS.items() if name.startswith('SLH-DSA-')}
ML_KEM = {f'2.16.840.1.101.3.4.4.{i}': f'ML-KEM-{n}' for i,n in [(1,512),(2,768),(3,1024)]}
SUBJECT = {**ML_DSA, **SLH_DSA, **ML_KEM,
    '1.2.840.113549.1.1.1':'RSA', '1.2.840.113549.1.1.10':'RSA-PSS',
    '1.2.840.10045.2.1':'EC', '1.2.840.10040.4.1':'DSA',
    '1.3.101.110':'X25519','1.3.101.111':'X448',
    '1.3.101.112':'Ed25519','1.3.101.113':'Ed448'}
SIGNATURE = {**collect.SIG_OIDS, '1.3.101.113':'Ed448',
    '1.2.840.113549.1.1.5':'RSA-SHA1', '1.2.840.10045.4.1':'ECDSA-SHA1'}


def label(oid, mapping):
    algorithm = mapping.get(oid)
    family = ('PQC_SIGNATURE' if oid in ML_DSA or oid in SLH_DSA else
              'PQC_KEM' if oid in ML_KEM and mapping is SUBJECT else
              'CLASSICAL' if algorithm else 'UNRECOGNIZED')
    # A KEM OID in signatureAlgorithm is not a recognized signature.
    return {'oid': oid, 'algorithm': algorithm, 'family': family}


def san_match(hostname, names):
    """DNS-ID matching only; no CN fallback or claim of certificate trust."""
    names = [name.lower() for name in names]
    if hostname in names:
        return 'EXACT'
    for name in names:
        if not name.startswith('*.') or name.count('*') != 1:
            continue
        suffix = name[2:]
        # Conservative local DNS grammar; disallow single-label suffixes.
        if core.valid_domain(suffix) and hostname.split('.', 1)[1] == suffix:
            return 'WILDCARD'
    return None


def inspect(raw, hostname, source_ref, *, engine=ENGINE):
    if engine not in (ENGINE, LEGACY_ENGINE): raise ValueError('Motor X.509 desconocido')
    if not isinstance(raw, bytes) or not raw or len(raw)>MAX_CERT:
        raise ValueError('Certificado vacío o supera límite')
    if not core.valid_domain(hostname): raise ValueError('Hostname exacto normalizado requerido')
    if not core.valid_url(source_ref) or len(source_ref)>350 or any(c.isspace() for c in source_ref):
        raise ValueError('Referencia HTTPS declarada requerida; no se consulta')
    if raw.lstrip().startswith(b'-----BEGIN'):
        if not re.fullmatch(rb'\s*-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+\s*-----END CERTIFICATE-----\s*',raw):
            raise ValueError('Solo un certificado PEM; no cadenas ni claves')
        cert=x509.load_pem_x509_certificate(raw)
    else:
        cert=x509.load_der_x509_certificate(raw)
        if cert.public_bytes(serialization.Encoding.DER)!=raw:
            raise ValueError('DER no exacto')
    try: names=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound: names=[]
    match = san_match(hostname, names)
    if engine == LEGACY_ENGINE and match != 'EXACT':
        raise ValueError('SAN exacto requerido; CN y wildcard no sustituyen identidad')
    if match is None: raise ValueError('SAN DNS no coincide con hostname; sin fallback CN')
    try: bc=cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound: bc=None
    if bc is True: raise ValueError('Certificado CA no elegible para inspección de titular')
    der=cert.public_bytes(serialization.Encoding.DER)
    body={'schema':1,'engine':engine,'scope':'OFFLINE_CERTIFICATE_ARTIFACT_ONLY',
        'hostname':hostname,'source_ref_declared':source_ref,
        'artifact_sha256':sha(raw),'certificate_der_sha256':sha(der),
        'subject_public_key':label(cert.public_key_algorithm_oid.dotted_string,SUBJECT),
        'issuer_signature_algorithm':label(cert.signature_algorithm_oid.dotted_string,SIGNATURE),
        'not_before_utc':cert.not_valid_before_utc.isoformat(),
        'not_after_utc':cert.not_valid_after_utc.isoformat(),
        'exact_dns_san':match == 'EXACT','basic_constraints_ca':bc,
        'chain_verified':False,'source_authenticated':False,'ct_inclusion_verified':False,
        'tls_handshake_observed':False,'deployment_inferred':False,
        'institutional_evidence':False,'publication_eligible':False,
        'network_calls':0,'llm_calls':0,
        'limitations':['OID_DECLARATION_NOT_SIGNATURE_VALIDATION','SOURCE_REFERENCE_OPERATOR_DECLARED',
        'NO_CHAIN_OR_REVOCATION_VALIDATION','NO_TLS_NEGOTIATION_OR_DEPLOYMENT_INFERENCE',
        'NO_INSTITUTIONAL_IDENTITY_INFERENCE']}
    if engine == ENGINE: body['dns_san_match'] = match
    return {**body,'report_sha256':sha(canonical(body))}


def verify(raw, report):
    if not isinstance(report,dict): raise ValueError('Informe inválido')
    expected=inspect(raw,report['hostname'],report['source_ref_declared'],engine=report['engine'])
    if canonical(expected)!=canonical(report): raise ValueError('Informe no coincide con reclasificación')
    return {'status':'REPLAY_PASS','report_sha256':expected['report_sha256'],
            'network_calls':0,'llm_calls':0,'authenticity_verified':False}


def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='cmd',required=True)
    sub.add_parser('status'); a=sub.add_parser('inspect'); a.add_argument('--file',required=True); a.add_argument('--hostname',required=True); a.add_argument('--source-ref',required=True); a.add_argument('--out',required=True)
    a=sub.add_parser('verify'); a.add_argument('--file',required=True); a.add_argument('--report',required=True)
    args=p.parse_args()
    try:
        if args.cmd=='status': result={'engine':ENGINE,'network_execution_enabled':False,'publication_enabled':False,'llm_calls':0}
        elif args.cmd=='inspect':
            result=inspect(bounded(Path(args.file),MAX_CERT),args.hostname,args.source_ref)
            write_report(Path(args.out),result)
        else:
            from .deterministic import strict_json
            result=verify(bounded(Path(args.file),MAX_CERT),strict_json(bounded(Path(args.report),MAX_CERT)))
    except (ValueError, OSError, KeyError, TypeError) as e: p.exit(1,f'Error: {e}\n')
    print(json.dumps(result,indent=2,ensure_ascii=False))

if __name__=='__main__': main()
