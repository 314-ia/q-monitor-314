"""Private distribution of exact negotiated TLS parameters; no network or inference."""
from collections import Counter, defaultdict
from . import advanced_science as s, native_ledger as l

GROUPS = {'X25519MLKEM768','SecP256r1MLKEM768','SecP384r1MLKEM1024','MLKEM512','MLKEM768','MLKEM1024','X25519','X448','P-256','P-384','P-521','secp256r1','secp384r1','secp521r1'}
GROUP_ALIASES = {'secp256r1':'P-256','secp384r1':'P-384','secp521r1':'P-521'}
HYBRID = {'X25519MLKEM768','SecP256r1MLKEM768','SecP384r1MLKEM1024','MLKEM512','MLKEM768','MLKEM1024'}   # ML-KEM, hybrid or pure (0.9.22)
SIG_ALIASES = {f'{p}{n}':f'ML-DSA-{n}' for p in ('mldsa','ml-dsa-') for n in (44,65,87)}
CLASSICAL_SIG = {'rsa_pss_'+k+'_'+h for k in ('rsae','pss') for h in ('sha256','sha384','sha512')} | {'ecdsa_secp256r1_sha256','ecdsa_secp384r1_sha384','ecdsa_secp521r1_sha512','ed25519','ed448'}
CIPHERS = {'TLS_AES_128_GCM_SHA256','TLS_AES_256_GCM_SHA384','TLS_CHACHA20_POLY1305_SHA256','TLS_AES_128_CCM_SHA256','TLS_AES_128_CCM_8_SHA256'}
FIELDS = ('group','handshake_signature_scheme','cipher')


def parameters(r, classes):
    if r.get('verified_handshake') is not True or r.get('protocol')!='TLSv1.3':
        return (None,None,None)
    g=r.get('group'); sig=r.get('handshake_signature_scheme'); cipher=r.get('cipher')
    g=g if isinstance(g,str) and g in GROUPS and classes[0]==('HYBRID_PQC_OBSERVED' if g in HYBRID else 'CLASSICAL_OBSERVED') else None
    g=GROUP_ALIASES.get(g,g)
    sig=sig.lower() if isinstance(sig,str) else None
    if sig in SIG_ALIASES and classes[1]=='ML_DSA_OBSERVED': sig=SIG_ALIASES[sig]
    elif sig not in CLASSICAL_SIG or classes[1]!='CLASSICAL_OBSERVED': sig=None
    cipher=cipher if isinstance(cipher,str) and cipher in CIPHERS else None
    return (g,sig,cipher)


def select(rows,domains,cut,days,source,catalogue_sha):
    # Reuse the existing eligibility gate for each record; only latest eligible
    # record per domain, never backfill an unsuccessful newer observation.
    if type(days) is not int or not 1<=days<=365: raise ValueError('Ventana 1–365 días')
    if source not in ('native','imported'): raise ValueError('Fuente desconocida')
    families,quality=s.select(rows,domains,cut,days,source,catalogue_sha)
    candidates=defaultdict(list)
    for r in rows:
        one,_=s.select([r],domains,cut,days,source,catalogue_sha)
        if one:
            host,classes=next(iter(one.items()))
            candidates[host].append((l.time_value(r['observed_at']),classes,parameters(r,classes)))
    selected={}; conflicts=0
    for host,items in candidates.items():
        newest=max(x[0] for x in items)
        current={(classes,params) for t,classes,params in items if t==newest}
        if len(current)!=1:
            selected[host]=(None,None,None);conflicts+=1
        else:
            classes,params=next(iter(current));selected[host]=params
    if set(selected)!=set(families): raise ValueError('Selección inconsistente')
    return selected,{**quality,'conflicting_latest_parameter_domains':conflicts}


def cell(domains,selected):
    values=[selected[d] for d in sorted(domains) if d in selected]
    result={'domains':len(domains),'domains_with_recent_record':len(values),'domains_without_recent_record':len(domains)-len(values)}
    for idx,k in enumerate(FIELDS):
        counts=Counter(v[idx] for v in values if v[idx] is not None); n=sum(counts.values())
        result[k]={'known_domains':n,'indeterminate_recent':len(values)-n,'coverage':s.ratio(n,len(domains)),
                   'distribution':[{'parameter':name,**s.ratio(count,n)} for name,count in sorted(counts.items())]}
    return result


def compute(rows,domains,cut,days,source,catalogue_sha):
    selected,quality=select(rows,domains,cut,days,source,catalogue_sha)
    return {'source':source,'quality':quality,'overall':cell(domains,selected),'publication_eligible':False,
            'limitations':['LATEST_ELIGIBLE_PER_DOMAIN','EXACT_PARAMETER_ALLOWLIST','CLIENT_PROFILE_DEPENDENT','HANDSHAKE_SIGNATURE_NOT_CERTIFICATE_CHAIN','CIPHER_SUITE_NOT_KEY_EXCHANGE','CURRENT_LOCAL_TRUST','NO_SUPPORT_OR_ORIGIN_INFERENCE','NO_POPULATION_ESTIMATE']}
