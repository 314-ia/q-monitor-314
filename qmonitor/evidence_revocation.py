"""Local irreversible exclusion markers for signed evidence; not key revocation."""
from pathlib import Path
from . import attestation as a


def marker(instance, source, ident):
    if source not in ('native','imported') or not isinstance(ident,str) or not a.HEX.fullmatch(ident):
        raise ValueError('Fuente o identificador inválido')
    return Path(instance)/'evidence-exclusions'/f'{source}-{ident}.json'


def excluded(instance, source, ident):
    p=marker(instance,source,ident)
    # Presence (including damaged marker) excludes; never treat a broken marker as approval.
    if p.parent.exists() or p.parent.is_symlink():
        a.private_dir(p.parent,False)
    return p.exists() or p.is_symlink()
