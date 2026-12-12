"""Standing authorization of the operator for the sector campaigns of a catalogue edition.

While it exists, the wrapper registers the scope and frequency reviews of a sector and starts its
campaign without asking at the terminal. The policies written that way say so in their own text:
nobody reviewed that scope by hand. It never covers a recovery after a STOP marker, which stays
interactive, and it changes none of the engine's limits (shared quota, batches, one session, no retry).
"""
import argparse, json, os, sys, tempfile
from datetime import datetime, timezone
from pathlib import Path
from . import attestation as a, public_tls_pilot as pilot

SCHEMA = 'QMONITOR-CAMPAIGN-AUTHORIZATION-1'
NAME = 'campaign-authorization.json'
LIMIT = 20_000
MAX_NEW = (1, 2000)          # bounds of the operator's own ceiling of first-time sites per sector and run
DEFAULT_MAX_NEW = 250
TEXTS = ('authorized_by', 'reference', 'instruction', 'recorded_by')
FIELDS = {'schema', 'authorized_at', 'max_new_sites_per_sector', *TEXTS}


def path(instance):
    return Path(instance) / NAME


def validate(obj):
    if not isinstance(obj, dict) or set(obj) != FIELDS or obj['schema'] != SCHEMA:
        raise ValueError('Autorización permanente con formato inesperado')
    for key in TEXTS:
        if pilot.text(obj[key]) != obj[key]:
            raise ValueError('Autorización permanente: texto inválido en ' + key)
    if len(obj['reference']) > 200 or len(obj['authorized_by']) > 200:
        raise ValueError('Autorización permanente: responsable o referencia demasiado largos')
    n = obj['max_new_sites_per_sector']
    if type(n) is not int or not MAX_NEW[0] <= n <= MAX_NEW[1]:
        raise ValueError('Autorización permanente: máximo de sitios nuevos fuera de rango')
    at = datetime.fromisoformat(obj['authorized_at'])
    if at.tzinfo is None:
        raise ValueError('Autorización permanente: fecha sin zona horaria')
    return obj


def load(instance):
    """The authorization in force, or None when there is none. An unreadable one is an error."""
    try:
        raw = a.private_read(path(instance), LIMIT)
    except FileNotFoundError:
        return None
    return validate(a.parse(raw))


def grant(instance, by, reference, instruction, recorded_by, max_new=DEFAULT_MAX_NEW, at=None):
    instance = a.private_dir(instance, False)
    if path(instance).exists() or path(instance).is_symlink():
        raise ValueError('Ya hay una autorización permanente; revocarla antes de registrar otra')
    at = at or datetime.now(timezone.utc)
    obj = validate({'schema': SCHEMA, 'authorized_at': at.isoformat(), 'authorized_by': pilot.text(by),
                    'reference': pilot.text(reference), 'instruction': pilot.text(instruction),
                    'recorded_by': pilot.text(recorded_by), 'max_new_sites_per_sector': max_new})
    fd, tmp = tempfile.mkstemp(prefix='.authorization-', dir=instance)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(a.canonical(obj) + b'\n'); f.flush(); os.fsync(f.fileno())
        os.link(tmp, path(instance))    # never replaces a file that appeared meanwhile
    finally:
        os.unlink(tmp)
    return obj


def revoke(instance):
    try:
        path(instance).unlink()
    except FileNotFoundError:
        return False
    return True


def declarations(auth, sector, scope, scope_sha256):
    """What the wrapper registers for one sector: reviewer, then reference and basis of scope and frequency."""
    if scope.get('sector') != sector or not isinstance(scope.get('items'), list):
        raise ValueError('Alcance inesperado para la autorización permanente')
    renewals = scope.get('renewals') or {}
    hosts = [i['hostname'] for i in scope['items']]
    new = sum(h not in renewals for h in hosts)
    if new > auth['max_new_sites_per_sector']:
        raise ValueError('El alcance tiene %d sitios de primera medición y la autorización permanente admite hasta %d por sector'
                         % (new, auth['max_new_sites_per_sector']))
    who = {'reference': auth['reference'], 'day': auth['authorized_at'][:10], 'by': auth['authorized_by']}
    under = 'bajo la autorización permanente %(reference)s del %(day)s (%(by)s)' % who
    tag = '%s-%s' % (auth['reference'], sector)
    out = {
        'reviewer': 'Registro automático · autorización permanente de %(by)s' % who,
        'scope_reference': '%s-ALCANCE-%s' % (tag, scope_sha256[:12]),
        'scope_basis': 'Registro automático, sin revisión manual de este alcance, %s. Alcance generado por el motor: '
                       '%d sitios de primera medición y %d renovaciones.' % (under, new, len(hosts) - new),
        'frequency_reference': '%s-FRECUENCIA-%s' % (tag, scope_sha256[:12]),
        'frequency_basis': 'Registro automático, sin revisión manual de esta propuesta, %s. Frecuencia propuesta por el motor: '
                           'cupo compartido de 24 horas, lotes de hasta 5, una sesión por sitio, sin reintentos.' % under,
    }
    return {k: pilot.text(v) for k, v in out.items()}


ORDER = ('reviewer', 'scope_reference', 'scope_basis', 'frequency_reference', 'frequency_basis')


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    g = sub.add_parser('grant')
    for arg in ('by', 'reference', 'instruction', 'recorded-by'):
        g.add_argument('--' + arg, required=True)
    g.add_argument('--max-new-sites-per-sector', type=int, default=DEFAULT_MAX_NEW)
    sub.add_parser('revoke'); sub.add_parser('show')
    d = sub.add_parser('declarations')
    d.add_argument('--sector', required=True); d.add_argument('--scope', required=True)
    args = p.parse_args(argv)
    instance = Path(os.environ.get('QMONITOR_INSTANCE', Path(__file__).resolve().parents[1] / 'instance'))
    try:
        if args.command == 'grant':
            print(json.dumps(grant(instance, args.by, args.reference, args.instruction, args.recorded_by,
                                   args.max_new_sites_per_sector), ensure_ascii=False, indent=1))
        elif args.command == 'revoke':
            print('Autorización permanente revocada.' if revoke(instance) else 'No había autorización permanente.')
        else:
            auth = load(instance)
            if auth is None:
                raise ValueError('No hay autorización permanente')
            if args.command == 'show':
                print(json.dumps(auth, ensure_ascii=False, indent=1))
            else:
                raw = a.private_read(args.scope, 2_000_000)
                values = declarations(auth, args.sector, a.parse(raw), a.sha(a.canonical(a.parse(raw))))
                print('\n'.join(values[k] for k in ORDER))
    except (ValueError, OSError, TypeError, KeyError) as e:
        p.exit(1, 'Autorización permanente: %s\n' % e)


if __name__ == '__main__':
    main()
