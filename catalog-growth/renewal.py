#!/usr/bin/env python3
"""Renovación nocturna: qué sitios ya medidos se vuelven a medir esta noche.

La Public Edition cuenta mediciones de hasta 30 días, así que cada sitio necesita una sesión nueva antes de ese
plazo. El motor ya sabe renovar (QMONITOR_RENEWAL_AFTER_DAYS, ver docs/SECTOR_GLOBAL.md): agrega al alcance de una
campaña todos los sitios cuya última sesión tiene al menos N días. No tiene tope, y el catálogo inicial se midió en
dos días: sin reparto, miles de sitios entrarían la misma noche. Este programa hace el reparto y no toca el motor.

Lee, sin escribir nada en el motor, qué sitios admite renovar hoy, cuántas altas hay por medir y cuánto queda del
cupo de 24 horas. Elige los de sesión más antigua: tantos como hagan falta para que, a ritmo parejo, ninguno pase de
TARGET_AGE días; nunca más de lo que deja el cupo, que las altas usan primero. Antes que ellos, apenas el motor
lo admite (MIN_AGE días), van los sitios cuya última sesión no fue concluyente, hasta PRIORITY_MAX por noche: un corte
de red o un fallo pasajero los deja fuera de las cifras, y así vuelven a ellas en una semana y no en tres (pedido del
13 de diciembre de 2026). Esos van aparte del ritmo parejo: no le quitan lugar a los de sesión más antigua. Deja, por industria, la lista de los
que esta noche NO se renuevan; scripts/catalogue_increment.sh la pasa al alcance como exclusiones de esa campaña (no
son exclusiones de política: la noche siguiente vuelven a ser candidatos).

El cupo del motor: una campaña puede reservar hasta el tope de 24 horas menos todo lo reservado en las últimas 24 horas,
de cualquier industria. Desde el 12 de diciembre de 2026 el tope es el catálogo global entero, igual para todas las
industrias (antes era acumulado en el orden de despliegue y la primera industria limitaba la noche). El total de una
noche no pasa de ese tope menos ROOM, el lugar para las altas de mañana, ni de NIGHT_MAX renovaciones.

    python catalog-growth/renewal.py plan --out DIR      elige; escribe DIR/<INDUSTRIA>.txt (los que esperan) y DIR/plan.json
    python catalog-growth/renewal.py plan                solo informa
    python catalog-growth/renewal.py plan --at 2026-12-20T06:00:00+00:00    simula otra fecha (solo informa)
    python catalog-growth/renewal.py sector DIR INDUSTRIA             para el envoltorio: días y archivo de exclusiones, o nada
    python catalog-growth/renewal.py check DIR INDUSTRIA RESULTADO    1 si el alcance trae más renovaciones que el plan

«plan» imprime una línea «Renovar esta noche: K …» y sale con 0 si pudo decidir, 3 si no pudo leer el estado del motor.
"""
import argparse, datetime, json, math, os, pathlib, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MIN_AGE = 7       # días: lo mínimo que admite el motor para una renovación
# 14 desde el 1 de enero de 2027 (antes 21): las noches terminaban con seis horas libres y el margen hasta los 30 días de la
# ventana publicada era de 9; con 14 quedan 16 días para las noches en que la estación no mide.
TARGET_AGE = 14   # días: a ritmo parejo, nadie espera más que esto
ALERT_AGE = 25    # días: desde aquí un sitio que no entra esta noche está por salir de las cifras
HORIZON = 8       # horas: los sitios que cumplen MIN_AGE días mientras corren las campañas de esta noche también esperan
MARGIN = 20       # reservas que se dejan sin usar en cada tope (controles del motor y lo que aquí no se modela)
ROOM = 150        # lugar que se deja en el tope de la primera industria para su campaña de mañana
PRIORITY_MAX = 200  # sitios cuya última sesión no fue concluyente que pasan primero, como mucho por noche
# Renovaciones como mucho por noche, aparte de las altas (desde el 18 de diciembre de 2026: antes este tope de 800 contaba
# también las altas, y con 800 o más altas por noche no se renovaba nada). 300 son unas 2 horas y media a unos 30 segundos
# por sitio. QMONITOR_RENEWAL_NIGHT_MAX lo cambia para una corrida (1 a 5000).
NIGHT_MAX = 300
try: NIGHT_MAX = int(os.environ['QMONITOR_RENEWAL_NIGHT_MAX']) if 1 <= int(os.environ.get('QMONITOR_RENEWAL_NIGHT_MAX', '0')) <= 5000 else NIGHT_MAX
except ValueError: pass
# Corrida forzada (QMONITOR_RENEWAL_EAGER=1): renueva los de sesión más antigua hasta NIGHT_MAX, no solo los que pide el ritmo parejo.
EAGER = os.environ.get('QMONITOR_RENEWAL_EAGER') == '1'


def nights(age):
    """Noches que le quedan a un sitio de `age` días, contando esta, para renovarse antes de pasar de TARGET_AGE."""
    return max(1, math.floor(TARGET_AGE - age) + 1)


def need(ages):
    """Cuántos hay que renovar esta noche para llegar a todos a tiempo a ritmo parejo. `ages`: de mayor a menor."""
    return max((math.ceil(k / nights(age)) for k, age in enumerate(ages, 1)), default=0)


def select(ready, at, caps, first, recent, inconclusive=frozenset()):
    """Los sitios a renovar esta noche, por industria, y cuántos harían falta.

    ready   {industria: {sitio: fecha de su última sesión}}: los que el motor admite renovar ahora
    caps    {industria: tope de 24 h}, en el orden en que corren las campañas
    first   {industria: altas por medir esta noche}: usan el cupo antes que las renovaciones
    recent  reservas que siguen dentro de las últimas 24 horas
    inconclusive  sitios cuya última sesión no fue concluyente: van primero, hasta PRIORITY_MAX, fuera del ritmo parejo

    Van primero los de sesión más antigua. Si uno no entra en el cupo de su industria se pasa al siguiente: las
    industrias que corren después tienen topes más altos.
    """
    order = list(caps)
    queue = sorted((last, host, sector) for sector, sites in ready.items() for host, last in sites.items())
    want = need([(at - last).total_seconds() / 86400 for last, _, _ in queue])
    used = {s: first.get(s, 0) for s in order}
    chosen = {s: [] for s in order}
    quota = caps[order[0]] - ROOM if order else 0   # todo lo que se reserva esta noche, altas incluidas

    def fits(sector):
        reserved = recent
        for s in order:
            reserved += used[s]
            if order.index(s) >= order.index(sector) and reserved + 1 > caps[s] - MARGIN: return False
        return True

    early = 0
    for last, host, sector in queue:
        if early >= PRIORITY_MAX or early >= NIGHT_MAX or sum(used.values()) >= quota: break
        if host in inconclusive and fits(sector): chosen[sector].append(host); used[sector] += 1; early += 1
    first_pass = {h for hosts in chosen.values() for h in hosts}
    taken = 0
    for last, host, sector in queue:
        if (taken >= want and not EAGER) or early + taken >= NIGHT_MAX or sum(used.values()) >= quota: break
        if host in first_pass: continue
        if fits(sector): chosen[sector].append(host); used[sector] += 1; taken += 1
    return chosen, want


def summary(ready, chosen, want, at, inconclusive=frozenset()):
    last = {h: t for sites in ready.values() for h, t in sites.items()}
    keep = {h for hosts in chosen.values() for h in hosts}
    age = lambda h: (at - last[h]).total_seconds() / 86400
    late = sum(age(h) >= ALERT_AGE for h in last if h not in keep)
    text = 'Renovar esta noche: %d de %d sitios con %d días o más desde su última sesión' % (len(keep), len(last), MIN_AGE)
    if last: text += ' · la más antigua tiene %.1f días' % max(map(age, last))
    early = len(keep & set(inconclusive))
    if early: text += ' · %d de ellos por no haber sido concluyentes' % early
    if len(keep) < want:
        text += (' · el tope de %d renovaciones por noche no alcanza para los %d que harían falta' % (NIGHT_MAX, want) if len(keep) >= NIGHT_MAX
                 else ' · el cupo de 24 h del motor no alcanza para los %d que harían falta' % want)
    if late: text += ' · AVISO: %d sitios pasan de %d días y no entran esta noche' % (late, ALERT_AGE)
    return text


def engine(at):
    """What the engine would accept to renew at `at`, what waits to be measured for the first time and the quota. Reads only."""
    sys.path.insert(0, str(ROOT))
    from qmonitor import attestation as a, campaign, native_campaign as n, public_tls_pilot as pilot, sector_certificates as sc, sustainable_policy as sp
    instance = a.private_dir(ROOT / 'instance', False)
    cat = campaign.catalogue(a.read_limited(ROOT / 'examples/institutions.csv', campaign.MAX_CSV))
    have = {r['sector'] for r in cat['enabled']}
    with a.locked(instance / 'native-campaign'):
        state = sc.snapshot(instance, at)
    later = at + datetime.timedelta(hours=HORIZON)
    scope = lambda sector, when: n.make_scope(cat, state, sector, at=when, global_first_pass=True, renewal_after_days=MIN_AGE)
    ready, held, first, caps = {}, {}, {}, {}
    for sector in n.GLOBAL_SECTORS:
        if sector not in have: continue
        now = scope(sector, at)
        ready[sector] = {h: pilot.utc(t) for h, t in now['renewals'].items()}
        first[sector] = len(now['items']) - len(now['renewals'])
        held[sector] = set(scope(sector, later)['renewals'])
        caps[sector] = sp.global_catalogue_ceiling(cat, sector)
    # The latest session of each site that could be renewed: the ones that were not conclusive go first.
    candidates = {h for sites in ready.values() for h in sites}
    latest = {}
    for row in state['rows']:
        h = row['hostname']
        if h in candidates and (h not in latest or row['finished_at'] > latest[h]['finished_at']): latest[h] = row
    inconclusive = {h for h, row in latest.items() if row['state'] != 'CLASSIFIED'}
    return ready, held, first, caps, len(state['recent']), inconclusive


def planned(directory, sector):
    """(renewals the plan in `directory` names for `sector`, minimum age in days); (0, None) without a readable plan for it."""
    try:
        plan = json.loads(pathlib.Path(directory, 'plan.json').read_text())
        count = plan['sectors'][sector]['renew']
        if plan['schema'] != 1 or type(count) is not int or count < 0 or type(plan['after_days']) is not int: return 0, None
        if not pathlib.Path(directory, sector + '.txt').is_file(): return 0, None
        return count, plan['after_days']
    except (OSError, ValueError, KeyError, TypeError):
        return 0, None


def write(out, at, chosen, waiting, first):
    out.mkdir(parents=True, exist_ok=True)
    for sector, hosts in waiting.items():
        (out / (sector + '.txt')).write_text(''.join(h + '\n' for h in hosts))
    plan = {'schema': 1, 'at': at.isoformat(), 'after_days': MIN_AGE,
            'sectors': {s: {'renew': len(chosen[s]), 'wait': len(waiting[s]), 'first': first[s]} for s in chosen}}
    tmp = out / 'plan.json.new'; tmp.write_text(json.dumps(plan, indent=1) + '\n'); os.replace(tmp, out / 'plan.json')   # last: the plan is whole


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sub = p.add_subparsers(dest='command', required=True)
    q = sub.add_parser('plan'); q.add_argument('--out', type=pathlib.Path); q.add_argument('--at')
    sub.add_parser('pending', help='JSON {industria: sitios que esperan su primera medición}; solo lee')
    for name in ('sector', 'check'):
        q = sub.add_parser(name); q.add_argument('dir'); q.add_argument('sector')
        if name == 'check': q.add_argument('result')
    args = p.parse_args(argv)
    if args.command == 'pending':
        try: first = engine(datetime.datetime.now(datetime.timezone.utc))[2]
        except Exception as e:
            print('No se pudo leer qué espera su primera medición: %s' % e, file=sys.stderr); return 3
        print(json.dumps(first, sort_keys=True)); return 0
    if args.command == 'sector':
        count, days = planned(args.dir, args.sector)
        if count: print('%d\t%s' % (days, pathlib.Path(args.dir, args.sector + '.txt')))
        return 0
    if args.command == 'check':
        count, _ = planned(args.dir, args.sector)
        try: found = json.loads(pathlib.Path(args.result).read_text()).get('renewals', 0)
        except (OSError, ValueError, AttributeError): found = None
        if type(found) is int and 0 <= found <= count: return 0
        print('El alcance de %s trae %s renovaciones y el plan de esta noche admite %d.' % (args.sector, found, count)); return 1
    if args.at and args.out: p.error('--at simula otra fecha: no se combina con --out')
    at = datetime.datetime.fromisoformat(args.at) if args.at else datetime.datetime.now(datetime.timezone.utc)
    try: ready, held, first, caps, recent, inconclusive = engine(at)
    except Exception as e:  # any refusal of the engine: say it and let the caller go on without renewals
        print('No se pudo leer qué sitios admite renovar el motor: %s' % e); return 3
    chosen, want = select(ready, at, caps, first, recent, inconclusive)
    waiting = {s: sorted((set(ready[s]) | held[s]) - set(chosen[s])) for s in caps}
    print(summary(ready, chosen, want, at, inconclusive))
    print('  altas por medir: %d · reservas en las últimas 24 h: %d · tope de la primera industria: %d' % (sum(first.values()), recent, next(iter(caps.values()), 0)))
    for sector in caps:
        print('  %-8s altas %d · renueva %d · esperan %d' % (sector, first[sector], len(chosen[sector]), len(waiting[sector])))
    if args.out: write(args.out, at, chosen, waiting, first)
    return 0


if __name__ == '__main__': sys.exit(main())
