#!/usr/bin/env python3
"""Reproduce the figures published at https://qmonitor.i-314.com. Step by step: REPRODUCE.txt (REPRODUCIR.txt in Spanish).

    python3 reproduce/reproduce.py check                      the environment: OpenSSL, CA store, target list
    python3 reproduce/reproduce.py measure [--country CC] [--industry NAME] [--limit N]
    python3 reproduce/reproduce.py aggregate
    python3 reproduce/reproduce.py compare

measure    one TLS 1.3 session to each website of the target list, with the collector of the observatory
           (qmonitor/public_tls_pilot.py: same client, same checks), at least 3 seconds apart and never twice.
           Results go to reproduce/work/observations.jsonl, one line per website. It can be stopped and run again:
           websites already in the file are skipped.
aggregate  the published indicators from those observations, with the code that builds the dashboard
           (public-edition/generate.py: compute). Writes reproduce/work/qmonitor-tls-aggregates.json and .csv.
compare    your aggregates against the published ones (reproduce/published/, or --published FILE).

Nothing here sends a web request, logs in or retries: it is the measurement described in the methodology.
"""
import argparse, datetime, json, pathlib, sys, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / 'public-edition'))
PAUSE = 3          # seconds between two websites, as in the observatory's campaigns
WORK = HERE / 'work'


def catalogue(path):
    from qmonitor import attestation, campaign
    return campaign.catalogue(attestation.read_limited(path, campaign.MAX_CSV))


def observations(path):
    if not path.exists(): return []
    return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines() if line.strip()]


def environment():
    from qmonitor import field_observation as f, native_observation as n
    exe, version = n.require_openssl()               # refuses a client older than OpenSSL 3.5: it could not offer the hybrid group
    ca = f.CA_BUNDLE.read_bytes()
    if not ca: raise ValueError('empty CA store: ' + str(f.CA_BUNDLE))
    return exe, version, ca


def check(args):
    exe, version, ca = environment()
    cat = catalogue(args.targets)
    print('OpenSSL client :', version, '(' + exe + ')')
    print('CA store       :', len(ca), 'bytes')
    print('Target list    :', args.targets, '·', len({r['domain'] for r in cat['enabled']}), 'websites ·',
          len({r['country'] for r in cat['enabled']}), 'countries ·', len({r['sector'] for r in cat['enabled']}), 'industries')
    print('Countries      :', ' '.join(sorted({r['country'] for r in cat['enabled']})))
    print('Industries     :', ' '.join(sorted({r['sector'] for r in cat['enabled']})))
    print('Ready. Next: python3 reproduce/reproduce.py measure')
    return 0


def measure(args):
    from qmonitor import public_tls_pilot as p
    exe, version, ca = environment()
    cat = catalogue(args.targets)
    wanted = sorted({r['domain'] for r in cat['enabled'] if (not args.country or r['country'] == args.country) and (not args.industry or r['sector'] == args.industry)})
    if not wanted: print('No website of the target list matches that country and industry.'); return 2
    args.observations.parent.mkdir(parents=True, exist_ok=True)
    done = {r['hostname'] for r in observations(args.observations)}
    todo = [h for h in wanted if h not in done][:args.limit]
    print('%d websites selected · %d already measured · %d to measure now · about %d minutes' % (len(wanted), len(wanted) - len([h for h in wanted if h not in done]), len(todo), len(todo) * 6 // 60 + 1))
    with args.observations.open('a', encoding='utf-8') as out:
        for i, host in enumerate(todo):
            if i: time.sleep(PAUSE)
            _, body = p.capture(host, exe, version, ca)          # one session; the certificate itself is not kept
            body['catalogue_sha256'] = cat['source_sha256']      # which target list this observation belongs to
            out.write(json.dumps(body, ensure_ascii=False, sort_keys=True) + '\n'); out.flush()
            group = (body['parameters'] or {}).get('group') or (body.get('failure_diagnostic') or {}).get('code') or body['state']
            print('%5d/%d  %-44s %s' % (i + 1, len(todo), host, group), flush=True)
    print('Observations:', args.observations, '· next: python3 reproduce/reproduce.py aggregate')
    return 0


def aggregate(args):
    import generate as g
    cat = catalogue(args.targets)
    # The target list is refreshed every night. An observation is evidence for its website whatever edition of the
    # list was in the repository when it was taken, as long as the website is still listed.
    listed = {r['domain'] for r in cat['enabled']}
    rows = [{**r, 'catalogue_sha256': cat['source_sha256']} for r in observations(args.observations) if r['hostname'] in listed]
    if not rows: print('No observations yet for the websites of the target list: run «measure» first.'); return 2
    cut = datetime.datetime.fromisoformat(args.cut) if args.cut else datetime.datetime.now(datetime.timezone.utc)
    result, _ = g.compute(cat, rows, cut, networks_file=args.networks if args.networks.exists() else pathlib.Path('/nonexistent'))
    if result['overall'] is None:
        print('Too few conclusive observations for a global figure (%d observations). Measure more websites.' % len(rows)); return 2
    WORK.mkdir(parents=True, exist_ok=True)
    (WORK / g.DATA_JSON).write_text(g.encode(result), encoding='utf-8'); (WORK / g.DATA_CSV).write_text(g.dataset_csv(result), encoding='utf-8')
    o = result['overall']
    print('%d observations · %d conclusive of %d websites in the target list' % (len(rows), o['valid'], o['scope']))
    print('Written: %s and %s · next: python3 reproduce/reproduce.py compare' % (WORK / g.DATA_JSON, WORK / g.DATA_CSV))
    return 0


def shares(v):
    """(websites, conclusive, % PQC on a non-shared address, % PQC on shared infrastructure, % classical only) of one segment."""
    if not v or not v.get('valid'): return None
    own = v['hybrid'] - v.get('hybrid_shared', 0) if v.get('hybrid_shared') is not None else None
    pct = lambda n: None if n is None else 100.0 * n / v['valid']
    return v['scope'], v['valid'], pct(own), pct(v.get('hybrid_shared')), pct(v['classic']), pct(v['pqc'])


def compare(args):
    theirs = json.loads(args.published.read_text(encoding='utf-8')); mine = json.loads(args.reproduced.read_text(encoding='utf-8'))
    show = lambda x: '   n/a' if x is None else '%6.1f' % x
    print('Published cut-off: %s · yours: %s' % (theirs['cut_utc'][:16], mine['cut_utc'][:16]))
    print('%-22s %9s %9s   %-27s %-27s %s' % ('segment', 'websites', 'measured', 'PQC, any address (%)', 'PQC, non-shared address (%)', 'classical only (%)'))
    print('%-22s %9s %9s   %-27s %-27s %s' % ('', 'pub/yours', 'pub/yours', 'published  yours   diff', 'published  yours   diff', 'published  yours   diff'))
    worst = 0.0; rows = [('GLOBAL', theirs['overall'], mine['overall'])]
    for level in ('region', 'sector', 'country'):
        rows += [('%s %s' % (level, key), theirs[level].get(key), mine[level].get(key)) for key in sorted(set(theirs[level]) | set(mine[level]))]
    for label, a, b in rows:
        x, y = shares(a), shares(b)
        if x is None or y is None:
            print('%-22s %s' % (label, 'published only' if x else 'yours only' if y else 'withheld in both: fewer conclusive websites than the minimum')); continue
        cells = []
        for i in (5, 2, 4):
            d = None if x[i] is None or y[i] is None else y[i] - x[i]
            if d is not None and label == 'GLOBAL': worst = max(worst, abs(d))
            cells.append('%s    %s  %s' % (show(x[i]), show(y[i]), '   n/a' if d is None else '%+6.1f' % d))
        print('%-22s %4d/%-4d %4d/%-4d   %-27s %-27s %s' % (label, x[0], y[0], x[1], y[1], *cells))
    print('\nLargest difference in the global percentages: %.1f points.' % worst)
    print('How to read the differences: REPRODUCE.txt, section 6.')
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest='command', required=True)
    for name in ('check', 'measure', 'aggregate', 'compare'):
        q = sub.add_parser(name)
        q.add_argument('--targets', type=pathlib.Path, default=HERE / 'targets.csv', help='target list, in the catalogue format (default: reproduce/targets.csv)')
        q.add_argument('--observations', type=pathlib.Path, default=WORK / 'observations.jsonl')
        if name == 'measure':
            q.add_argument('--country', help='only this country (ISO code, for example AR)'); q.add_argument('--industry', help='only this industry (for example BANKING)')
            q.add_argument('--limit', type=int, default=None, help='at most this many websites in this run')
        if name == 'aggregate':
            q.add_argument('--cut', help='cut-off as an ISO date and time (default: now)')
            q.add_argument('--networks', type=pathlib.Path, default=ROOT / 'public-edition' / 'edge_networks.json', help='address ranges of edge networks')
        if name == 'compare':
            q.add_argument('--published', type=pathlib.Path, default=HERE / 'published' / 'qmonitor-tls-aggregates.json')
            q.add_argument('--reproduced', type=pathlib.Path, default=WORK / 'qmonitor-tls-aggregates.json')
    args = p.parse_args(argv)
    try:
        return {'check': check, 'measure': measure, 'aggregate': aggregate, 'compare': compare}[args.command](args)
    except (OSError, ValueError) as e:
        print('Stopped:', e); return 1


if __name__ == '__main__': sys.exit(main())
