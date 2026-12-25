"""Comprobaciones del ciclo sin atención (cycle.sh) antes de publicar el tablero.

compare ANTERIOR NUEVA   compara los datos de dos versiones generadas de la Public Edition.
                         Sale con 0 si la nueva se puede publicar, 3 si no cambió nada y 1 si algo
                         no es lo esperable de un catálogo que crece y renueva sus mediciones (no se publica).
render DOM IDIOMA CONSOLA NUEVA   revisa la página ya dibujada por un navegador sin pantalla.
"""
import html, json, re, sys
from pathlib import Path

# Cuánto pueden bajar los sitios medidos de una publicación a la siguiente. Desde que las mediciones se renuevan, un sitio
# que respondía puede no responder la noche en que se lo vuelve a medir; una caída mayor es una falla de la medición.
MAX_DROP = 0.01
# Puntos porcentuales que puede moverse la proporción global con PQC respecto de lo publicado, sin contar los países
# y las industrias que recién entran (esos la mueven de forma legítima; lo que se vigila es lo ya publicado).
MAX_SHIFT = 2.0


def load(release):
    text = Path(release, 'data.js').read_text(encoding='utf-8')
    return json.loads(text[text.index('=') + 1:].rstrip().rstrip(';'))


def share(data):
    o = data['overall']
    return 100.0 * o['pqc'] / o['valid'] if o['valid'] else 0.0


def comparable(old, new):
    """Sitios medidos y con PQC de la edición nueva sin lo que recién entra: países e industrias que la anterior no publicaba."""
    valid, pqc = new['overall']['valid'], new['overall']['pqc']
    entering = {key: [k for k, v in new[key].items() if v is not None and old[key].get(k) is None] for key in ('country', 'sector')}
    for key, names in entering.items():
        for name in names:
            valid -= new[key][name]['valid']
            pqc -= new[key][name]['pqc']
    # Lo que está a la vez en un país y en una industria que entran se restó dos veces: se devuelve una.
    for country in entering['country']:
        for sector in entering['sector']:
            both = ((new.get('matrix') or {}).get(country) or {}).get(sector)
            if both:
                valid += both['valid']
                pqc += both['pqc']
    return valid, pqc, bool(entering['country'] or entering['sector'])


def problems(old, new):
    """Lo que no debería pasar cuando se agregan instituciones y se renuevan mediciones."""
    found = []
    if old['overall']['valid'] - new['overall']['valid'] > max(5, MAX_DROP * old['overall']['valid']):
        found.append('bajan los sitios medidos: %d → %d' % (old['overall']['valid'], new['overall']['valid']))
    if new['overall']['scope'] < old['overall']['scope']:
        found.append('baja el catálogo publicado: %d → %d' % (old['overall']['scope'], new['overall']['scope']))
    for key, name in (('country', 'países'), ('region', 'regiones'), ('sector', 'industrias')):
        gone = sorted(k for k, v in old[key].items() if v is not None and new[key].get(k) is None)
        if gone:
            found.append('dejan de publicarse %s: %s' % (name, ', '.join(gone)))
    valid, pqc, entering = comparable(old, new)
    kept = 100.0 * pqc / valid if valid > 0 else share(old)
    if abs(kept - share(old)) > MAX_SHIFT:
        found.append('la proporción global con PQC%s se mueve %.1f puntos (%.1f%% → %.1f%%)' % (
            ', sin contar lo que recién entra,' if entering else '', kept - share(old), share(old), kept))
    return found


def figures(data):
    return {k: v for k, v in data.items() if k != 'cut_utc'}


def summary(old, new):
    joined = sorted(set(new['country']) - set(old['country']))
    return ('sitios medidos %d → %d · con PQC %.1f%% → %.1f%% · países publicados %d → %d%s · en incorporación: %s'
            % (old['overall']['valid'], new['overall']['valid'], share(old), share(new), len(old['country']), len(new['country']),
               ' (entran %s)' % ', '.join(joined) if joined else '', ', '.join(sorted(new.get('incoming') or {})) or 'ninguno'))


def compare(old, new):
    found = problems(old, new)
    if found:
        return 1, 'NO PUBLICAR: ' + '; '.join(found)
    if figures(old) == figures(new):
        return 3, 'sin cambios en las cifras'
    return 0, summary(old, new)


def render(dom, lang, console, data):
    """La página dibujada: sin mensajes de consola, con todos los países y el total nuevo a la vista."""
    found = []
    if console:
        found.append('%d mensajes en la consola' % console)
    block = re.search(r'<div id="countries">(.*?)</div>\s*<div class="subhead"', dom, re.S)
    rows = len(re.findall(r'<th[^>]*scope="row"', block.group(1))) if block else 0
    if rows != len(data['country']):
        found.append('%d filas de países, se esperaban %d' % (rows, len(data['country'])))
    text = re.sub(r'\s+', ' ', html.unescape(re.sub(r'<[^>]+>', ' ', dom)))
    total = format(data['overall']['valid'], ',d').replace(',', '.' if lang in ('es', 'pt') else ',')
    if total not in text:
        found.append('no aparece el total de sitios medidos (%s)' % total)
    return found


def main(argv):
    if len(argv) == 3 and argv[0] == 'compare':
        code, message = compare(load(argv[1]), load(argv[2]))
        print(message)
        return code
    if len(argv) == 5 and argv[0] == 'render':
        found = render(Path(argv[1]).read_text(encoding='utf-8'), argv[2], int(argv[3]), load(argv[4]))
        print('página (%s): %s' % (argv[2], '; '.join(found) if found else 'correcta'))
        return 1 if found else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
