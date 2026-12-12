#!/usr/bin/env python3
"""Draws the animation of the README from the published aggregates, in English and in Spanish.

    python3 assets/generate_animation.py reproduce/published/qmonitor-tls-aggregates.json

Writes assets/how-the-measurement-works.svg and assets/como-funciona-la-medicion.svg. The percentages and counts in the
picture are read from the aggregates file, never typed by hand. Standard library only.
"""
import json, pathlib, sys

HERE = pathlib.Path(__file__).resolve().parent
OWN, THIRD, NONE, INK, MUTED, ACCENT = '#529a63', '#338ced', '#9aa3b0', '#f2f5f9', '#9fb0c6', '#8db5ef'
LOOP = 24   # seconds

TEXT = {
    'en': dict(file='how-the-measurement-works.svg', title='How the measurement works', head='Q-MONITOR-314 · HOW THE MEASUREMENT WORKS',
               desc='One TLS 1.3 hello is sent to the public website of an institution, offering the hybrid post-quantum group X25519MLKEM768 next to a classical one. '
                    'The group the server chooses is the measurement. A hybrid group with ML-KEM counts as post-quantum key exchange. The address that answered tells shared '
                    'infrastructure from an address that is not shared. Only aggregates are published: {own} of the measured websites negotiate it on a non-shared address, '
                    '{third} on shared infrastructure and {none} negotiate a classical group only.',
               client='Observatory', client2='one vantage point', server='Public website', server2='port 443 · nothing behind it',
               hello='ClientHello · TLS 1.3', offers='offers', answer='ServerHello', chooses='chooses',
               decoded='negotiated group', hybrid='hybrid: classical + post-quantum', fips='ML-KEM-768 · NIST FIPS 203', lattice='lattice-based',
               where='which address answered?', own='not shared: possibly the institution’s own', third='shared infrastructure: a provider’s',
               measured='{valid} measured websites', legend=('PQC · non-shared address', 'PQC · shared infrastructure', 'classical only'),
               foot='{countries} countries · {sectors} industries · aggregates only',
               steps=('1 · One TLS 1.3 hello to the public website, offering a hybrid post-quantum group next to a classical one.',
                      '2 · The server chooses one. That choice is the whole measurement: no web request, no login, no retry.',
                      '3 · X25519MLKEM768 chosen: post-quantum key exchange on a NIST standard. X25519 or P-256: classical.',
                      '4 · Who enabled it? A provider’s shared infrastructure, or an address that may be the institution’s own.',
                      '5 · Only aggregates are published, by country and industry: never the result of a single institution.')),
    'es': dict(file='como-funciona-la-medicion.svg', title='Cómo funciona la medición', head='Q-MONITOR-314 · CÓMO FUNCIONA LA MEDICIÓN',
               desc='Se envía un saludo TLS 1.3 al sitio web público de una institución, ofreciendo el grupo híbrido post-cuántico X25519MLKEM768 junto a uno clásico. '
                    'El grupo que elige el servidor es la medición. Un grupo híbrido con ML-KEM cuenta como intercambio de claves post-cuántico. La dirección que respondió '
                    'distingue infraestructura compartida de una dirección no compartida. Solo se publican agregados: {own} de los sitios medidos lo negocia en una dirección '
                    'no compartida, {third} en infraestructura compartida y {none} negocia solo un grupo clásico.',
               client='Observatorio', client2='un solo punto de medición', server='Sitio web público', server2='puerto 443 · nada detrás',
               hello='ClientHello · TLS 1.3', offers='ofrece', answer='ServerHello', chooses='elige',
               decoded='grupo negociado', hybrid='híbrido: clásico + post-cuántico', fips='ML-KEM-768 · NIST FIPS 203', lattice='basado en retículos',
               where='¿qué dirección respondió?', own='no compartida: posiblemente propia', third='infraestructura compartida: de un proveedor',
               measured='{valid} sitios web medidos', legend=('PQC · dirección no compartida', 'PQC · infraestructura compartida', 'solo clásico'),
               foot='{countries} países · {sectors} industrias · solo agregados',
               steps=('1 · Un saludo TLS 1.3 al sitio web público, que ofrece un grupo híbrido post-cuántico junto a uno clásico.',
                      '2 · El servidor elige uno. Esa elección es toda la medición: sin solicitudes web, sin inicio de sesión.',
                      '3 · Eligió X25519MLKEM768: intercambio post-cuántico sobre un estándar del NIST. X25519 o P-256: clásico.',
                      '4 · ¿Quién lo activó? La infraestructura compartida de un proveedor, o una dirección que puede ser propia.',
                      '5 · Solo se publican agregados, por país e industria: nunca el resultado de una institución.')),
}


def figures(data):
    o, s = data['overall'], data['scope']
    parts = [o['hybrid'] - o['hybrid_shared'], o['hybrid_shared'], o['classic']]
    assert sum(parts) == o['valid'] and o['auth'] == 0, 'the picture assumes three classes that add up to the measured websites'
    exact = [100 * p / o['valid'] for p in parts]
    cells = [int(e) for e in exact]          # largest remainder: the hundred cells keep the three shares as close as a hundred allows
    for i in sorted(range(3), key=lambda i: exact[i] - cells[i], reverse=True)[:100 - sum(cells)]: cells[i] += 1
    return dict(valid=o['valid'], pct=exact, cells=cells, countries=s['countries'], sectors=s['sectors'], cut=data['cut_utc'][:10])


def number(n, lang): return format(n, ',').replace(',', '.' if lang == 'es' else ',')
def percent(p, lang): return ('%.1f' % p).replace('.', ',' if lang == 'es' else '.') + '%'
def esc(s): return s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


def draw(lang, f):
    t = TEXT[lang]; pct = [percent(p, lang) for p in f['pct']]
    desc = t['desc'].format(own=pct[0], third=pct[1], none=pct[2])
    k = lambda a, b: '%.2f%%, %.2f%%' % (a, b)          # the plateau of a keyframe, in percent of the loop
    # Hundred cells, ten per row, filled class by class: green, blue, gray.
    colours = [OWN] * f['cells'][0] + [THIRD] * f['cells'][1] + [NONE] * f['cells'][2]
    cells = ''.join('<rect class="cel" style="--i:%d" x="%d" y="%d" width="17" height="17" rx="4" fill="%s"/>' % (i, 694 + 23 * (i % 10), 92 + 23 * (i // 10), c)
                    for i, c in enumerate(colours))
    ghosts = ''.join('<rect x="%d" y="%d" width="17" height="17" rx="4" fill="none" stroke="#3b5578" stroke-width="1"/>' % (694 + 23 * (i % 10), 92 + 23 * (i // 10)) for i in range(100))
    legend = ''.join('<g transform="translate(694,%d)"><rect width="11" height="11" rx="3" fill="%s"/><text x="18" y="10" fill="%s" font-size="12"><tspan font-weight="700" fill="%s">%s</tspan>  %s</text></g>'
                     % (338 + 19 * i, c, MUTED, INK, pct[i], esc(t['legend'][i])) for i, c in enumerate((OWN, THIRD, NONE)))
    lattice = ''.join('<circle cx="%d" cy="%d" r="1.7" fill="%s" opacity=".55"/>' % (252 + 13 * x + 5 * y, 356 - 11 * y, ACCENT) for x in range(6) for y in range(4))
    steps = ''.join('<text class="c leyenda l%d" x="40" y="414" fill="%s" font-size="14.5">%s</text>' % (i + 1, INK, esc(s)) for i, s in enumerate(t['steps']))
    chip = lambda x, y, w, label, colour, cls='': ('<g class="%s"><rect x="%d" y="%d" width="%d" height="22" rx="11" fill="#0f2238" stroke="%s" stroke-width="1.3"/>'
                                                   '<text x="%d" y="%d" text-anchor="middle" fill="%s" font-size="11.5" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">%s</text></g>'
                                                   % (cls, x, y, w, colour, x + w // 2, y + 15, colour, label))
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="440" viewBox="0 0 1000 440" role="img" aria-labelledby="t d" font-family="-apple-system, 'Segoe UI', Helvetica, Arial, sans-serif">
<title id="t">{esc(t['title'])}</title>
<desc id="d">{esc(desc)}</desc>
<defs>
  <radialGradient id="fondo" cx="42%" cy="36%" r="80%"><stop offset="0" stop-color="#1b3557"/><stop offset="1" stop-color="#0b1626"/></radialGradient>
  <filter id="brillo" x="-80%" y="-80%" width="260%" height="260%"><feGaussianBlur stdDeviation="2.4" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
  <clipPath id="marco"><rect width="1000" height="440" rx="14"/></clipPath>
  <pattern id="trama" width="24" height="24" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r=".8" fill="{ACCENT}" opacity=".10"/></pattern>
</defs>
<style>
  .c {{ animation-duration: {LOOP}s; animation-iteration-count: infinite; animation-fill-mode: both; animation-timing-function: ease-in-out; }}
  .ida {{ opacity: 0; animation-name: ida; }} .vuelta {{ opacity: 0; animation-name: vuelta; }}
  .grupo {{ animation-name: grupo; }} .origen {{ animation-name: origen; }} .total {{ animation-name: total; }}
  .cel {{ animation: llenar {LOOP}s ease-out infinite both; animation-delay: calc(var(--i) * 12ms); }}
  .pulso {{ animation: pulso 2.6s ease-in-out infinite; transform-origin: 548px 200px; }}
  .leyenda {{ opacity: 0; }} .l1 {{ animation-name: l1; }} .l2 {{ animation-name: l2; }} .l3 {{ animation-name: l3; }} .l4 {{ animation-name: l4; }} .l5 {{ opacity: 1; animation-name: l5; }}
  @keyframes ida {{ 0%, 3% {{ opacity: 0; transform: translateX(0) }} 5% {{ opacity: 1; transform: translateX(0) }} 15% {{ opacity: 1; transform: translateX(170px) }} 18%, 100% {{ opacity: 0; transform: translateX(170px) }} }}
  @keyframes vuelta {{ 0%, 19% {{ opacity: 0; transform: translateX(0) }} 21% {{ opacity: 1; transform: translateX(0) }} 31% {{ opacity: 1; transform: translateX(-170px) }} 34%, 100% {{ opacity: 0; transform: translateX(-170px) }} }}
  @keyframes grupo {{ 0%, 34% {{ opacity: 0 }} {k(37, 96)} {{ opacity: 1 }} 100% {{ opacity: 0 }} }}
  @keyframes origen {{ 0%, 48% {{ opacity: 0 }} {k(51, 96)} {{ opacity: 1 }} 100% {{ opacity: 0 }} }}
  @keyframes total {{ 0%, 62% {{ opacity: 0 }} {k(65, 96)} {{ opacity: 1 }} 100% {{ opacity: 0 }} }}
  @keyframes llenar {{ 0%, 64% {{ opacity: 0; transform: scale(.4) }} {k(67, 90)} {{ opacity: 1; transform: scale(1) }} 93%, 100% {{ opacity: 0; transform: scale(1) }} }}
  @keyframes pulso {{ 0%, 100% {{ opacity: .25; transform: scale(1) }} 50% {{ opacity: .6; transform: scale(1.08) }} }}
  @keyframes l1 {{ 0%, 2% {{ opacity: 0 }} {k(4, 17)} {{ opacity: 1 }} 19%, 100% {{ opacity: 0 }} }}
  @keyframes l2 {{ 0%, 19% {{ opacity: 0 }} {k(21, 33)} {{ opacity: 1 }} 35%, 100% {{ opacity: 0 }} }}
  @keyframes l3 {{ 0%, 35% {{ opacity: 0 }} {k(37, 47)} {{ opacity: 1 }} 49%, 100% {{ opacity: 0 }} }}
  @keyframes l4 {{ 0%, 49% {{ opacity: 0 }} {k(51, 61)} {{ opacity: 1 }} 63%, 100% {{ opacity: 0 }} }}
  @keyframes l5 {{ 0%, 63% {{ opacity: 0 }} {k(65, 96)} {{ opacity: 1 }} 100% {{ opacity: 0 }} }}
  .cel {{ transform-box: fill-box; transform-origin: center; }}
  @media (prefers-reduced-motion: reduce) {{ .c, .cel, .pulso {{ animation: none !important; }} .ida, .vuelta, .l1, .l2, .l3, .l4 {{ opacity: 0; }} .grupo, .origen, .total, .cel, .l5 {{ opacity: 1; }} }}
</style>
<g clip-path="url(#marco)">
<rect width="1000" height="440" fill="url(#fondo)"/><rect width="1000" height="440" fill="url(#trama)"/>
<text x="40" y="40" fill="{ACCENT}" font-size="11.5" font-weight="700" letter-spacing="1.8">{esc(t['head'])}</text>

<!-- the two ends and the channel between them -->
<line x1="170" y1="200" x2="500" y2="200" stroke="#3b5578" stroke-width="1.5" stroke-dasharray="3 7"/>
<g><rect x="82" y="160" width="80" height="80" rx="18" fill="#10243b" stroke="{ACCENT}" stroke-width="1.6"/>
  <circle cx="122" cy="200" r="17" fill="none" stroke="{ACCENT}" stroke-width="1.6"/><circle cx="122" cy="200" r="6" fill="{ACCENT}" filter="url(#brillo)"/>
  <text x="122" y="262" text-anchor="middle" fill="{INK}" font-size="13.5" font-weight="700">{esc(t['client'])}</text><text x="122" y="279" text-anchor="middle" fill="{MUTED}" font-size="11.5">{esc(t['client2'])}</text></g>
<g><circle class="pulso" cx="548" cy="200" r="52" fill="none" stroke="{ACCENT}" stroke-width="1"/>
  <rect x="508" y="160" width="80" height="80" rx="18" fill="#10243b" stroke="{ACCENT}" stroke-width="1.6"/>
  <g stroke="{ACCENT}" stroke-width="1.6" fill="none"><rect x="526" y="176" width="44" height="13" rx="4"/><rect x="526" y="194" width="44" height="13" rx="4"/><rect x="526" y="212" width="44" height="13" rx="4"/></g>
  <g fill="{ACCENT}"><circle cx="534" cy="182.500" r="2"/><circle cx="534" cy="200.500" r="2"/><circle cx="534" cy="218.500" r="2"/></g>
  <text x="548" y="262" text-anchor="middle" fill="{INK}" font-size="13.5" font-weight="700">{esc(t['server'])}</text><text x="548" y="279" text-anchor="middle" fill="{MUTED}" font-size="11.5">{esc(t['server2'])}</text></g>

<!-- 1 · the hello and what it offers -->
<g class="c ida"><rect x="178" y="100" width="150" height="84" rx="12" fill="#10243b" stroke="{ACCENT}" stroke-width="1.3"/>
  <text x="253" y="120" text-anchor="middle" fill="{INK}" font-size="12" font-weight="700">{esc(t['hello'])} →</text>
  {chip(186, 130, 134, 'X25519MLKEM768', '#b9d4f7')}
  <text x="253" y="172" text-anchor="middle" fill="{MUTED}" font-size="11.5">{esc(t['offers'])} + X25519</text></g>
<!-- 2 · the answer and what it chose -->
<g class="c vuelta"><rect x="348" y="100" width="150" height="84" rx="12" fill="#10243b" stroke="{ACCENT}" stroke-width="1.3"/>
  <text x="423" y="120" text-anchor="middle" fill="{INK}" font-size="12" font-weight="700">← {esc(t['answer'])}</text>
  {chip(356, 130, 134, 'X25519MLKEM768', '#b9d4f7')}
  <text x="423" y="172" text-anchor="middle" fill="{MUTED}" font-size="11.5">{esc(t['chooses'])}</text></g>

<!-- 3 · what the chosen group is -->
<g class="c grupo"><rect x="60" y="300" width="278" height="76" rx="12" fill="#0f2238" stroke="#3b5578" stroke-width="1"/>
  <text x="74" y="320" fill="{MUTED}" font-size="10.5" letter-spacing=".8">{esc(t['decoded']).upper()}</text>
  <text x="74" y="342" fill="{INK}" font-size="13.5" font-weight="700" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">X25519 + ML-KEM-768</text>
  <text x="74" y="362" fill="{ACCENT}" font-size="11.5">{esc(t['fips'])}</text>
  {lattice}<path d="M252 356 l13 0 M252 356 l5 -11" stroke="{INK}" stroke-width="1.4" fill="none"/></g>

<!-- 4 · where the answer came from -->
<g class="c origen"><rect x="350" y="300" width="322" height="76" rx="12" fill="#0f2238" stroke="#3b5578" stroke-width="1"/>
  <text x="364" y="320" fill="{MUTED}" font-size="10.5" letter-spacing=".8">{esc(t['where']).upper()}</text>
  <text x="364" y="345" fill="{OWN}" font-size="17" font-weight="800">✱</text><text x="384" y="343" fill="{INK}" font-size="12">{esc(t['own'])}</text>
  <text x="364" y="366" fill="{THIRD}" font-size="17" font-weight="800">✱</text><text x="384" y="364" fill="{INK}" font-size="12">{esc(t['third'])}</text></g>

<!-- 5 · the published aggregate: a hundred cells for the measured websites -->
<g><text x="694" y="78" fill="{INK}" font-size="13.5" font-weight="700" class="c total">{esc(t['measured'].format(valid=number(f['valid'], lang)))}</text>
  {ghosts}{cells}
  <g class="c total">{legend}</g></g>
<text x="960" y="40" text-anchor="end" fill="{MUTED}" font-size="11.5">{esc(t['foot'].format(countries=f['countries'], sectors=f['sectors']))} · {f['cut']}</text>

{steps}
</g>
</svg>
'''


def main(argv):
    if len(argv) != 2: print(__doc__); return 2
    f = figures(json.loads(pathlib.Path(argv[1]).read_text(encoding='utf-8')))
    for lang, t in TEXT.items():
        (HERE / t['file']).write_text(draw(lang, f), encoding='utf-8'); print('written', HERE / t['file'])
    return 0


if __name__ == '__main__': sys.exit(main(sys.argv))
