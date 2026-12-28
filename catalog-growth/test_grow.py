"""Pruebas de la cola de altas. Todo ocurre en carpetas temporales: ni el catálogo maestro ni la red se tocan."""
import contextlib
import csv
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import grow

MASTER = '\r\n'.join([
    ','.join(grow.MASTER_FIELDS),
    'AR-BANK-001,Banco Uno S.A.,AR,BANKING,PRIVATE,bancouno.com.ar,https://bancouno.com.ar/,true,,LATAM',
    'AR-BANK-002,Banco Dos,AR,BANKING,PUBLIC,portal.bancodos.gob.ar,https://portal.bancodos.gob.ar/,true,,LATAM',
    'ES-BANK-001,Banco Uno S.A.,ES,BANKING,PRIVATE,bancouno.es,https://bancouno.es/,true,,Europa',
    'AR-FINTECH-001,Pagos Tres,AR,FINTECH,PRIVATE,pagostres.com.ar,https://pagostres.com.ar/,true,PAYMENTS,LATAM',
    'ES-GOVERNMENT-001,Ministerio Cuatro,ES,GOV,PUBLIC,cuatro.gob.es,https://cuatro.gob.es/,true,,Europa',
    '']).encode()
VOCAB = {'sectors': ['BANKING', 'FINTECH', 'HEALTH', 'ENERGY', 'OIL_GAS', 'GOV', 'TELECOM'], 'regions': ['AFRICA', 'ASIA', 'EUROPA', 'LATAM', 'NORTH_AMERICA', 'OCEANIA'],
         'countries': ['AR', 'BR', 'CA', 'ES', 'US']}
PLAN = {'daily_min': 2, 'daily_max': 4, 'cells_per_night': 3, 'ask_per_cell': 12, 'cell_target': 2, 'rest_days': 30,
        'new_countries': {'BR': 'LATAM', 'US': 'NORTH_AMERICA', 'CA': 'NORTH_AMERICA'}}
try:
    from qmonitor import core  # noqa: F401  (solo para saber si el motor está disponible)
    ENGINE = True
except ImportError:
    grow.sys.path.insert(0, str(grow.ROOT))
    try:
        from qmonitor import core  # noqa: F401
        ENGINE = True
    except ImportError:
        ENGINE = False


def proposal(name, country, sector, domain, **extra):
    return dict({'institution_name': name, 'country': country, 'sector': sector, 'ownership': 'PRIVATE', 'domain': domain, 'subsector': '',
                 'evidence_url': 'https://regulador.example/lista', 'evidence_note': 'registro oficial'}, **extra)


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.state = self.dir / 'state'
        self.state.mkdir()
        self.master = self.dir / 'maestro' / 'institutions.csv'
        self.master.parent.mkdir()
        self.master.write_bytes(MASTER)
        self.plan = self.dir / 'plan.json'
        self.set_plan()
        index = grow.build_index(grow.parse_master(MASTER), VOCAB, hashlib.sha256(MASTER).hexdigest())
        (self.state / 'index.json').write_text(json.dumps(index))
        self.batches = 0

    def set_plan(self, **changes):
        self.plan.write_text(json.dumps(dict(PLAN, **changes)))

    def run_cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = grow.main(['--state', str(self.state), '--plan', str(self.plan), *args])
        return code, out.getvalue()

    def intake(self, proposals, *args):
        self.batches += 1
        path = self.dir / ('lote%d.json' % self.batches)
        path.write_text(json.dumps({'proposals': proposals, 'n': self.batches}))
        return self.run_cli('intake', str(path), *args)

    def rows(self, name):
        return grow.read(self.state, name)

    def reasons(self, name):
        return {r['domain']: r['reason'] for r in self.rows(name)}


class Duplicates(Case):
    def test_an_existing_domain_never_enters_however_it_is_written(self):
        self.intake([proposal('Otro Banco', 'AR', 'BANKING', 'BancoUno.com.ar'), proposal('Otro Banco B', 'AR', 'BANKING', 'https://www.bancouno.com.ar/personas'),
                     proposal('Otro Banco C', 'ES', 'FINTECH', 'bancouno.es.', subsector='PAYMENTS')])
        self.assertEqual(self.rows('backlog'), [])
        self.assertEqual([r['reason'] for r in self.rows('rejected')], ['DUPLICATE_DOMAIN'] * 3)

    def test_a_site_already_listed_under_another_country_waits_for_a_decision(self):
        self.intake([proposal('Banco Uno Brasil', 'BR', 'BANKING', 'bancouno.es'), proposal('Banco Uno Brasil Bis', 'BR', 'BANKING', 'www.bancouno.es')])
        held = self.rows('held')
        self.assertEqual([(r['domain'], r['reason']) for r in held], [('bancouno.es', 'OTHER_COUNTRY')])
        self.assertIn('ES · BANKING', held[0]['detail'])
        self.assertEqual(self.reasons('rejected'), {'bancouno.es': 'DUPLICATE_DOMAIN'})     # el segundo pedido para el mismo país sí es un duplicado
        self.assertEqual(self.rows('backlog'), [])

    def test_with_the_standing_approval_a_site_listed_abroad_in_the_same_industry_joins_by_itself(self):
        self.set_plan(auto_association=True, daily_max=50)
        self.intake([proposal('Banco Uno Brasil', 'BR', 'BANKING', 'bancouno.es'), proposal('Banco Uno Brasil Bis', 'BR', 'BANKING', 'www.bancouno.es'),
                     proposal('Uno Salud', 'CA', 'HEALTH', 'bancouno.es')])
        backlog = self.rows('backlog')
        self.assertEqual([(r['country'], r['domain'], r['reason']) for r in backlog], [('BR', 'bancouno.es', 'ASSOCIATION')])
        self.assertIn('ES · BANKING', backlog[0]['detail'])
        self.assertIn('asociación automática', backlog[0]['detail'])
        self.assertEqual([(r['country'], r['reason']) for r in self.rows('held')], [('CA', 'OTHER_COUNTRY')])     # otra industria: sigue esperando una decisión
        self.assertEqual(self.reasons('rejected'), {'bancouno.es': 'DUPLICATE_DOMAIN'})                          # el segundo pedido para el mismo país sigue siendo un duplicado
        code, out = self.run_cli('admit', '--no-dns', '--date', '2030-01-01')
        self.assertIn('se suman a un país más: 1', out)
        self.assertEqual({r['domain']: r['reason'] for r in self.rows('queue')}, {'bancouno.es': 'ASSOCIATION'})

    def test_a_related_domain_or_a_repeated_name_waits_for_review(self):
        self.intake([proposal('Banca En Línea', 'AR', 'BANKING', 'online.bancouno.com.ar'),      # subdominio de uno existente
                     proposal('Banco Dos Central', 'AR', 'BANKING', 'bancodos.gob.ar'),           # contiene a uno existente
                     proposal('BANCO UNO SA', 'AR', 'BANKING', 'uno-banco.com.ar'),               # mismo nombre, mismo país
                     proposal('Banco Uno S.A.', 'BR', 'BANKING', 'bancouno.com.br')])             # mismo nombre, otro país: es otra institución
        self.assertEqual(self.reasons('held'), {'online.bancouno.com.ar': 'RELATED_DOMAIN', 'bancodos.gob.ar': 'RELATED_DOMAIN', 'uno-banco.com.ar': 'SAME_NAME'})
        self.assertEqual([r['domain'] for r in self.rows('backlog')], ['bancouno.com.br'])

    def test_duplicates_inside_a_batch_and_across_batches(self):
        self.intake([proposal('Banco Cinco', 'BR', 'BANKING', 'bancocinco.com.br'), proposal('Banco Cinco Bis', 'BR', 'BANKING', 'www.bancocinco.com.br')])
        self.assertEqual(len(self.rows('backlog')), 1)
        self.assertIn('pendientes', self.rows('rejected')[0]['detail'])
        self.run_cli('admit', '--no-dns', '--date', '2030-01-01')
        self.intake([proposal('Banco Cinco Ter', 'BR', 'BANKING', 'bancocinco.com.br'), proposal('Banco Cinco', 'BR', 'FINTECH', 'cinco.com.br', subsector='PAYMENTS')])
        self.assertEqual([r['domain'] for r in self.rows('queue')], ['bancocinco.com.br'])
        self.assertIn('cola de altas', self.rows('rejected')[-1]['detail'])
        self.assertEqual(self.reasons('held'), {'cinco.com.br': 'SAME_NAME'})

    def test_one_institution_one_domain_and_no_setting_can_relax_it(self):
        self.set_plan(domains_per_institution={'US': 3})                       # una opción que ya no existe: no cambia nada
        self.intake([proposal('Banco Seis', 'US', 'BANKING', 'bancoseis.com'), proposal('Banco Seis', 'US', 'BANKING', 'seisbank.com'), proposal('BANCO SEIS INC.', 'US', 'FINTECH', 'seis.us', subsector='PAYMENTS')])
        self.assertEqual([r['domain'] for r in self.rows('backlog')], ['bancoseis.com'])
        self.assertEqual(self.reasons('held'), {'seisbank.com': 'SAME_NAME', 'seis.us': 'SAME_NAME'})
        self.run_cli('admit', '--no-dns', '--date', '2030-01-01')
        self.assertEqual([r['domain'] for r in self.rows('queue')], ['bancoseis.com'])
        # El pedido de la noche siguiente lleva los nombres conocidos de todo el país, no solo los de la celda.
        asked = json.loads(self.run_cli('targets', '--json', '--date', '2030-01-02')[1])
        self.assertTrue(all('Banco Seis' in c['known_names'] for c in asked['cells'] if c['country'] == 'US'))

    def test_release_of_a_lookalike_records_that_it_is_a_different_institution(self):
        self.intake([proposal('First National Bank', 'US', 'BANKING', 'fnb-uno.com'), proposal('First National Bank', 'US', 'BANKING', 'fnb-dos.com'),
                     proposal('Banca En Línea', 'AR', 'BANKING', 'online.bancouno.com.ar')])
        self.run_cli('release', 'fnb-dos.com', 'online.bancouno.com.ar')
        self.assertEqual({r['domain']: r['reason'] for r in self.rows('backlog')}, {'fnb-uno.com': '', 'fnb-dos.com': 'DISTINCT', 'online.bancouno.com.ar': 'DISTINCT'})
        self.intake([proposal('First National Bank', 'US', 'BANKING', 'fnb-tres.com'), proposal('Otro', 'US', 'BANKING', 'fnb-dos.com')])
        self.assertEqual((self.reasons('held'), self.rows('rejected')[-1]['reason']), ({'fnb-tres.com': 'SAME_NAME'}, 'DUPLICATE_DOMAIN'))

    def test_the_same_batch_is_processed_once(self):
        path = self.dir / 'lote.json'
        path.write_text(json.dumps({'proposals': [proposal('Banco Nueve', 'CA', 'BANKING', 'nueve.ca')]}))
        self.run_cli('intake', str(path))
        code, out = self.run_cli('intake', str(path))
        self.assertIn('ya procesado', out)
        self.assertEqual((len(self.rows('backlog')), len(self.rows('rejected'))), (1, 0))


class Validation(Case):
    def test_every_rejection_carries_its_reason(self):
        self.intake([proposal('A', 'BR', 'BANKING', 'no es un dominio'), proposal('Banco B', 'BR', 'BANKING', 'facebook.com'), proposal('Banco C', 'BR', 'BANKING', 'perfil.linkedin.com'),
                     proposal('Banco D', 'ZZ', 'BANKING', 'd.example'), proposal('Banco E', 'BR', 'INSURANCE', 'e.com.br'), proposal('Banco F', 'ES', 'BANKING', 'f.es', ownership='STATE'),
                     proposal('Pagos G', 'BR', 'FINTECH', 'g.com.br'), proposal('=cmd()', 'BR', 'BANKING', 'h.com.br'), proposal('Banco I', 'BR', 'BANKING', 'i.com.br', evidence_url='http://sin-tls.example/'),
                     proposal('Banco J', 'BR', 'BANKING', 'j.com.br', evidence_url=''), proposal('', 'BR', 'BANKING', 'k.com.br'), 'texto suelto', proposal('Banco L', 'BR', 'BANKING', '10.0.0.1'),
                     proposal('Banco DEMO-1', 'BR', 'BANKING', 'm.com.br')])
        self.assertEqual([r['reason'] for r in self.rows('rejected')],
                         ['DOMAIN', 'NOT_OWN_SITE', 'NOT_OWN_SITE', 'COUNTRY', 'SECTOR', 'OWNERSHIP', 'SUBSECTOR', 'NAME', 'EVIDENCE', 'EVIDENCE', 'NAME', 'FORMAT', 'DOMAIN', 'NAME'])
        self.assertEqual(self.rows('backlog'), [])

    def test_a_valid_proposal_is_stored_in_the_form_of_the_catalog(self):
        self.intake([proposal('  Ministério\tda "Fazenda",  Federal ', 'BR', 'GOV', 'HTTPS://WWW.Fazenda.Example.BR/inicio', ownership='PRIVATE', subsector='ministry'),
                     proposal('Pagos Diez', 'CA', 'FINTECH', 'diez.ca', subsector='payments'), proposal('Energía Once', 'US', 'ENERGY', 'once.com', ownership='mixed', subsector='utility')])
        gov, fintech, energy = self.rows('backlog')
        self.assertEqual((gov['institution_name'], gov['domain'], gov['ownership'], gov['region'], gov['subsector'], gov['category']),
                         ('Ministério da Fazenda Federal', 'fazenda.example.br', 'PUBLIC', 'LATAM', '', 'MINISTRY'))
        self.assertEqual((fintech['subsector'], fintech['region']), ('PAYMENTS', 'NORTH_AMERICA'))
        self.assertEqual((energy['ownership'], energy['subsector'], energy['category']), ('MIXED', '', 'UTILITY'))

    def test_the_answer_of_the_agent_is_read_in_its_three_shapes(self):
        one = {'proposals': [proposal('Banco A', 'BR', 'BANKING', 'a.com.br')]}
        for raw in (one, {'type': 'result', 'result': 'Listo:\n```json\n' + json.dumps(one) + '\n```\nFin.'}, {'type': 'result', 'result': '', 'structured_output': one}):
            self.assertEqual(grow.proposals_from(json.dumps(raw).encode())[0]['domain'], 'a.com.br')
        with self.assertRaisesRegex(ValueError, 'el agente informó un error: Not logged in'):
            grow.proposals_from(b'{"type":"result","subtype":"success","is_error":true,"result":"Not logged in \xc2\xb7 Please run /login"}')
        for bad in (b'{"type":"result","result":"no pude"}', b'{"proposals":"x"}', json.dumps({'proposals': [{}] * 301}).encode(), b'[' + b' ' * grow.MAX_BATCH_BYTES + b']'):
            with self.assertRaises(ValueError):
                grow.proposals_from(bad)

    def test_only_public_addresses_count_as_resolved(self):
        self.assertFalse(grow.resolves('localhost'))
        self.assertFalse(grow.resolves('dominio-que-no-existe.invalid'))


class Pace(Case):
    def test_daily_quota_and_smallest_cell_first(self):
        self.intake([proposal('Banco %d' % i, 'AR', 'BANKING', 'banco%d.com.ar' % i) for i in range(6)] + [proposal('Banco BR %d' % i, 'BR', 'BANKING', 'banco%d.com.br' % i) for i in range(3)])
        code, out = self.run_cli('admit', '--no-dns', '--date', '2030-01-01')
        # Brasil empieza en 0 y Argentina en 2 (catálogo): entra Brasil hasta empatar; en el empate, por orden de llegada.
        self.assertEqual([r['country'] for r in self.rows('queue')], ['BR', 'BR', 'AR', 'BR'])
        self.assertIn('Admitidas hoy: **4**', out)
        self.run_cli('admit', '--no-dns', '--date', '2030-01-01')
        self.assertEqual(len(self.rows('queue')), 4)                                               # el cupo del día ya se usó
        code, out = self.run_cli('admit', '--no-dns', '--date', '2030-01-02')
        self.assertEqual((len(self.rows('queue')), len(self.rows('backlog'))), (8, 1))
        code, out = self.run_cli('admit', '--no-dns', '--date', '2030-01-03')
        self.assertIn('por debajo del mínimo', out)
        self.assertTrue((self.state / 'reports' / '2030-01-03.md').exists())

    def network(self, resolves, control):
        for name, fake in (('resolves', resolves), ('dns_works', lambda: control)):
            self.addCleanup(setattr, grow, name, getattr(grow, name))
            setattr(grow, name, fake)

    def test_a_domain_that_does_not_resolve_is_not_admitted(self):
        self.network(lambda host: host.endswith('existe.example'), True)
        self.intake([proposal('Banco Fantasma', 'BR', 'BANKING', 'banco-fantasma.invalid'), proposal('Banco Real', 'BR', 'BANKING', 'existe.example')])
        self.run_cli('admit', '--date', '2030-01-01')
        self.assertEqual(([r['domain'] for r in self.rows('queue')], self.reasons('rejected'), self.rows('backlog')), (['existe.example'], {'banco-fantasma.invalid': 'DNS'}, []))

    def test_when_this_machine_cannot_resolve_names_nobody_is_discarded(self):
        self.network(lambda host: False, False)
        self.intake([proposal('Banco Uno Real', 'BR', 'BANKING', 'unoreal.example'), proposal('Banco Dos Real', 'US', 'BANKING', 'dosreal.example')])
        before = self.rows('backlog')
        code, out = self.run_cli('admit', '--date', '2030-01-01')
        self.assertEqual((self.rows('queue'), self.rows('rejected'), self.rows('backlog')), ([], [], before))
        self.assertIn('no pudo resolver nombres', out)
        # Con la red de vuelta, la misma lista se admite sin haber perdido nada.
        self.network(lambda host: True, True)
        self.run_cli('admit', '--date', '2030-01-02')
        self.assertEqual(([r['domain'] for r in self.rows('queue')], self.rows('backlog')), (['unoreal.example', 'dosreal.example'], []))

    def test_a_site_that_only_exists_with_www_keeps_that_name(self):
        real = grow.resolves
        self.addCleanup(setattr, grow, 'resolves', real)
        grow.resolves = lambda host: host.startswith('www.')
        self.intake([proposal('Operador Veinte', 'US', 'ENERGY', 'veinte.com')])
        self.run_cli('admit', '--date', '2030-01-01')
        self.assertEqual([r['domain'] for r in self.rows('queue')], ['www.veinte.com'])
        self.intake([proposal('Operador Veinte Otra Vez', 'US', 'ENERGY', 'veinte.com'), proposal('Operador Veintiuno', 'US', 'ENERGY', 'WWW.veinte.com')])
        self.assertEqual([r['reason'] for r in self.rows('held')], ['RELATED_DOMAIN'])                # nunca dos veces el mismo sitio
        self.assertEqual([r['reason'] for r in self.rows('rejected')], ['DUPLICATE_DOMAIN'])

    def test_targets_fill_the_new_countries_first_and_then_the_smallest_cells(self):
        code, out = self.run_cli('targets', '--json', '--date', '2030-01-01')
        first = json.loads(out)
        # Ninguna noche es de una sola industria: una celda por industria, empezando por el primer país nuevo.
        self.assertEqual((first['phase'], [(c['country'], c['sector']) for c in first['cells']]), ('new-countries', [('BR', 'BANKING'), ('BR', 'FINTECH'), ('BR', 'HEALTH')]))
        self.set_plan(cells_per_night=7)
        week = json.loads(self.run_cli('targets', '--json', '--date', '2030-01-01')[1])
        self.assertEqual([(c['country'], c['sector']) for c in week['cells']], [('BR', s) for s in VOCAB['sectors']])
        self.set_plan(cells_per_night=9)
        more = json.loads(self.run_cli('targets', '--json', '--date', '2030-01-01')[1])
        self.assertEqual([(c['country'], c['sector']) for c in more['cells']][7:], [('US', 'BANKING'), ('CA', 'BANKING')])
        every = [proposal('%s %s %d' % (c, s, i), c, s, '%s%d.%s.example' % (s.lower().replace('_', ''), i, c.lower()), subsector='PAYMENTS' if s == 'FINTECH' else '')
                 for c in PLAN['new_countries'] for s in VOCAB['sectors'] for i in range(2)]
        self.set_plan(daily_max=200)
        self.intake(every)
        self.run_cli('admit', '--no-dns', '--date', '2030-01-01')
        code, out = self.run_cli('targets', '--json', '--date', '2030-01-02')
        growth = json.loads(out)
        self.assertEqual(growth['phase'], 'growth')
        # Con los países nuevos completos, sigue por la celda más chica de cada industria en todo el catálogo.
        self.assertEqual([(c['country'], c['sector'], c['have']) for c in growth['cells']], [('AR', 'HEALTH', 0), ('AR', 'ENERGY', 0), ('AR', 'OIL_GAS', 0)])

    def test_a_cell_that_yields_nothing_rests(self):
        asked = self.dir / 'pedido.json'
        code, out = self.run_cli('targets', '--json', '--date', '2030-01-01')
        asked.write_text(out)
        for day in ('2030-01-01', '2030-01-02'):
            self.intake([proposal('Banco BR %s' % day, 'BR', 'BANKING', 'br%s.example' % day[-1])], '--targets', str(asked), '--date', day)
        code, out = self.run_cli('targets', '--json', '--date', '2030-01-03')
        # Banca de Brasil llegó a su objetivo; fintech y salud de Brasil no dieron nada dos noches seguidas y descansan.
        self.assertEqual([(c['country'], c['sector']) for c in json.loads(out)['cells']], [('BR', 'ENERGY'), ('BR', 'OIL_GAS'), ('BR', 'GOV')])
        code, out = self.run_cli('targets', '--json', '--date', '2030-02-05')
        self.assertEqual([(c['country'], c['sector']) for c in json.loads(out)['cells']], [('BR', 'FINTECH'), ('BR', 'HEALTH'), ('BR', 'ENERGY')])

    def test_prompt_names_the_cells_and_what_is_already_known(self):
        self.set_plan(cells_per_night=21)
        self.intake([proposal('Banco Doce', 'BR', 'BANKING', 'doce.com.br')])
        asked = self.dir / 'pedido.json'
        asked.write_text(self.run_cli('targets', '--json')[1])
        code, text = self.run_cli('prompt', '--targets', str(asked))
        self.assertIn('### BR · BANKING — propose up to 12', text)
        self.assertIn('doce.com.br', text)
        self.assertIn('Banco Doce', text)
        self.assertIn('exactly one of PAYMENTS', text)
        self.assertNotIn('{{', text)


@unittest.skipUnless(ENGINE, 'requiere el motor (estación)')
class Edition(Case):
    def queue(self):
        self.set_plan(daily_max=50)
        self.intake([proposal('Banco Trece', 'AR', 'BANKING', 'trece.com.ar'), proposal('Department of Fourteen', 'US', 'GOV', 'fourteen.gov', subsector='AGENCY'),
                     proposal('Petróleo Quinze', 'BR', 'OIL_GAS', 'quinze.com.br', ownership='MIXED'), proposal('Pagos Dieciséis', 'CA', 'FINTECH', 'dieciseis.ca', subsector='payments')])
        self.run_cli('admit', '--no-dns', '--date', '2030-01-01')

    def test_edition_is_the_master_plus_the_queue_and_the_engine_accepts_it(self):
        self.queue()
        # Una fila que llegó a la cola por otra vía y choca con el maestro: no entra en la edición.
        rows = self.rows('queue')
        grow.write(self.state, 'queue', rows + [dict(rows[0], domain='bancouno.es', institution_name='Intruso')])
        output = self.dir / 'edicion' / 'institutions-next.csv'
        output.parent.mkdir()
        code, out = self.run_cli('build-edition', '--catalog', str(self.master), '--output', str(output))
        edition = output.read_bytes()
        self.assertTrue(edition.startswith(MASTER))
        self.assertEqual(self.master.read_bytes(), MASTER)
        added = list(csv.reader(io.StringIO(edition[len(MASTER):].decode(), newline='')))
        self.assertEqual(added, [
            ['US-GOVERNMENT-001', 'Department of Fourteen', 'US', 'GOV', 'PUBLIC', 'fourteen.gov', 'https://fourteen.gov/', 'true', '', 'NORTH_AMERICA'],
            ['BR-OILGAS-001', 'Petróleo Quinze', 'BR', 'OIL_GAS', 'MIXED', 'quinze.com.br', 'https://quinze.com.br/', 'true', '', 'LATAM'],
            ['CA-FINTECH-001', 'Pagos Dieciséis', 'CA', 'FINTECH', 'PRIVATE', 'dieciseis.ca', 'https://dieciseis.ca/', 'true', 'PAYMENTS', 'NORTH_AMERICA'],
            ['AR-BANK-003', 'Banco Trece', 'AR', 'BANKING', 'PRIVATE', 'trece.com.ar', 'https://trece.com.ar/', 'true', '', 'LATAM']])
        self.assertEqual(edition.count(b'\r\n'), edition.count(b'\n'))
        self.assertIn('omitida bancouno.es: OTHER_COUNTRY', out)                 # sin aprobación explícita, tampoco entra como asociación
        self.assertIn(hashlib.sha256(edition).hexdigest(), out)
        from qmonitor import campaign
        self.assertEqual(campaign.catalogue(edition)['records'], 9)

    def test_after_an_edition_is_activated_nothing_is_counted_or_added_twice(self):
        self.queue()
        first = self.dir / 'edicion' / 'uno.csv'
        first.parent.mkdir()
        self.run_cli('build-edition', '--catalog', str(self.master), '--output', str(first))
        self.master.write_bytes(first.read_bytes())                      # activación manual, aquí sobre un maestro de prueba
        self.run_cli('index', '--catalog', str(self.master))
        code, out = self.run_cli('status')
        self.assertIn('9 filas · cola de altas 0 (más 4 ya incorporadas)', out)
        self.assertIn('US 0 0 0 0 0 1 0', ' '.join(out.split()))             # una vez, no dos (catálogo + cola)
        self.intake([proposal('Banco Diecisiete', 'AR', 'BANKING', 'diecisiete.com.ar'), proposal('Banco Trece', 'AR', 'BANKING', 'trece-otro.com.ar')])
        self.assertEqual(self.reasons('held'), {'trece-otro.com.ar': 'SAME_NAME'})
        # Si llegara a la cola sin la confirmación de que es otra institución, la edición tampoco lo incluye.
        grow.write(self.state, 'backlog', self.rows('backlog') + [dict(self.rows('held')[0], reason='', detail='')])
        self.run_cli('admit', '--no-dns', '--date', '2030-02-01')
        second = self.dir / 'edicion' / 'dos.csv'
        code, out = self.run_cli('build-edition', '--catalog', str(self.master), '--output', str(second))
        self.assertIn('filas: 9 → 10 (+1) · omitidas por conflicto: 1 · ya incorporadas en ediciones anteriores: 4', out)
        self.assertIn('omitida trece-otro.com.ar: SAME_NAME', out)
        self.assertRegex(out, r'El motor conserva con esta edición las mediciones de los \d+ sitios del maestro actual')
        self.assertNotIn('NO ACTIVAR', out)
        rows = self.rows('queue')
        grow.write(self.state, 'queue', rows + [dict(rows[-1], domain='www.veintidos.com.ar', institution_name='Banco Veintidós')])
        third = self.dir / 'edicion' / 'tres.csv'
        self.run_cli('build-edition', '--catalog', str(self.master), '--output', str(third))
        self.assertIn(b',www.veintidos.com.ar,https://www.veintidos.com.ar/,true,', third.read_bytes())
        self.assertEqual(second.read_bytes()[len(first.read_bytes()):].decode(), 'AR-BANK-004,Banco Diecisiete,AR,BANKING,PRIVATE,diecisiete.com.ar,https://diecisiete.com.ar/,true,,LATAM\r\n')

    def test_an_approved_association_adds_a_country_without_touching_the_existing_rows(self):
        self.set_plan(daily_max=50)
        self.intake([proposal('Banco Uno Brasil', 'BR', 'BANKING', 'bancouno.es'), proposal('Banco Dieciocho', 'BR', 'BANKING', 'dieciocho.com.br')])
        self.run_cli('admit', '--no-dns', '--date', '2030-01-01')
        self.assertEqual([r['domain'] for r in self.rows('queue')], ['dieciocho.com.br'])            # sin aprobación, no entra
        self.run_cli('release', 'bancouno.es')
        self.run_cli('admit', '--no-dns', '--date', '2030-01-01')
        self.assertEqual({r['domain']: r['reason'] for r in self.rows('queue')}, {'dieciocho.com.br': '', 'bancouno.es': 'ASSOCIATION'})
        code, out = self.run_cli('status')
        self.assertIn('cola de altas 2 (más 0 ya incorporadas)', out)
        output = self.dir / 'edicion' / 'asociacion.csv'
        output.parent.mkdir()
        code, out = self.run_cli('build-edition', '--catalog', str(self.master), '--output', str(output))
        self.assertIn('asociaciones aprobadas de sitios que ya estaban en otro país: 1', out)
        edition = output.read_bytes()
        self.assertTrue(edition.startswith(MASTER))
        self.assertIn(b'BR-BANK-002,Banco Uno Brasil,BR,BANKING,PRIVATE,bancouno.es,https://bancouno.es/,true,,LATAM\r\n', edition)
        from qmonitor import campaign
        self.assertEqual(sorted(x['country'] for x in campaign.catalogue(edition)['groups']['bancouno.es']), ['BR', 'ES'])
        self.master.write_bytes(edition)
        self.run_cli('index', '--catalog', str(self.master))
        self.assertIn('cola de altas 0 (más 2 ya incorporadas)', self.run_cli('status')[1])
        self.intake([proposal('Banco Uno Brasil Otra Vez', 'BR', 'BANKING', 'bancouno.es')])
        self.assertEqual(self.rows('rejected')[-1]['reason'], 'DUPLICATE_DOMAIN')

    def test_an_automatic_association_reaches_the_edition_like_an_approved_one(self):
        self.set_plan(auto_association=True, daily_max=50)
        self.intake([proposal('Banco Uno Brasil', 'BR', 'BANKING', 'bancouno.es')])
        self.run_cli('admit', '--no-dns', '--date', '2030-01-01')
        output = self.dir / 'edicion' / 'automatica.csv'
        output.parent.mkdir()
        code, out = self.run_cli('build-edition', '--catalog', str(self.master), '--output', str(output))
        self.assertIn('asociaciones aprobadas de sitios que ya estaban en otro país: 1', out)
        edition = output.read_bytes()
        self.assertTrue(edition.startswith(MASTER))
        self.assertIn(b'BR-BANK-001,Banco Uno Brasil,BR,BANKING,PRIVATE,bancouno.es,https://bancouno.es/,true,,LATAM\r\n', edition)
        from qmonitor import campaign
        self.assertEqual(sorted(x['country'] for x in campaign.catalogue(edition)['groups']['bancouno.es']), ['BR', 'ES'])

    def test_an_edition_takes_no_more_than_its_limits_and_the_rest_waits_for_the_next(self):
        self.queue()
        self.intake([proposal('Banco Veinte', 'BR', 'BANKING', 'veinte.com.br')])
        self.run_cli('admit', '--no-dns', '--date', '2030-01-01')
        folder = self.dir / 'edicion'
        folder.mkdir()
        code, out = self.run_cli('build-edition', '--catalog', str(self.master), '--output', str(folder / 'uno.csv'), '--max', '3', '--max-per-sector', '1')
        self.assertIn('filas: 5 → 8 (+3)', out)
        self.assertIn('quedan en la cola para la edición siguiente (tope por edición): 2', out)
        self.assertNotIn(b'BANKING,PRIVATE,trece.com.ar', (folder / 'uno.csv').read_bytes())
        self.master.write_bytes((folder / 'uno.csv').read_bytes())
        self.run_cli('index', '--catalog', str(self.master))
        self.assertIn('cola de altas 2 (más 3 ya incorporadas)', self.run_cli('status')[1])
        code, out = self.run_cli('build-edition', '--catalog', str(self.master), '--output', str(folder / 'dos.csv'), '--max-per-sector', '1')
        self.assertIn('filas: 8 → 9 (+1)', out)                                    # dos bancos en la cola: uno por edición
        self.assertIn('quedan en la cola para la edición siguiente (tope por edición): 1', out)
        self.master.write_bytes((folder / 'dos.csv').read_bytes())
        self.run_cli('index', '--catalog', str(self.master))
        code, out = self.run_cli('build-edition', '--catalog', str(self.master), '--output', str(folder / 'tres.csv'), '--max', '400', '--max-per-sector', '240')
        self.assertIn('filas: 9 → 10 (+1)', out)
        self.assertNotIn('quedan en la cola', out)
        both = (folder / 'tres.csv').read_bytes()
        self.assertEqual((both.count(b',trece.com.ar,'), both.count(b',veinte.com.br,')), (1, 1))      # nada se pierde ni entra dos veces

    def test_sites_already_waiting_their_first_measurement_count_against_the_industry_cap(self):
        # 15 de diciembre de 2026: Gobierno quedó sin medir porque lo pendiente más lo nuevo pasó el tope de la autorización.
        self.queue()
        self.intake([proposal('Banco Veinte', 'BR', 'BANKING', 'veinte.com.br')])
        self.run_cli('admit', '--no-dns', '--date', '2030-01-01')
        folder = self.dir / 'edicion'
        folder.mkdir()
        code, out = self.run_cli('build-edition', '--catalog', str(self.master), '--output', str(folder / 'uno.csv'), '--max-per-sector', '2', '--pending', '{"BANKING": 1}')
        self.assertIn('quedan en la cola para la edición siguiente (tope por edición): 1', out)          # dos bancos, lugar para uno
        self.assertEqual((folder / 'uno.csv').read_bytes().count(b',BANKING,'), MASTER.count(b',BANKING,') + 1)
        for bad in ('[1]', '{"BANKING": -1}', 'no'):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                self.run_cli('build-edition', '--catalog', str(self.master), '--output', str(folder / 'dos.csv'), '--pending', bad)

    def test_two_institutions_confirmed_as_different_both_reach_the_edition(self):
        self.set_plan(daily_max=50)
        self.intake([proposal('First National Bank', 'US', 'BANKING', 'fnb-uno.com'), proposal('First National Bank', 'US', 'BANKING', 'fnb-dos.com')])
        self.run_cli('release', 'fnb-dos.com')
        self.run_cli('admit', '--no-dns', '--date', '2030-01-01')
        output = self.dir / 'edicion' / 'distintas.csv'
        output.parent.mkdir()
        code, out = self.run_cli('build-edition', '--catalog', str(self.master), '--output', str(output))
        self.assertIn('filas: 5 → 7 (+2) · omitidas por conflicto: 0', out)
        self.assertEqual(output.read_bytes().count(b',First National Bank,US,BANKING,'), 2)

    def test_edition_is_never_written_over_or_beside_the_master(self):
        self.queue()
        for target in (self.master, self.master.parent / 'otra.csv'):
            with self.assertRaises(SystemExit):
                self.run_cli('build-edition', '--catalog', str(self.master), '--output', str(target))
        self.assertEqual(sorted(p.name for p in self.master.parent.iterdir()), ['institutions.csv'])
        self.assertEqual(self.master.read_bytes(), MASTER)

    def test_index_command_matches_the_engine_vocabulary(self):
        code, out = self.run_cli('index', '--catalog', str(self.master))
        index = json.loads((self.state / 'index.json').read_text())
        self.assertEqual((index['catalog_rows'], index['cells']['AR|BANKING']['rows'], index['country_region']), (5, 2, {'AR': 'LATAM', 'ES': 'EUROPA'}))
        self.assertEqual(index['vocab']['sectors'], list(core.SECTORS))
        self.assertTrue({'BR', 'US', 'CA'} <= set(index['vocab']['countries']))
        declared = {k: sorted(v) for k, v in grow.DECLARED_SUBSECTORS.items() if k in core.SECTORS}
        self.assertEqual(index['subsectors'], {'FINTECH': ['PAYMENTS'], **declared})



class NewIndustry(Case):
    """Una industria que se suma al catálogo: subsector desde la primera alta y búsqueda en todos los países."""
    def setUp(self):
        super().setUp()
        self.vocab = dict(VOCAB, sectors=VOCAB['sectors'] + ['TECH'])
        index = grow.build_index(grow.parse_master(MASTER), self.vocab, hashlib.sha256(MASTER).hexdigest())
        (self.state / 'index.json').write_text(json.dumps(index))

    def test_its_subsectors_are_declared_before_the_first_row_exists(self):
        index = json.loads((self.state / 'index.json').read_text())
        self.assertEqual(index['subsectors']['TECH'], sorted(grow.DECLARED_SUBSECTORS['TECH']))
        self.assertEqual(json.loads(json.dumps(grow.build_index(grow.parse_master(MASTER), VOCAB, 'x')))['subsectors'], {'FINTECH': ['PAYMENTS']})
        self.intake([proposal('Nube Uno', 'BR', 'TECH', 'nubeuno.com.br', subsector='cloud'), proposal('Software Dos', 'BR', 'TECH', 'softwaredos.com.br'),
                     proposal('Seguridad Tres', 'AR', 'TECH', 'seguridadtres.com.ar', subsector='BANKING')])
        self.assertEqual([(r['domain'], r['subsector']) for r in self.rows('backlog')], [('nubeuno.com.br', 'CLOUD')])
        self.assertEqual(self.reasons('rejected'), {'softwaredos.com.br': 'SUBSECTOR', 'seguridadtres.com.ar': 'SUBSECTOR'})

    def test_it_is_searched_in_every_country_until_its_goal(self):
        self.set_plan(cells_per_night=30, new_sectors={'TECH': 1})
        asked = json.loads(self.run_cli('targets', '--json', '--date', '2030-01-01')[1])
        cells = [(c['country'], c['sector']) for c in asked['cells']]
        self.assertEqual(asked['phase'], 'new-countries')
        # Los tres países nuevos con todas sus industrias, y la industria nueva también en los países que ya estaban.
        self.assertEqual(len(cells), 3 * 8 + 2)
        self.assertEqual(sorted(c for c, s in cells if s == 'TECH'), ['AR', 'BR', 'CA', 'ES', 'US'])
        self.assertTrue(all(c in PLAN['new_countries'] for c, s in cells if s != 'TECH'))
        self.intake([proposal('Software Uno', 'AR', 'TECH', 'softwareuno.com.ar', subsector='SOFTWARE'), proposal('Software Dos', 'ES', 'TECH', 'softwaredos.es', subsector='AI')])
        again = json.loads(self.run_cli('targets', '--json', '--date', '2030-01-02')[1])
        self.assertEqual(sorted(c['country'] for c in again['cells'] if c['sector'] == 'TECH'), ['BR', 'CA', 'US'])
        self.assertIn('Industria nueva TECH (catálogo + cola; objetivo 1 por país): 0 instituciones', self.run_cli('status')[1])

    def test_an_industry_the_engine_does_not_know_yet_changes_nothing(self):
        (self.state / 'index.json').write_text(json.dumps(grow.build_index(grow.parse_master(MASTER), VOCAB, hashlib.sha256(MASTER).hexdigest())))
        before = self.run_cli('targets', '--json', '--date', '2030-01-01')[1]
        self.set_plan(new_sectors={'TECH': 5})
        self.assertEqual(self.run_cli('targets', '--json', '--date', '2030-01-01')[1], before)
        self.assertEqual(self.reasons('rejected'), {})
        self.intake([proposal('Nube Uno', 'BR', 'TECH', 'nubeuno.com.br', subsector='CLOUD')])
        self.assertEqual(self.reasons('rejected'), {'nubeuno.com.br': 'SECTOR'})

    def test_prompt_defines_the_industry_and_lists_its_subsectors(self):
        self.set_plan(cells_per_night=30, new_sectors={'TECH': 1})
        asked = self.dir / 'pedido.json'
        asked.write_text(self.run_cli('targets', '--json')[1])
        text = self.run_cli('prompt', '--targets', str(asked))[1]
        self.assertIn('### AR · TECH — propose up to 12', text)
        self.assertIn('For TECH, exactly one of AI, CLOUD, CYBERSECURITY, HARDWARE, IT_SERVICES, PLATFORM, QUANTUM, SOFTWARE:', text)
        self.assertIn('- TECH: technology companies in a broad sense', text)
        self.assertNotIn('{{', text)


class SeveralRequests(Case):
    """Una noche de muchas celdas se reparte en varias consultas al agente."""
    def parts(self, **plan):
        self.set_plan(**plan)
        asked = self.dir / 'noche.targets.json'
        asked.write_text(self.run_cli('targets', '--json', '--date', '2030-01-01')[1])
        code, out = self.run_cli('parts', '--targets', str(asked), '--prefix', str(self.dir / 'noche'))
        return code, json.loads(asked.read_text()), [json.loads(Path(line).read_text()) for line in out.split()], out.split()

    def test_every_cell_goes_in_exactly_one_request_and_a_country_stays_together(self):
        code, asked, parts, paths = self.parts(cells_per_night=21, cells_per_call=4)
        self.assertEqual((code, len(asked['cells']), [len(p['cells']) for p in parts]), (0, 21, [4, 4, 4, 4, 4, 1]))
        self.assertEqual([Path(p).name for p in paths[:2]], ['noche.01.targets.json', 'noche.02.targets.json'])
        key = lambda c: (c['country'], c['sector'])
        self.assertEqual(sorted(key(c) for p in parts for c in p['cells']), sorted(map(key, asked['cells'])))
        countries = [c['country'] for p in parts for c in p['cells']]
        self.assertEqual(countries, sorted(countries, key=['BR', 'US', 'CA'].index))
        self.assertTrue(all((p['date'], p['phase']) == (asked['date'], asked['phase']) for p in parts))
        # Cada pedido sirve tal cual para armar su consulta y para procesar su respuesta.
        self.assertIn('— propose up to 12', self.run_cli('prompt', '--targets', paths[-1])[1])

    def test_without_the_setting_the_night_is_one_request(self):
        code, asked, parts, paths = self.parts(cells_per_night=7)
        self.assertEqual((code, len(parts), parts[0]['cells']), (0, 1, asked['cells']))

    def test_nothing_to_ask_means_no_requests(self):
        empty = self.dir / 'vacio.targets.json'
        empty.write_text(json.dumps({'date': '2030-01-01', 'phase': 'backlog', 'cells': [], 'note': ''}))
        self.assertEqual(self.run_cli('parts', '--targets', str(empty), '--prefix', str(self.dir / 'vacio')), (3, ''))

    def test_plan_rejects_settings_out_of_range(self):
        for bad in ({'cells_per_call': 0}, {'new_sectors': {'TECH': 0}}, {'new_sectors': ['TECH']}, {'daily_max': 2001}, {'listing_cells': 0}, {'auto_association': 'si'}):
            self.set_plan(**bad)
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                self.run_cli('status')


if __name__ == '__main__':
    unittest.main()


LISTINGS = [{'id': 'US', 'name': 'NYSE or Nasdaq', 'countries': {'US': 'NORTH_AMERICA', 'CA': 'NORTH_AMERICA'}, 'sectors': ['BANKING', 'FINTECH', 'ENERGY'],
             'order': 'Largest first.', 'evidence_hosts': ['sec.gov', 'nasdaq.com']},
            {'id': 'B3', 'name': 'B3', 'countries': {'BR': 'LATAM'}, 'sectors': ['BANKING'], 'order': 'Largest first.', 'evidence_hosts': ['b3.com.br']}]


def listed(name, country, sector, domain, market='US', url='https://www.sec.gov/cgi-bin/browse-edgar?company=x', **extra):
    return proposal(name, country, sector, domain, listing=market, evidence_url=url, **extra)


class Listings(Case):
    """Empresas de bolsas (pedido del 12 de diciembre de 2026): celdas bolsa × país × industria y fuente del mercado."""
    def setUp(self):
        super().setUp()
        self.set_plan(listings=LISTINGS, cells_per_night=5, register_cells=2, new_countries={'BR': 'LATAM'}, daily_max=50)

    def test_the_night_starts_with_the_exchanges_in_turns_and_keeps_room_for_the_registers(self):
        night = json.loads(self.run_cli('targets', '--json', '--date', '2030-01-01')[1])
        cells = night['cells']
        self.assertIn('listings', night['phase'])
        # Celdas bolsa × industria, una ronda por bolsa en el orden del plan: ninguna se queda sin turno.
        self.assertEqual([(c['listing'], c['sector']) for c in cells if c.get('listing')], [('US', 'BANKING'), ('B3', 'BANKING'), ('US', 'FINTECH')])
        us = cells[0]
        self.assertEqual((us['countries'], us['evidence_hosts'], us['order']), (['CA', 'US'], ['sec.gov', 'nasdaq.com'], 'Largest first.'))
        # Las celdas de siempre ocupan el resto y no repiten un país e industria que esta noche recorre una bolsa.
        rest = [(c['country'], c['sector']) for c in cells if not c.get('listing')]
        self.assertEqual(len(rest), 2)
        self.assertFalse({('BR', 'BANKING'), ('US', 'BANKING'), ('CA', 'BANKING'), ('US', 'FINTECH'), ('CA', 'FINTECH')} & set(rest))

    def test_a_listed_company_needs_a_page_of_its_market_as_source(self):
        self.intake([listed('Bank One', 'US', 'BANKING', 'bankone.example'),
                     listed('Bank Two', 'US', 'BANKING', 'banktwo.example', url='https://news.example/banks'),
                     listed('Gov Three', 'US', 'GOV', 'three.example.gov', subsector='AGENCY'),
                     listed('Banco Quatro', 'BR', 'BANKING', 'quatro.example', market='B3', url='https://www.sec.gov/x'),
                     listed('Banco Cinco', 'AR', 'BANKING', 'cinco.example'),
                     listed('Bank Six', 'US', 'BANKING', 'banksix.example', market='LSE'),
                     listed('Pay Seven', 'CA', 'FINTECH', 'payseven.example', url='https://www.nasdaq.com/market-activity/stocks/pay', subsector='PAYMENTS')])
        self.assertEqual(self.reasons('rejected'), {'banktwo.example': 'EVIDENCE', 'three.example.gov': 'LISTING', 'quatro.example': 'EVIDENCE',
                                                    'cinco.example': 'LISTING', 'banksix.example': 'LISTING'})
        backlog = {r['domain']: r for r in self.rows('backlog')}
        self.assertEqual(set(backlog), {'bankone.example', 'payseven.example'})
        self.assertTrue(backlog['bankone.example']['evidence_note'].startswith('LISTING:US · '))
        # Un país que el catálogo todavía no tiene toma su región de la bolsa.
        self.assertEqual(backlog['payseven.example']['region'], 'NORTH_AMERICA')

    def test_progress_and_rest_are_counted_per_exchange_cell(self):
        asked = self.dir / 'pedido.json'
        asked.write_text(self.run_cli('targets', '--json', '--date', '2030-01-01')[1])
        for day in ('2030-01-01', '2030-01-02'):
            self.intake([listed('Bank %s' % day, 'US', 'BANKING', 'b%s.example' % day[-1])], '--targets', str(asked), '--date', day)
        stats = json.loads((self.state / 'cells.json').read_text())
        self.assertEqual(stats[grow.listing_key('US', 'BANKING')]['empty_streak'], 0)
        self.assertEqual(stats[grow.listing_key('B3', 'BANKING')]['empty_streak'], 2)
        self.assertEqual(stats[grow.listing_key('US', 'FINTECH')]['empty_streak'], 2)
        later = json.loads(self.run_cli('targets', '--json', '--date', '2030-01-03')[1])['cells']
        # B3 no dio nada dos noches seguidas y descansa; en EE. UU. la industria con menos altas va primero.
        self.assertEqual([(c['listing'], c['sector'], c['listed']) for c in later if c.get('listing')], [('US', 'ENERGY', 0), ('US', 'BANKING', 2)])

    def test_prompt_names_the_exchange_its_order_and_its_sources(self):
        asked = self.dir / 'pedido.json'
        asked.write_text(self.run_cli('targets', '--json', '--date', '2030-01-01')[1])
        code, text = self.run_cli('prompt', '--targets', str(asked))
        self.assertIn('### LISTED US · BANKING — propose up to 12', text)
        self.assertIn('with headquarters in one of: CA, US', text)
        self.assertIn('evidence_url must be a page on one of: sec.gov, nasdaq.com', text)
        self.assertIn('Set "listing": "US"', text)
        self.assertIn('## Cells of listed companies', text)
        self.assertNotIn('{{', text)

    def test_plan_rejects_a_malformed_exchange(self):
        for bad in ([{'id': 'US'}], [dict(LISTINGS[0], evidence_hosts=['not a host'])], [LISTINGS[0], LISTINGS[0]],
                    [dict(LISTINGS[0], countries={'US': 'NORTH_AMERICA'}), dict(LISTINGS[1], countries={'US': 'LATAM'})]):
            self.set_plan(listings=bad)
            with self.assertRaises(SystemExit):
                grow.load_plan(self.plan)
        self.set_plan(listings=LISTINGS, register_cells=99)
        with self.assertRaises(SystemExit):
            grow.load_plan(self.plan)


@unittest.skipUnless(ENGINE and (grow.ROOT / 'public-edition' / 'assets' / 'index.html').is_file(), 'requiere el motor y la página del tablero (estación)')
class NameInPage(Case):
    def test_a_name_that_would_stop_the_dashboard_waits_in_the_queue(self):
        self.set_plan(daily_max=50)
        # «Escalera de adopción» es un título de la página: una institución con ese nombre frenaría la publicación.
        self.intake([proposal('Escalera de adopción', 'AR', 'BANKING', 'escalera.com.ar'), proposal('Banco Diecisiete', 'AR', 'BANKING', 'diecisiete.com.ar')])
        self.run_cli('admit', '--no-dns', '--date', '2030-01-01')
        output = self.dir / 'edicion' / 'next.csv'
        output.parent.mkdir()
        code, out = self.run_cli('build-edition', '--catalog', str(self.master), '--output', str(output))
        self.assertEqual(code, 0)
        self.assertIn('omitida escalera.com.ar: NAME_IN_PAGE', out)
        self.assertIn(b'diecisiete.com.ar', output.read_bytes())
        self.assertNotIn(b'escalera.com.ar', output.read_bytes())
        self.assertEqual({r['domain'] for r in self.rows('queue')}, {'escalera.com.ar', 'diecisiete.com.ar'})


class TwoAgents(Case):
    """Dos agentes en paralelo (13 de diciembre de 2026): el de los registros oficiales y el de bolsas."""
    def setUp(self):
        super().setUp()
        self.set_plan(listings=LISTINGS, cells_per_night=5, register_cells=2, listing_cells=3, new_countries={'BR': 'LATAM'}, daily_max=400)

    def night(self, lane):
        return json.loads(self.run_cli('targets', '--json', '--lane', lane, '--date', '2030-01-01')[1])

    def test_each_agent_gets_only_its_own_cells(self):
        registers, listings = self.night('registers'), self.night('listings')
        self.assertTrue(registers['cells'] and not any(c.get('listing') for c in registers['cells']))
        self.assertEqual(len(registers['cells']), 5)
        self.assertEqual(listings['phase'], 'listings')
        self.assertEqual([(c['listing'], c['sector']) for c in listings['cells']], [('US', 'BANKING'), ('B3', 'BANKING'), ('US', 'FINTECH')])
        # Sin indicación, una sola noche con las dos clases de celdas, como antes.
        mixed = self.night('all')['cells']
        self.assertEqual(len([c for c in mixed if c.get('listing')]), 3)

    def test_without_exchanges_the_listing_agent_has_nothing_to_do(self):
        self.set_plan(cells_per_night=5)
        code, out = self.run_cli('targets', '--json', '--lane', 'listings', '--date', '2030-01-01')
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(out)['cells'], [])

    def test_the_daily_intake_can_reach_two_thousand_and_no_more(self):
        self.set_plan(listings=LISTINGS, daily_max=2000)
        grow.load_plan(self.plan)
        self.set_plan(listings=LISTINGS, daily_max=2001)
        with self.assertRaises(SystemExit):
            grow.load_plan(self.plan)


class PriorityCountries(Case):
    """Países urgentes del plan (13 de diciembre de 2026): se admiten primero y se buscan aunque la cola esté llena."""
    def test_their_sites_are_admitted_first(self):
        self.set_plan(daily_max=2, priority_countries=['US'])
        self.intake([proposal('Banco Norte', 'BR', 'BANKING', 'banconorte.com.br'), proposal('Banco Sul', 'BR', 'GOV', 'bancosul.com.br'),
                     proposal('First Bank', 'US', 'BANKING', 'firstbank.example.com')])
        self.run_cli('admit', '--no-dns', '--date', '2030-01-01')
        self.assertIn('firstbank.example.com', {r['domain'] for r in self.rows('queue')})

    def test_with_a_full_queue_only_they_are_searched(self):
        self.set_plan(daily_min=1, daily_max=1, cells_per_night=20, cell_target=1)
        self.intake([proposal('Banco %d' % i, 'BR', 'BANKING', 'banco%d.com.br' % i) for i in range(3)])
        code, out = self.run_cli('targets', '--json', '--date', '2030-01-01')
        self.assertEqual((code, json.loads(out)['phase']), (3, 'backlog'))
        self.set_plan(daily_min=1, daily_max=1, cells_per_night=20, cell_target=1, priority_countries=['US'])
        night = json.loads(self.run_cli('targets', '--json', '--date', '2030-01-01')[1])
        self.assertEqual(night['phase'], 'priority')
        self.assertEqual({c['country'] for c in night['cells']}, {'US'})
        self.assertEqual(len(night['cells']), len(VOCAB['sectors']))

    def test_a_focus_gets_one_cell_per_theme_first_even_with_a_full_queue(self):
        focus = [{'country': 'US', 'sector': 'GOV', 'ask': 25, 'themes': ['ministries and departments', 'counties and municipalities']}]
        self.set_plan(daily_min=1, daily_max=1, cells_per_night=20, cell_target=1, focus=focus)
        self.intake([proposal('Banco %d' % i, 'BR', 'BANKING', 'banco%d.com.br' % i) for i in range(3)])
        night = json.loads(self.run_cli('targets', '--json', '--date', '2030-01-01')[1])
        self.assertEqual([(c['country'], c['sector'], c['ask'], c.get('focus')) for c in night['cells'][:2]],
                         [('US', 'GOV', 25, 'ministries and departments'), ('US', 'GOV', 25, 'counties and municipalities')])
        self.assertEqual(sum(1 for c in night['cells'] if (c['country'], c['sector']) == ('US', 'GOV')), 2)
        prompt = self.run_cli('prompt', '--targets', self.write_targets(night))[1] if hasattr(self, 'write_targets') else ''
        if prompt:
            self.assertIn('Focus of this cell: counties and municipalities', prompt)

    def test_cells_left_after_a_focus_go_to_several_new_countries(self):
        # 16 de diciembre de 2026: las celdas del país del foco ocupaban lugares que después se descartaban, y los
        # lugares que quedaban iban todos al mismo país nuevo.
        focus = [{'country': 'US', 'sector': s, 'ask': 25, 'themes': ['official register of this industry']} for s in ('GOV', 'BANKING')]
        self.set_plan(daily_min=1, daily_max=100, cells_per_night=12, cell_target=5, focus=focus, priority_countries=['US'],
                      new_countries={'US': 'NORTH_AMERICA', 'ZA': 'AFRICA', 'KE': 'AFRICA', 'AU': 'OCEANIA'})
        night = json.loads(self.run_cli('targets', '--json', '--date', '2030-01-01')[1])
        cells = [(c['country'], c['sector']) for c in night['cells']]
        self.assertEqual(len(cells), 12)
        self.assertEqual(len([c for c in night['cells'] if c.get('focus')]), 2)
        self.assertEqual(len(cells), len(set((c['country'], c['sector'], c.get('focus')) for c in night['cells'])))
        self.assertTrue({'ZA', 'KE', 'AU'} <= {c for c, _ in cells})

    def test_a_focus_industry_that_keeps_coming_back_empty_rests_a_week(self):
        focus = [{'country': 'US', 'sector': s, 'ask': 25, 'themes': ['official register of this industry']} for s in ('GOV', 'BANKING')]
        self.set_plan(daily_min=1, daily_max=100, cells_per_night=12, cell_target=5, focus=focus)
        (self.state / 'cells.json').write_text(json.dumps({'US|GOV': {'asked': 9, 'empty_streak': 6, 'last_asked': '2030-01-01'},
                                                           'US|BANKING': {'asked': 9, 'empty_streak': 0, 'last_asked': '2030-01-01'}}))
        def focused(day):
            night = json.loads(self.run_cli('targets', '--json', '--date', day)[1])
            return sorted(c['sector'] for c in night['cells'] if c.get('focus'))
        self.assertEqual(focused('2030-01-02'), ['BANKING'])          # GOV rests, BANKING still yields
        self.assertEqual(focused('2030-01-08'), ['BANKING', 'GOV'])   # after the week GOV is asked again

    def test_the_night_is_shared_between_new_countries_and_those_already_there(self):
        # 28 de diciembre de 2026: las celdas de los países nuevos, siempre más chicas, se llevaban toda la búsqueda.
        sectors = VOCAB['sectors']
        def night(stats=None, day='2030-01-20', **plan):
            self.set_plan(**dict(dict(daily_min=1, daily_max=100, cells_per_night=8, cell_target=100,
                                      new_countries={'ZA': 'AFRICA', 'KE': 'AFRICA'}), **plan))
            (self.state / 'cells.json').write_text(json.dumps(stats or {}))
            cells = json.loads(self.run_cli('targets', '--lane', 'registers', '--json', '--date', day)[1])['cells']
            return [(c['country'], c['sector']) for c in cells]
        self.assertEqual({c for c, _ in night()}, {'ZA', 'KE'})                # sin reparto, como antes
        with mock.patch.object(grow, 'ESTABLISHED_MIN', 1):
            cells = night(growth_cells=4)
            new = [x for x in cells if x[0] in ('ZA', 'KE')]
            old = [x for x in cells if x[0] not in ('ZA', 'KE')]
            self.assertEqual((len(new), len(old), len(set(cells))), (4, 4, 8))
            first = old[0][0]
            # Lo pedido hace poco espera su turno: la noche siguiente salen otras celdas.
            asked = {'%s|%s' % x: {'asked': 1, 'empty_streak': 0, 'last_asked': '2030-01-20'} for x in old}
            self.assertFalse(set(old) & set(night(asked, '2030-01-21', growth_cells=4)))
            # growth_first abre la vuelta.
            other = sorted({c for c, _ in old} - {first} or {first})[-1]
            self.assertEqual(night(growth_cells=4, growth_first=[other])[0][0], other)
            # Cuando los países nuevos no llenan su parte, la usa la otra, y nada que descansa se pide.
            resting = {'%s|%s' % (c, s): {'asked': 2, 'empty_streak': 2, 'last_asked': '2030-01-19'} for c in ('ZA', 'KE') for s in sectors}
            self.assertFalse({c for c, _ in night(resting, growth_cells=4)} & {'ZA', 'KE'})
            self.assertGreater(len(night(resting, growth_cells=4)), 4)

    def test_the_share_of_the_night_is_checked(self):
        for bad in ({'growth_cells': -1}, {'growth_cells': 61}, {'growth_cells': True}, {'growth_first': 'BR'}, {'growth_first': ['Brasil']}):
            self.set_plan(**dict({'cells_per_night': 60}, **bad))
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                self.run_cli('status')

    def test_a_focus_is_checked(self):
        for bad in ([{'country': 'US', 'sector': 'GOV', 'ask': 99, 'themes': ['ministries and departments']}],
                    [{'country': 'US', 'sector': 'GOV', 'ask': 5, 'themes': []}], {'country': 'US'},
                    [{'country': 'US', 'sector': 'GOV', 'ask': 5, 'themes': ['ministries and departments']}] * 11):
            self.set_plan(focus=bad)
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                self.run_cli('status')

    def test_the_list_is_checked(self):
        for bad in (['usa'], 'US', ['US'] * 11):
            self.set_plan(priority_countries=bad)
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                self.run_cli('status')
