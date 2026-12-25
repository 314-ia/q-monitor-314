"""Comprobaciones previas a publicar del ciclo sin atención. Sin red ni datos reales."""
import copy
import unittest

import cycle_checks as c


def cell(valid, pqc, scope=None):
    return {'valid': valid, 'pqc': pqc, 'classic': valid - pqc, 'scope': scope or valid * 2}


def data():
    return {'cut_utc': '2026-12-11T16:41:00+00:00', 'overall': cell(2419, 1502, 3673),
            'country': {'AR': cell(300, 150), 'ES': cell(199, 121)}, 'region': {'LATAM': cell(709, 300), 'EUROPA': cell(1253, 790)},
            'sector': {'HEALTH': cell(411, 229), 'BANKING': cell(600, 400)}, 'incoming': {'BR': 'Brasil', 'US': 'Estados Unidos'}}


class CompareTests(unittest.TestCase):
    def test_same_figures_with_a_later_cut_is_no_change(self):
        new = data(); new['cut_utc'] = '2026-12-12T02:00:00+00:00'
        self.assertEqual(c.compare(data(), new), (3, 'sin cambios en las cifras'))

    def test_growth_is_publishable_and_summarised(self):
        new = data(); new['overall'] = cell(2441, 1516, 3673); new['sector']['HEALTH'] = cell(415, 231)
        code, message = c.compare(data(), new)
        self.assertEqual(code, 0)
        self.assertIn('sitios medidos 2419 → 2441', message)
        self.assertIn('en incorporación: BR, US', message)

    def test_a_country_that_joins_is_named(self):
        new = data(); new['overall'] = cell(2450, 1520, 3700); new['country']['BR'] = cell(31, 18); new['incoming'] = {'US': 'Estados Unidos'}
        code, message = c.compare(data(), new)
        self.assertEqual(code, 0)
        self.assertIn('países publicados 2 → 3 (entran BR)', message)

    def test_an_industry_or_a_country_that_joins_may_move_the_total_but_what_was_published_may_not(self):
        # Entra una industria con una proporción muy distinta: el total sube 3,6 puntos y se publica igual.
        new = data(); new['overall'] = cell(2719, 1787, 4000); new['sector']['TECH'] = cell(300, 285)
        code, message = c.compare(data(), new)
        self.assertEqual(code, 0, message)
        # Entran a la vez un país y una industria, con sitios en común: no se descuentan dos veces.
        new = data(); new['overall'] = cell(2779, 1839, 4100); new['sector']['TECH'] = cell(300, 285); new['country']['BR'] = cell(100, 90)
        new['matrix'] = {'BR': {'TECH': cell(40, 38), 'HEALTH': None}}
        self.assertEqual(c.comparable(data(), new), (2419, 1502, True))
        self.assertEqual(c.compare(data(), new)[0], 0)
        # Pero si lo ya publicado cambia de golpe, no se publica aunque entre una industria.
        new = data(); new['overall'] = cell(2719, 1587, 4000); new['sector']['TECH'] = cell(300, 285)
        code, message = c.compare(data(), new)
        self.assertEqual(code, 1)
        self.assertIn('la proporción global con PQC, sin contar lo que recién entra, se mueve -8.3 puntos', message)

    def test_a_renewal_night_may_lose_a_few_measured_sites_but_not_many(self):
        # A site that answered may not answer the night it is measured again: up to 1% fewer measured sites is publishable.
        for valid, code in ((2400, 0), (2395, 0), (2394, 1), (2300, 1)):
            new = copy.deepcopy(data()); new['overall'].update(valid=valid, pqc=round(1502 * valid / 2419))
            self.assertEqual(c.compare(data(), new)[0], code, valid)

    def test_anything_that_shrinks_or_disappears_blocks_publication(self):
        cases = {'bajan los sitios medidos: 2419 → 2300': lambda d: d['overall'].update(valid=2300),
                 'baja el catálogo publicado': lambda d: d['overall'].update(scope=3600),
                 'dejan de publicarse países: ES': lambda d: d['country'].pop('ES'),
                 'dejan de publicarse regiones: LATAM': lambda d: d['region'].update(LATAM=None),
                 'dejan de publicarse industrias: HEALTH': lambda d: d['sector'].pop('HEALTH'),
                 'la proporción global con PQC se mueve': lambda d: d['overall'].update(pqc=1300)}
        for expected, change in cases.items():
            with self.subTest(expected=expected):
                new = copy.deepcopy(data()); change(new)
                code, message = c.compare(data(), new)
                self.assertEqual(code, 1)
                self.assertTrue(message.startswith('NO PUBLICAR: '))
                self.assertIn(expected, message)


class RenderTests(unittest.TestCase):
    def dom(self, rows=2, total='2.419'):
        body = ''.join('<tr><th scope="row">P%d</th></tr>' % i for i in range(rows))
        return '<p>Global · %s dominios medidos</p><div id="countries"><table>%s</table></div>\n<div class="subhead">x</div>' % (total, body)

    def test_correct_page(self):
        self.assertEqual(c.render(self.dom(), 'es', 0, data()), [])
        self.assertEqual(c.render(self.dom(total='2,419'), 'en', 0, data()), [])
        self.assertEqual(c.render(self.dom(), 'pt', 0, data()), [])   # el portugués separa los miles como el español

    def test_console_messages_missing_rows_or_stale_total_are_reported(self):
        self.assertIn('3 mensajes en la consola', c.render(self.dom(), 'es', 3, data()))
        self.assertIn('1 filas de países, se esperaban 2', c.render(self.dom(rows=1), 'es', 0, data()))
        self.assertIn('no aparece el total de sitios medidos (2.419)', c.render(self.dom(total='2.402'), 'es', 0, data()))
        self.assertEqual(len(c.render('<html></html>', 'es', 0, data())), 2)


if __name__ == '__main__':
    unittest.main()
