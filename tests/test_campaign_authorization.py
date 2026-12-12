"""Standing authorization for catalogue campaigns: what it records, what it refuses and what the
wrapper registers under it. No network and no engine state: only a temporary private directory."""
import contextlib, io, json, os, tempfile, unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from qmonitor import attestation as a, campaign_authorization as ca, public_tls_pilot as pilot

AT = datetime(2026, 12, 11, 17, 0, tzinfo=timezone.utc)
SHA = 'ab' * 32


def scope(sector='BANKING', new=3, renewed=2):
    hosts = ['n%d.example.com' % i for i in range(new)] + ['r%d.example.com' % i for i in range(renewed)]
    s = {'sector': sector, 'items': [{'hostname': h, 'country': 'BR', 'port': 443, 'institution_ids': ['X']} for h in hosts]}
    if renewed:
        s['renewals'] = {h: '2026-11-01T00:00:00+00:00' for h in hosts[new:]}
    return s


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.instance = Path(self.tmp.name)

    def grant(self, **kw):
        args = {'by': 'Ana Operadora', 'reference': 'I314-AUT-1', 'instruction': 'quitar la aprobación manual',
                'recorded_by': 'prueba', 'at': AT}
        args.update(kw)
        return ca.grant(self.instance, **args)

    def test_no_authorization_by_default(self):
        self.assertIsNone(ca.load(self.instance))

    def test_grant_writes_a_private_file_that_loads_back(self):
        obj = self.grant()
        file = ca.path(self.instance)
        self.assertEqual(file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(ca.load(self.instance), obj)
        self.assertEqual(obj['authorized_at'], AT.isoformat())
        self.assertEqual(obj['max_new_sites_per_sector'], ca.DEFAULT_MAX_NEW)
        self.assertEqual([p.name for p in self.instance.iterdir()], [ca.NAME])     # no temporary file left

    def test_grant_never_replaces_an_authorization(self):
        self.grant()
        with self.assertRaisesRegex(ValueError, 'revocarla'):
            self.grant(by='Otra Persona')
        self.assertEqual(ca.load(self.instance)['authorized_by'], 'Ana Operadora')

    def test_revoke_removes_it(self):
        self.grant()
        self.assertTrue(ca.revoke(self.instance))
        self.assertIsNone(ca.load(self.instance))
        self.assertFalse(ca.revoke(self.instance))

    def test_readable_by_others_is_refused(self):
        self.grant()
        os.chmod(ca.path(self.instance), 0o644)
        with self.assertRaises(ValueError):
            ca.load(self.instance)

    def test_symbolic_link_is_refused(self):
        self.grant()
        real = self.instance / 'elsewhere.json'
        ca.path(self.instance).rename(real)
        ca.path(self.instance).symlink_to(real)
        with self.assertRaises(OSError):
            ca.load(self.instance)

    def test_altered_or_malformed_files_are_refused(self):
        good = self.grant()
        for change in ({'schema': 'OTHER'}, {'extra': 1}, {'max_new_sites_per_sector': 0}, {'max_new_sites_per_sector': 2001},
                       {'max_new_sites_per_sector': True}, {'authorized_by': ''}, {'reference': 'a\nb'},
                       {'authorized_at': '2026-12-11T17:00:00'}, {'authorized_at': 'ayer'}, {'instruction': ' con espacios '}):
            with self.subTest(change=change), self.assertRaises((ValueError, TypeError)):
                ca.validate({**good, **change})
        missing = dict(good); del missing['instruction']
        with self.assertRaises(ValueError):
            ca.validate(missing)

    def test_declarations_say_nobody_reviewed_by_hand(self):
        d = ca.declarations(self.grant(), 'BANKING', scope(), SHA)
        self.assertEqual(set(d), set(ca.ORDER))
        self.assertIn('Registro automático', d['reviewer'])
        self.assertIn('Ana Operadora', d['reviewer'])
        for key in ('scope_basis', 'frequency_basis'):
            self.assertIn('sin revisión manual', d[key])
            self.assertIn('I314-AUT-1 del 2026-12-11 (Ana Operadora)', d[key])
        self.assertIn('3 sitios de primera medición y 2 renovaciones', d['scope_basis'])
        self.assertEqual(d['scope_reference'], 'I314-AUT-1-BANKING-ALCANCE-' + SHA[:12])
        self.assertEqual(d['frequency_reference'], 'I314-AUT-1-BANKING-FRECUENCIA-' + SHA[:12])

    def test_declarations_meet_the_engine_rules(self):
        # The engine accepts each text and requires the frequency review to differ from the scope review.
        d = ca.declarations(self.grant(by='N' * 200, reference='R' * 200), 'OIL_GAS', scope('OIL_GAS'), SHA)
        for value in d.values():
            self.assertEqual(pilot.text(value), value)
        self.assertNotEqual(d['scope_reference'], d['frequency_reference'])
        self.assertNotEqual(d['scope_basis'], d['frequency_basis'])

    def test_too_many_first_time_sites_are_not_registered_automatically(self):
        auth = self.grant(max_new=3)
        ca.declarations(auth, 'BANKING', scope(new=3, renewed=50), SHA)          # renewals do not count
        with self.assertRaisesRegex(ValueError, '4 sitios de primera medición .* hasta 3'):
            ca.declarations(auth, 'BANKING', scope(new=4, renewed=0), SHA)

    def test_scope_of_another_sector_is_refused(self):
        with self.assertRaises(ValueError):
            ca.declarations(self.grant(), 'HEALTH', scope('BANKING'), SHA)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with patch.dict(os.environ, {'QMONITOR_INSTANCE': str(self.instance)}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                ca.main(list(argv))
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def test_cli_show_fails_without_authorization_and_after_revoking(self):
        self.assertEqual(self.run_cli('show')[0], 1)
        code, out, _ = self.run_cli('grant', '--by', 'Ana Operadora', '--reference', 'I314-AUT-1', '--instruction', 'sin preguntas', '--recorded-by', 'prueba')
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), ca.load(self.instance))
        self.assertEqual(self.run_cli('show')[0], 0)
        self.assertEqual(self.run_cli('revoke')[0], 0)
        self.assertEqual(self.run_cli('show')[0], 1)

    def test_cli_declarations_prints_the_five_values_in_order(self):
        self.grant()
        file = self.instance / 'scope.json'
        file.write_bytes(a.canonical(scope())); os.chmod(file, 0o600)
        code, out, _ = self.run_cli('declarations', '--sector', 'BANKING', '--scope', str(file))
        self.assertEqual(code, 0)
        lines = out.splitlines()
        expected = ca.declarations(ca.load(self.instance), 'BANKING', scope(), a.sha(a.canonical(scope())))
        self.assertEqual(lines, [expected[k] for k in ca.ORDER])

    def test_cli_declarations_prints_nothing_when_it_does_not_apply(self):
        file = self.instance / 'scope.json'
        file.write_bytes(a.canonical(scope())); os.chmod(file, 0o600)
        code, out, err = self.run_cli('declarations', '--sector', 'BANKING', '--scope', str(file))      # no authorization
        self.assertEqual((code, out), (1, ''))
        self.grant(max_new=1)
        code, out, err = self.run_cli('declarations', '--sector', 'BANKING', '--scope', str(file))      # over the ceiling
        self.assertEqual((code, out), (1, ''))
        self.assertIn('hasta 1', err)


if __name__ == '__main__':
    unittest.main()
