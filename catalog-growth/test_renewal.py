import contextlib, datetime, io, json, pathlib, tempfile, unittest
import renewal as r
# The tests check the defaults: a forced run's variables (QMONITOR_RENEWAL_NIGHT_MAX, QMONITOR_RENEWAL_EAGER) must not change them.
r.NIGHT_MAX, r.EAGER = 300, False

AT = datetime.datetime(2026, 12, 20, 6, tzinfo=datetime.timezone.utc)
ago = lambda days, i=0: AT - datetime.timedelta(days=days) + datetime.timedelta(seconds=i)
WIDE = {'A': 100000, 'B': 200000}      # ceilings that never bind
count = lambda chosen: sum(map(len, chosen.values()))


class TestSelection(unittest.TestCase):
    def test_nothing_to_renew(self):
        chosen, want = r.select({'A': {}, 'B': {}}, AT, WIDE, {}, 0)
        self.assertEqual((count(chosen), want), (0, 0)); self.assertIn('Renovar esta noche: 0 de 0', r.summary({'A': {}}, chosen, want, AT))

    def test_bulk_measured_together_is_spread_evenly_and_nobody_passes_the_target_age(self):
        # The first catalogue: thousands of sites measured within hours. The same share goes each night, oldest first.
        # With 14 days as the target, sites of 8 days have 7 nights left: 1,400 of them are 200 a night.
        left = {'A': {'s%04d.example' % i: ago(8, i) for i in range(1400)}}
        chosen, want = r.select(left, AT, WIDE, {}, 0)
        self.assertEqual((count(chosen), want), (200, 200)); self.assertEqual(chosen['A'][0], 's0000.example'); self.assertEqual(chosen['A'], sorted(chosen['A']))
        at = AT; sizes = []
        while left['A']:
            self.assertLessEqual(max((at - t).total_seconds() for t in left['A'].values()) / 86400, r.TARGET_AGE)
            picked = r.select(left, at, WIDE, {}, 0)[0]['A']; sizes.append(len(picked))
            for h in picked: del left['A'][h]
            at += datetime.timedelta(days=1)
        self.assertEqual(sizes, [200] * 7)

    def test_inconclusive_sites_go_first_without_taking_the_place_of_the_oldest(self):
        # 1,400 sites measured together, eight days ago; 30 of the newest had a failed session (a network cut).
        ready = {'A': {'s%04d.example' % i: ago(8, i) for i in range(1400)}}
        cut = {'s%04d.example' % i for i in range(1370, 1400)}
        chosen, want = r.select(ready, AT, WIDE, {}, 0, cut)
        self.assertEqual(want, 200)
        self.assertEqual(count(chosen), 230)
        self.assertTrue(cut <= set(chosen['A']))
        self.assertEqual(sorted(set(chosen['A']) - cut)[:3], ['s0000.example', 's0001.example', 's0002.example'])
        self.assertIn('30 de ellos por no haber sido concluyentes', r.summary(ready, chosen, want, AT, cut))
        # Never more than PRIORITY_MAX of them in a night.
        many = {'s%04d.example' % i for i in range(400, 1400)}
        chosen, _ = r.select(ready, AT, WIDE, {}, 0, many)
        self.assertEqual(len(set(chosen['A']) & many), r.PRIORITY_MAX + len(set(chosen['A']) & many - set(sorted(many)[:r.PRIORITY_MAX])))

    def test_sites_past_the_target_age_all_go_tonight(self):
        ready = {'A': {**{'old%d.example' % i: ago(23) for i in range(40)}, **{'new%d.example' % i: ago(8) for i in range(100)}}}
        chosen, want = r.select(ready, AT, WIDE, {}, 0)
        self.assertEqual(want, 40); self.assertTrue(all(h.startswith('old') for h in chosen['A'])); self.assertEqual(len(chosen['A']), 40)

    def test_steady_state_follows_what_was_added_each_day(self):
        ready = {'A': {'d%02d-%03d.example' % (d, i): ago(d) for d in range(r.MIN_AGE, r.TARGET_AGE + 1) for i in range(150)}}
        self.assertEqual(count(r.select(ready, AT, WIDE, {}, 0)[0]), 150)


class TestQuota(unittest.TestCase):
    # Ceilings as the engine gives them: cumulative in rollout order, shared by everything reserved in the last 24 hours.
    CAPS = {'A': 571, 'B': 1216, 'C': 1860}

    def setUp(self):
        # These tests are about the engine's 24 h quota: the nightly renewal limit is set out of the way.
        saved = r.NIGHT_MAX; r.NIGHT_MAX = 10 ** 6; self.addCleanup(setattr, r, 'NIGHT_MAX', saved)

    def ready(self, **sizes):
        # Every site is at the target age, so all of them are wanted tonight and only the quota decides.
        return {s: {'%s%04d.example' % (s.lower(), i): ago(r.TARGET_AGE, i + 5000 * 'ABC'.index(s)) for i in range(n)} for s, n in sizes.items()}

    def test_first_industry_keeps_inside_its_own_ceiling_and_the_rest_goes_to_the_next(self):
        # 300 reservations of last night still count. A may reserve 571 - 20 - 300 - its 30 additions = 221; B takes the rest
        # of what fits in the night: 571 - 150 in total, additions included.
        chosen, want = r.select(self.ready(A=400, B=400), AT, self.CAPS, {'A': 30, 'B': 20}, 300)
        self.assertEqual(want, 800); self.assertEqual(len(chosen['A']), 221); self.assertEqual(count(chosen) + 50, 571 - r.ROOM)
        self.assertEqual(len(chosen['B']), 421 - 50 - 221)

    def test_every_ceiling_holds_with_everything_reserved_before_it(self):
        for recent in (0, 150, 420, 560, 1300):
            first = {'A': 10, 'B': 40, 'C': 25}
            chosen, _ = r.select(self.ready(A=500, B=500, C=500), AT, self.CAPS, first, recent)
            reserved = recent
            for sector, cap in self.CAPS.items():
                reserved += first[sector] + len(chosen[sector])
                if chosen[sector]: self.assertLessEqual(reserved, cap - r.MARGIN, (recent, sector))
            self.assertLessEqual(count(chosen) + 75, 571 - r.ROOM)

    def test_additions_come_first_and_a_full_night_renews_nothing(self):
        chosen, want = r.select(self.ready(A=100, B=100), AT, self.CAPS, {'A': 240, 'B': 200}, 0)
        self.assertEqual(count(chosen), 0)
        text = r.summary(self.ready(A=100, B=100), chosen, want, AT); self.assertIn('el cupo de 24 h del motor no alcanza para los 200', text); self.assertNotIn('AVISO', text)

    def test_renewals_have_their_own_nightly_limit_apart_from_the_additions(self):
        # 18 de diciembre de 2026: con 867 altas el tope de la noche (que las contaba) no dejaba renovar nada.
        r.NIGHT_MAX = 300
        ready = {'A': {'s%04d.example' % i: ago(21, i) for i in range(2000)}}
        chosen, want = r.select(ready, AT, WIDE, {'A': 900}, 0)
        self.assertEqual(count(chosen), r.NIGHT_MAX)
        self.assertIn('el tope de %d renovaciones por noche' % r.NIGHT_MAX, r.summary(ready, chosen, want, AT))
        inconclusive = set(list(ready['A'])[:r.PRIORITY_MAX])
        chosen, _ = r.select(ready, AT, WIDE, {'A': 900}, 0, inconclusive)
        self.assertEqual(count(chosen), r.NIGHT_MAX)
        self.assertTrue(inconclusive <= set(chosen['A']))

    def test_a_forced_run_renews_the_oldest_up_to_the_limit_not_only_the_even_pace(self):
        ready = {'A': {'s%04d.example' % i: ago(10, i) for i in range(2000)}}
        saved = r.NIGHT_MAX, r.EAGER; self.addCleanup(lambda: (setattr(r, 'NIGHT_MAX', saved[0]), setattr(r, 'EAGER', saved[1])))
        r.NIGHT_MAX, r.EAGER = 1500, False
        self.assertLess(count(r.select(ready, AT, WIDE, {}, 0)[0]), 1500)
        r.EAGER = True
        chosen, _ = r.select(ready, AT, WIDE, {'A': 900}, 0)
        self.assertEqual(count(chosen), 1500)
        self.assertEqual(sorted(chosen['A']), sorted(ready['A'])[:1500])

    def test_summary_warns_when_a_site_close_to_leaving_the_figures_is_left_out(self):
        ready = {'A': {'s%04d.example' % i: ago(26, i) for i in range(500)}}
        chosen, want = r.select(ready, AT, self.CAPS, {}, 0)
        self.assertEqual(count(chosen), 571 - r.ROOM)
        self.assertIn('AVISO: 79 sitios pasan de 25 días', r.summary(ready, chosen, want, AT))
        self.assertNotIn('AVISO', r.summary(ready, {'A': list(ready['A'])}, want, AT))


class TestPlanFiles(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        r.write(self.dir, AT, {'A': ['a1.example', 'a2.example'], 'B': []}, {'A': ['a3.example'], 'B': ['b1.example', 'b2.example']}, {'A': 4, 'B': 0})

    def run_main(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out): code = r.main(list(argv))
        return code, out.getvalue()

    def test_plan_names_who_waits_and_how_many_are_renewed(self):
        self.assertEqual((self.dir / 'A.txt').read_text(), 'a3.example\n'); self.assertEqual((self.dir / 'B.txt').read_text(), 'b1.example\nb2.example\n')
        self.assertEqual(r.planned(self.dir, 'A'), (2, r.MIN_AGE)); self.assertEqual(r.planned(self.dir, 'B')[0], 0)

    def test_no_plan_no_renewal(self):
        # Without a whole plan that names the industry the wrapper gets nothing, and the engine renews nothing.
        self.assertEqual(r.planned(self.dir, 'C')[0], 0); self.assertEqual(r.planned(self.dir / 'missing', 'A')[0], 0)
        (self.dir / 'A.txt').unlink(); self.assertEqual(r.planned(self.dir, 'A')[0], 0)
        (self.dir / 'plan.json').write_text('{'); self.assertEqual(r.planned(self.dir, 'B')[0], 0)

    def test_commands_for_the_wrapper(self):
        self.assertEqual(self.run_main('sector', str(self.dir), 'A'), (0, '%d\t%s\n' % (r.MIN_AGE, self.dir / 'A.txt')))
        self.assertEqual(self.run_main('sector', str(self.dir), 'B'), (0, '')); self.assertEqual(self.run_main('sector', str(self.dir / 'missing'), 'A'), (0, ''))
        result = self.dir / 'scope-result.json'
        for found, sector, code in ((2, 'A', 0), (1, 'A', 0), (3, 'A', 1), (0, 'B', 0), (1, 'B', 1), (1, 'C', 1)):
            result.write_text(json.dumps({'items': 9, 'renewals': found}))
            self.assertEqual(self.run_main('check', str(self.dir), sector, str(result))[0], code, (found, sector))
        result.write_text(json.dumps({'items': 9})); self.assertEqual(self.run_main('check', str(self.dir), 'B', str(result))[0], 0)   # a scope with no renewal at all
        result.write_text('no'); self.assertEqual(self.run_main('check', str(self.dir), 'A', str(result))[0], 1)


if __name__ == '__main__': unittest.main()
