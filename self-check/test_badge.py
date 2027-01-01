#!/usr/bin/env python3
"""Tests of the badge of a site: python3 -B -m unittest -q test_badge.py   (from this folder; no network beyond 127.0.0.1)

What they hold: a badge exists only for a site whose record was found when it was asked for; a site is measured
again only if the record is still there; what is kept is what the page says, and it is deleted when the record
goes; the picture carries no script, no style and no outside reference."""
import contextlib, http.client, io, json, pathlib, re, shutil, subprocess, sys, tempfile, threading, unittest
import xml.etree.ElementTree as ET

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import badge, check, service

KEY = '0123456789abcdef0123456789abcdef'
VALUE = check.record('mine.example.org', KEY)[1]
DAY = 86400
RESULT = {'pqc': {'observatory': 'pqc', 'key_exchange': {'result': 'hybrid', 'group': 'X25519MLKEM768'}},
          'other': {'observatory': 'pqc', 'key_exchange': {'result': 'other_mlkem', 'group': 'SecP256r1MLKEM768'}},
          'classical': {'observatory': 'no_pqc', 'key_exchange': {'result': 'classical', 'group': 'X25519'}},
          'old': {'observatory': 'no_pqc', 'key_exchange': {'result': 'no_tls13', 'group': None}},
          'unsettled': {'observatory': 'not_conclusive', 'key_exchange': {'result': 'inconclusive', 'group': None}},
          'bad_identity': {'observatory': 'not_conclusive', 'key_exchange': {'result': 'hybrid', 'group': 'X25519MLKEM768'}}}


class Clock:
    def __init__(self, at=1798686000.0): self.at = at          # 2026-12-31 03:00 UTC: midnight in Buenos Aires, when the daily look may run
    def __call__(self): return self.at
    def days(self, n): self.at += n * DAY


class States(unittest.TestCase):
    def test_a_badge_says_how_the_observatory_would_count_the_site(self):
        self.assertEqual(badge.state_of(RESULT['pqc']), ('pqc', 'X25519MLKEM768')); self.assertEqual(badge.state_of(RESULT['other']), ('pqc', 'SecP256r1MLKEM768'))
        self.assertEqual(badge.state_of(RESULT['classical']), ('classical', 'X25519')); self.assertEqual(badge.state_of(RESULT['old']), ('no_tls13', None))
        # An identity that does not validate, or no readable answer, settles nothing: no badge is made or changed from it.
        self.assertIsNone(badge.state_of(RESULT['unsettled'])); self.assertIsNone(badge.state_of(RESULT['bad_identity'])); self.assertIsNone(badge.state_of({}))
        # Every state but one comes from a result. 'pqc_other' is no longer made (since engine 0.9.22 any group with ML-KEM
        # is 'pqc'); it stays drawable for a badge registered before, until its next daily look.
        self.assertEqual({s[0] for s in (badge.state_of(r) for r in RESULT.values()) if s}, set(badge.STATES) - {'pqc_other'})

    def test_every_result_of_a_real_check_is_covered(self):
        # check.check answers one of three ways in `observatory`; each has its badge or, on purpose, none.
        source = (HERE / 'check.py').read_text()
        self.assertIn("'not_conclusive' if not first['valid'] or exchange['result'] == 'inconclusive'", source); self.assertIn("{'hybrid': 'pqc', 'other_mlkem': 'pqc'}.get(exchange['result'], 'no_pqc')", source)


class Kept(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup); self.folder = pathlib.Path(tmp.name); self.clock = Clock()
        self.register = badge.Register(self.folder, clock=self.clock)

    def test_what_is_kept_is_what_the_page_says_and_nothing_else(self):
        self.assertTrue(self.register.enter('mine.example.org', VALUE, 'pqc', 'X25519MLKEM768'))
        kept = json.loads((self.folder / 'badges.json').read_text())
        self.assertEqual(kept, {'mine.example.org': {'record': VALUE, 'state': 'pqc', 'group': 'X25519MLKEM768', 'measured': '2026-12-31', 'since': '2026-12-31', 'seen': '2026-12-31', 'absent': 0, 'tried': self.clock.at}})
        text = (self.folder / 'badges.json').read_text(); self.assertNotIn(KEY, text)                 # the record's value is public; the key it was made from is not kept
        self.assertEqual(sorted(p.name for p in self.folder.iterdir()), ['badges.json'])             # the file is replaced whole: nothing is left beside it
        self.assertEqual((self.folder / 'badges.json').stat().st_mode & 0o777, 0o640)

    def test_the_register_is_read_again_when_the_service_starts(self):
        self.register.enter('mine.example.org', VALUE, 'classical', 'X25519')
        again = badge.Register(self.folder, clock=self.clock); self.assertEqual(again.get('mine.example.org'), self.register.get('mine.example.org')); self.assertEqual(len(again), 1)
        self.assertIsNone(again.get('other.example.org'))

    def test_a_file_that_is_not_what_this_program_writes_is_not_used(self):
        good = {'record': VALUE, 'state': 'pqc', 'group': 'X25519MLKEM768', 'measured': '2026-12-31', 'since': '2026-12-30', 'seen': '2026-12-31', 'absent': 0, 'tried': 1.0}
        bad = {'UPPER.example.org': good, 'localhost': good, '127.0.0.1': good, 'a.example.org': {**good, 'record': 'qmonitor-check=short'}, 'b.example.org': {**good, 'state': 'verified'},
               'c.example.org': {**good, 'group': '<script>'}, 'd.example.org': {**good, 'measured': '31/12/2026'}, 'e.example.org': {**good, 'absent': 99}, 'f.example.org': {k: v for k, v in good.items() if k != 'seen'},
               'g.example.org': 'text', 'h.example.org': {**good, 'tried': 'yesterday'}, 'i.example.org': {**good, 'record': VALUE + '"><x'}}
        (self.folder / 'badges.json').write_text(json.dumps({**bad, 'mine.example.org': good}))
        self.assertEqual(list(badge.Register(self.folder).sites), ['mine.example.org'])
        for text in ('not json', '[1, 2]', '"x"', ''):
            (self.folder / 'badges.json').write_text(text); self.assertEqual(len(badge.Register(self.folder)), 0, text)
        self.assertEqual(len(badge.Register(self.folder / 'no-such-folder')), 0); self.assertEqual(len(badge.Register(None)), 0)

    def test_without_a_folder_nothing_is_written(self):
        memory = badge.Register(None, clock=self.clock); self.assertTrue(memory.enter('mine.example.org', VALUE, 'pqc', 'X25519MLKEM768')); self.assertEqual(memory.get('mine.example.org')['state'], 'pqc')
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_the_register_is_small_on_purpose(self):
        small = badge.Register(self.folder, cap=2, clock=self.clock)
        self.assertTrue(small.enter('a.example.org', VALUE, 'pqc', None)); self.assertTrue(small.enter('b.example.org', VALUE, 'pqc', None)); self.assertFalse(small.enter('c.example.org', VALUE, 'pqc', None))
        self.assertTrue(small.enter('a.example.org', VALUE, 'classical', 'X25519')); self.assertEqual(len(small), 2)          # a site that is in may ask again
        self.assertLessEqual(badge.MAX_BADGES, 500)

    def test_asking_again_keeps_the_day_the_badge_began(self):
        self.register.enter('mine.example.org', VALUE, 'classical', 'X25519'); self.clock.days(5)
        other = check.record('mine.example.org', 'f' * 32)[1]; self.register.enter('mine.example.org', other, 'pqc', 'X25519MLKEM768')
        e = self.register.get('mine.example.org'); self.assertEqual((e['since'], e['measured'], e['record'], e['state']), ('2026-12-31', '2027-01-05', other, 'pqc'))

    def test_three_days_without_the_record_and_everything_kept_is_deleted(self):
        self.assertEqual(badge.ABSENT_DAYS, 3)                                                # the "three days" of the page
        self.register.enter('mine.example.org', VALUE, 'pqc', 'X25519MLKEM768')
        self.assertFalse(self.register.missing('mine.example.org')); self.assertFalse(self.register.missing('mine.example.org')); self.assertEqual(self.register.get('mine.example.org')['absent'], 2)
        self.register.found('mine.example.org'); self.assertEqual(self.register.get('mine.example.org')['absent'], 0)      # the record came back: the count starts again
        for _ in range(2): self.assertFalse(self.register.missing('mine.example.org'))
        self.assertTrue(self.register.missing('mine.example.org')); self.assertIsNone(self.register.get('mine.example.org'))
        self.assertEqual(json.loads((self.folder / 'badges.json').read_text()), {}); self.assertNotIn('mine.example.org', (self.folder / 'badges.json').read_text())
        self.assertFalse(self.register.missing('mine.example.org')); self.register.found('mine.example.org'); self.assertEqual(len(self.register), 0)       # a site that left does not come back by itself

    def test_a_dns_that_cannot_be_read_concludes_nothing_for_thirty_days(self):
        self.register.enter('mine.example.org', VALUE, 'pqc', 'X25519MLKEM768')
        for _ in range(badge.FORGET_DAYS): self.clock.days(1); self.assertFalse(self.register.unread('mine.example.org'))
        self.assertEqual(self.register.get('mine.example.org')['absent'], 0); self.clock.days(1)
        self.assertTrue(self.register.unread('mine.example.org')); self.assertIsNone(self.register.get('mine.example.org'))

    def test_a_day_that_settles_nothing_keeps_the_last_result(self):
        self.register.enter('mine.example.org', VALUE, 'pqc', 'X25519MLKEM768'); self.clock.days(2); self.register.found('mine.example.org', None)
        e = self.register.get('mine.example.org'); self.assertEqual((e['state'], e['measured'], e['seen']), ('pqc', '2026-12-31', '2027-01-02'))
        self.clock.days(1); self.register.found('mine.example.org', ('classical', 'X25519'))
        e = self.register.get('mine.example.org'); self.assertEqual((e['state'], e['group'], e['measured']), ('classical', 'X25519', '2027-01-03'))      # a result that changes, changes the badge

    def test_a_full_disk_does_not_stop_the_service(self):
        gone = badge.Register(self.folder / 'missing' / 'deeper', clock=self.clock); noise = io.StringIO()
        with contextlib.redirect_stderr(noise): self.assertTrue(gone.enter('mine.example.org', VALUE, 'pqc', None))
        self.assertIn('could not be written', noise.getvalue()); self.assertNotIn('mine.example.org', noise.getvalue()); self.assertEqual(gone.get('mine.example.org')['state'], 'pqc')


class Daily(unittest.TestCase):
    def setUp(self):
        self.clock = Clock(); self.register = badge.Register(None, clock=self.clock); self.calls = []; self.there = True; self.result = RESULT['pqc']; self.slots = threading.BoundedSemaphore(2)
        self.pauses = []
        def look(domain, value):
            self.calls.append(('look', domain, value))
            if isinstance(self.there, Exception): raise self.there
            return self.there
        def measure(domain):
            self.calls.append(('measure', domain)); self.held = self.slots._value
            if isinstance(self.result, Exception): raise self.result
            return self.result
        self.daily = badge.Refresher(self.register, self.slots, look=look, measure=measure, sleep=self.pauses.append, pause=3)
        self.register.enter('mine.example.org', VALUE, 'classical', 'X25519')
        self.quiet = io.StringIO(); guard = contextlib.redirect_stderr(self.quiet); guard.__enter__(); self.addCleanup(guard.__exit__, None, None, None)

    def test_a_site_is_looked_at_once_a_day(self):
        self.assertEqual(self.daily.round(), {}); self.assertEqual(self.calls, [])            # asked for today: nothing to do yet
        self.clock.days(1); self.assertEqual(self.daily.round(), {'measured': 1})
        self.assertEqual(self.calls, [('look', 'mine.example.org', VALUE), ('measure', 'mine.example.org')]); self.assertEqual(self.register.get('mine.example.org')['state'], 'pqc')
        self.assertEqual(self.daily.round(), {}); self.assertEqual(len(self.calls), 2); self.assertEqual(self.pauses, [3])

    def test_the_daily_look_runs_at_night_only(self):
        # The operator's rule: nothing of the observatory is scheduled by day. 22:00 to 07:00, Buenos Aires.
        self.assertEqual((badge.NIGHT, badge.ZONE.utcoffset(None).total_seconds() / 3600), ((22, 7), -3.0))
        midnight = self.clock.at; hour = lambda h: Clock(midnight + h * 3600)
        self.assertEqual([badge.at_night(hour(h)) for h in (-2.01, -2, 0, 6.99, 7, 12, 21.99, 22)], [False, True, True, True, False, False, False, True])
        self.clock.at = midnight + 36 * 3600                                                   # noon of the next day: the site is due, and waits
        self.assertEqual(self.daily.round(), {}); self.assertEqual(self.calls, []); self.assertEqual(self.pauses, [])
        self.clock.at = midnight + 46 * 3600; self.assertEqual(self.daily.round(), {'measured': 1})          # 22:00: now
        # Once a night, whatever the hour of the night before: a look at 06:50 is followed by one the next night, not two nights later.
        # The wait between two looks is longer than a night (nine hours), so no site is looked at twice in one, and shorter than a day, so none skips a night.
        self.assertEqual(badge.EVERY, 20 * 3600); self.assertTrue(9 * 3600 < badge.EVERY < DAY)
        self.clock.at = midnight + 46 * 3600 + 8.8 * 3600; self.register.found('mine.example.org'); self.calls.clear()         # looked at again at 06:48
        self.clock.at = midnight + 70 * 3600; self.assertEqual(self.daily.round(), {}); self.assertEqual(self.calls, [])        # 22:00 that same day: too soon
        self.clock.at = midnight + 75 * 3600; self.assertEqual(self.daily.round(), {'measured': 1})                              # 03:00: later that same night, not a night later
        self.clock.at = midnight + 78 * 3600; self.assertEqual(self.daily.round(), {}); self.assertEqual(len(self.calls), 2)      # and not twice in one night

    def test_a_round_that_reaches_the_morning_stops_there(self):
        self.register.enter('second.example.org', VALUE, 'pqc', None); self.clock.days(1)
        def until_morning(seconds): self.pauses.append(seconds); self.clock.at += 8 * 3600        # the pause after the first site ends past 07:00
        self.daily.sleep = until_morning
        self.assertEqual(self.daily.round(), {'measured': 1}); self.assertEqual([c[1] for c in self.calls if c[0] == 'measure'], ['mine.example.org'])

    def test_without_the_record_the_site_is_not_contacted(self):
        self.there = False
        for day, outcome in ((1, 'missing'), (2, 'missing'), (3, 'left')):
            self.clock.days(1); self.assertEqual(self.daily.round(), {outcome: 1}, day)
        self.assertEqual([c[0] for c in self.calls], ['look'] * 3); self.assertEqual(len(self.register), 0)     # never measured; gone after three days
        self.clock.days(1); self.assertEqual(self.daily.round(), {}); self.assertEqual(len(self.calls), 3)      # and never looked at again

    def test_when_the_dns_cannot_be_read_the_site_is_not_contacted_either(self):
        for failure in (check.Refused('dns_unavailable'), OSError('no network'), ValueError('odd answer')):
            self.there = failure; self.clock.days(1); self.assertEqual(self.daily.round(), {'unread': 1})
        self.assertEqual([c[0] for c in self.calls], ['look'] * 3); e = self.register.get('mine.example.org'); self.assertEqual((e['state'], e['absent']), ('classical', 0))

    def test_a_site_that_does_not_answer_keeps_its_badge(self):
        for failure in (check.Refused('unreachable'), OSError('reset'), RuntimeError('anything')):
            self.result = failure; self.clock.days(1); self.assertEqual(self.daily.round(), {'unsettled': 1})
        self.result = RESULT['unsettled']; self.clock.days(1); self.assertEqual(self.daily.round(), {'unsettled': 1})
        e = self.register.get('mine.example.org'); self.assertEqual((e['state'], e['measured'], e['seen']), ('classical', '2026-12-31', '2027-01-04'))
        self.assertEqual(self.slots._value, 2)                                                 # the place is given back whatever happens

    def test_a_refresh_takes_one_of_the_two_places_of_the_service(self):
        self.clock.days(1); self.daily.round(); self.assertEqual(self.held, 1); self.assertEqual(self.slots._value, 2)

    def test_the_longest_wait_goes_first_and_there_is_a_pause_between_sites(self):
        self.clock.days(0.05); self.register.enter('second.example.org', VALUE, 'pqc', None); self.clock.days(0.05); self.register.enter('third.example.org', VALUE, 'pqc', None)
        self.clock.days(1); self.assertEqual(self.daily.round(), {'measured': 3})
        self.assertEqual([c[1] for c in self.calls if c[0] == 'measure'], ['mine.example.org', 'second.example.org', 'third.example.org']); self.assertEqual(self.pauses, [3, 3, 3])
        self.assertGreaterEqual(badge.PAUSE, 2)

    def test_the_output_of_the_service_counts_and_names_no_site(self):
        self.clock.days(1); self.daily.round(); self.assertRegex(self.quiet.getvalue(), r'badges: 1 measured\n$'); self.assertNotIn('example.org', self.quiet.getvalue())

    def test_the_record_is_compared_as_a_check_compares_it(self):
        asked = []
        def find(name): asked.append(name); return ['v=spf1 -all', '"%s"' % VALUE.upper()], 'authoritative'
        self.assertTrue(badge.present('mine.example.org', VALUE, find=find)); self.assertEqual(asked, ['_qmonitor-check.mine.example.org'])
        self.assertFalse(badge.present('mine.example.org', VALUE, find=lambda name: (['qmonitor-check=' + '0' * 40], 'resolver')))
        self.assertFalse(badge.present('mine.example.org', VALUE, find=lambda name: ([], 'authoritative')))


class Picture(unittest.TestCase):
    ENTRY = {'record': VALUE, 'state': 'pqc', 'group': 'X25519MLKEM768', 'measured': '2026-12-31', 'since': '2026-12-30', 'seen': '2026-12-31', 'absent': 0, 'tried': 0.0}

    def draw(self, domain='mine.example.org', today='2026-12-31', **changed):
        raw = badge.svg(domain, {**self.ENTRY, **changed}, today); return raw.decode(), ET.fromstring(raw)

    def test_it_names_the_site_the_result_and_the_day(self):
        text, root = self.draw(); ns = '{http://www.w3.org/2000/svg}'
        self.assertEqual([t.text for t in root.iter(ns + 'text')], ['mine.example.org', 'PQC key exchange', 'Q-MONITOR-314 · 2026-12-31'])
        label = root.get('aria-label'); self.assertEqual(root.find(ns + 'title').text, label); self.assertEqual(root.get('role'), 'img')
        for words in ('mine.example.org', 'post-quantum key exchange (X25519MLKEM768)', 'Last measured on 2026-12-31 (UTC)', 'Checked daily by Q-MONITOR-314', 'at the request of whoever controls the DNS of the site'): self.assertIn(words, label)
        self.assertNotIn('erified', text); self.assertNotIn('ertified', text)                  # it is the quick check, repeated: "checked", never "verified" or "certified"
        for state, said in (('pqc_other', 'PQC key exchange'), ('classical', 'classical key exchange'), ('no_tls13', 'no TLS 1.3')):
            self.assertEqual([t.text for t in self.draw(state=state, group=None)[1].iter(ns + 'text')][1], said)
        self.assertIn('not a post-quantum one', self.draw(state='classical', group='X25519')[1].get('aria-label'))

    def test_an_old_result_is_not_shown_as_today_s(self):
        ns = '{http://www.w3.org/2000/svg}'; self.assertEqual(badge.STALE_DAYS, 7)
        fresh = self.draw(today='2027-01-07')[1]; self.assertEqual([t.text for t in fresh.iter(ns + 'text')][1], 'PQC key exchange')
        text, old = self.draw(today='2027-01-08'); self.assertEqual([t.text for t in old.iter(ns + 'text')][1:], ['no recent measurement', 'Q-MONITOR-314 · 2026-12-31'])
        self.assertIn('no measurement settled anything since then', old.get('aria-label')); self.assertNotIn(badge.STATES['pqc'][1], text)       # and it loses the colour of the result

    def test_it_carries_no_script_no_style_and_no_outside_reference(self):
        for state in badge.STATES:
            text, root = self.draw(state=state, domain='a-very-long-name.of-a-site.example.org')
            for banned in ('<script', 'style', 'href', 'http://', 'https://', 'url(http', '<image', '<foreignObject', '<use', 'javascript', '<!', '&#'):
                self.assertNotIn(banned, text.replace('xmlns="http://www.w3.org/2000/svg"', ''), (state, banned))
            self.assertIsNone(re.search(r'\son[a-z]+\s*=', text), state)                         # no attribute that runs anything
            self.assertEqual({e.tag.split('}')[1] for e in root.iter()}, {'svg', 'title', 'clipPath', 'rect', 'g', 'text'})
            self.assertEqual(re.findall(r'url\(([^)]*)\)', text), ['#r'])
        self.assertTrue(badge.svg('mine.example.org', self.ENTRY, '2026-12-31').endswith(b'</svg>\n'))

    def test_the_texts_fit_and_can_be_read(self):
        ns = '{http://www.w3.org/2000/svg}'
        for domain in ('a.io', 'mine.example.org', 'a-very-long-name.of-a-site.with-many-labels.example.org'):
            text, root = self.draw(domain=domain); width = int(root.get('width')); rects = [r for r in root.iter(ns + 'rect') if (r.get('fill') or '').startswith('#')]
            self.assertEqual(sum(int(r.get('width')) for r in rects), width); self.assertEqual(root.get('viewBox'), f'0 0 {width} 20')
            for rect, words in zip(rects, root.iter(ns + 'text')):                              # each text is held to the room of its box, whatever the reader's font
                self.assertEqual(int(words.get('x')), int(rect.get('x')) + 7); self.assertEqual(int(words.get('textLength')), int(rect.get('width')) - 14); self.assertEqual(words.get('lengthAdjust'), 'spacingAndGlyphs')
        def contrast(colour):
            r, g, b = ((v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4) for v in (int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)))
            return 1.05 / (0.2126 * r + 0.7152 * g + 0.0722 * b + 0.05)
        for colour in {badge.DARK, badge.DARKER, badge.STALE[1], *(c for _, c, _ in badge.STATES.values())}: self.assertGreaterEqual(contrast(colour), 4.5, colour)       # white text on it

    def test_only_a_site_written_as_the_check_writes_it_has_an_address(self):
        self.assertEqual(badge.host_of('/check/badge/mine.example.org.svg'), 'mine.example.org')
        for path in ('/check/badge/Mine.Example.org.svg', '/check/badge/mine.example.org..svg', '/check/badge/mine.example.org', '/check/badge/.svg', '/check/badge/127.0.0.1.svg', '/check/badge/localhost.svg',
                     '/check/badge/../service.py.svg', '/check/badge/a/b.example.org.svg', '/check/badge/mine.example.org.svg/', '/check/badge/mine.example.org.png', '/badge/mine.example.org.svg',
                     '/check/badge/%6dine.example.org.svg', '/check/badge/mine.example.org.svg?x', '/check/badge/ mine.example.org.svg', '/check/badge/' + 'a' * 300 + '.example.org.svg'):
            self.assertIsNone(badge.host_of(path), path)


class Served(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup); self.folder = pathlib.Path(tmp.name); (self.folder / 'log').mkdir(); (self.folder / 'kept').mkdir()
        self.state = service.State(log=self.folder / 'log', kept=self.folder / 'kept'); self.calls = []; self.result = RESULT['pqc']
        self.state.verified = lambda domain, key: (self.calls.append(('verified', domain, key)), (domain == 'mine.example.org', 'authoritative'))[1]
        self.state.check = lambda domain: (self.calls.append(('check', domain)), {'domain': domain, **self.result})[1]
        old = service.STATE; service.STATE = self.state; self.addCleanup(setattr, service, 'STATE', old)
        self.server = service.ThreadingHTTPServer(('127.0.0.1', 0), service.Handler); self.server.daemon_threads = True; self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start(); self.addCleanup(self.server.server_close); self.addCleanup(self.server.shutdown)
        self.log = io.StringIO(); guard = contextlib.redirect_stderr(self.log); guard.__enter__(); self.addCleanup(guard.__exit__, None, None, None)

    def ask(self, method='POST', path='/check/api/run', body=None, headers=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=10); self.addCleanup(conn.close)
        conn.request(method, path, body=json.dumps(body).encode() if body is not None else None, headers={'Content-Type': 'application/json', **(headers or {})} if method == 'POST' else (headers or {}))
        answer = conn.getresponse(); text = answer.read()
        return answer.status, (json.loads(text) if answer.getheader('Content-Type') == 'application/json' and text else text), answer

    def test_no_site_has_a_badge_until_it_asks_for_one(self):
        self.assertEqual(self.ask('GET', '/check/badge/mine.example.org.svg')[:2], (404, {'error': 'not_found'}))
        self.assertEqual(self.ask(body={'domain': 'mine.example.org', 'key': KEY})[0], 200)       # a check alone makes none, and nothing is kept
        self.assertEqual(self.ask('GET', '/check/badge/mine.example.org.svg')[0], 404); self.assertEqual(list((self.folder / 'kept').iterdir()), []); self.assertEqual(len(self.state.badges), 0)

    def test_with_the_record_a_badge_is_made_and_served(self):
        status, body, _ = self.ask(body={'domain': 'Mine.Example.org.', 'key': KEY, 'badge': True}, headers={'Sec-Fetch-Site': 'same-origin', 'Origin': f'http://127.0.0.1:{self.port}'})
        self.assertEqual(status, 200); self.assertEqual(body['badge'], {'state': 'pqc', 'path': '/check/badge/mine.example.org.svg'}); self.assertEqual(body['dns'], 'authoritative')
        self.assertEqual(self.calls, [('verified', 'mine.example.org', KEY), ('check', 'mine.example.org')])              # the record first, then one measurement
        status, picture, answer = self.ask('GET', body['badge']['path'])
        self.assertEqual(status, 200); self.assertEqual(answer.getheader('Content-Type'), 'image/svg+xml'); self.assertIn(b'>mine.example.org</text>', picture); self.assertIn(b'>PQC key exchange</text>', picture)
        # Meant to be shown on other sites, and remembered for an hour; everything else as strict as the page.
        self.assertEqual(answer.getheader('Cross-Origin-Resource-Policy'), 'cross-origin'); self.assertEqual(answer.getheader('Cache-Control'), 'public, max-age=3600')
        self.assertEqual(answer.getheader('X-Content-Type-Options'), 'nosniff'); self.assertIn("default-src 'none'", answer.getheader('Content-Security-Policy'))
        self.assertEqual(self.ask('HEAD', body['badge']['path'])[:2], (200, b'')); self.assertEqual(self.ask('GET', '/check/badge/other.example.org.svg')[0], 404)
        self.assertIsNone(self.ask('GET', '/check/')[2].getheader('Cross-Origin-Resource-Policy')); self.assertEqual(self.ask('GET', '/check/')[2].getheader('Cache-Control'), 'no-store, no-transform')

    def test_without_the_record_no_badge_is_made_and_the_site_is_not_touched(self):
        status, body, _ = self.ask(body={'domain': 'other.example.org', 'key': KEY, 'badge': True})
        self.assertEqual(status, 403); self.assertEqual(body['error'], 'not_verified'); self.assertNotIn('badge', body); self.assertEqual(self.calls, [('verified', 'other.example.org', KEY)])
        self.assertEqual(self.ask('GET', '/check/badge/other.example.org.svg')[0], 404); self.assertEqual(len(self.state.badges), 0)

    def test_a_badge_is_asked_for_with_true_and_nothing_else(self):
        for odd in (False, 'true', 1, 'yes', None, [True], {'a': 1}):
            self.assertEqual(self.ask(body={'domain': 'mine.example.org', 'key': KEY, 'badge': odd})[0], 400, odd)
        self.assertEqual(self.ask(body={'domain': 'mine.example.org', 'key': KEY, 'badge': True, 'state': 'pqc'})[0], 400)       # the result is never taken from the request
        self.assertEqual(self.calls, []); self.assertEqual(len(self.state.badges), 0)

    def test_a_measurement_that_settles_nothing_makes_no_badge(self):
        self.result = RESULT['bad_identity']; status, body, _ = self.ask(body={'domain': 'mine.example.org', 'key': KEY, 'badge': True})
        self.assertEqual((status, body['badge']), (200, {'error': 'not_conclusive'})); self.assertEqual(self.ask('GET', '/check/badge/mine.example.org.svg')[0], 404)
        self.assertIn('\tmine.example.org\tchecked\n', next((self.folder / 'log').iterdir()).read_text())

    def test_a_full_register_says_so(self):
        self.state.badges.cap = 0; status, body, _ = self.ask(body={'domain': 'mine.example.org', 'key': KEY, 'badge': True})
        self.assertEqual((status, body['badge']), (200, {'error': 'full'})); self.assertEqual(body['key_exchange']['result'], 'hybrid')              # the check itself is answered all the same

    def test_asking_for_a_badge_counts_as_a_check_for_the_limits(self):
        for _ in range(service.MAX_DOMAIN): self.assertEqual(self.ask(body={'domain': 'mine.example.org', 'key': KEY, 'badge': True})[0], 200)
        self.assertEqual(self.ask(body={'domain': 'mine.example.org', 'key': KEY, 'badge': True})[:2], (429, {'error': 'rate_limited'})); self.assertEqual(len(self.state.badges), 1)

    def test_requests_from_another_site_cannot_make_a_badge(self):
        good = {'domain': 'mine.example.org', 'key': KEY, 'badge': True}
        self.assertEqual(self.ask(body=good, headers={'Sec-Fetch-Site': 'cross-site'})[0], 403); self.assertEqual(self.ask(body=good, headers={'Origin': 'https://elsewhere.example'})[0], 403)
        self.assertEqual(self.ask('POST', '/check/badge/mine.example.org.svg', body=good)[0], 404); self.assertEqual(self.calls, []); self.assertEqual(len(self.state.badges), 0)

    def test_what_is_written_where(self):
        self.ask(body={'domain': 'mine.example.org', 'key': KEY, 'badge': True}, headers={'X-Real-IP': '203.0.113.9'}); self.ask('GET', '/check/badge/mine.example.org.svg')
        noted = next((self.folder / 'log').iterdir()).read_text(); self.assertRegex(noted, r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\t203\.0\.113\.9\tmine\.example\.org\tbadge\n$')
        kept = (self.folder / 'kept' / 'badges.json').read_text()
        for text in (noted, kept, self.log.getvalue()): self.assertNotIn(KEY, text)             # the key is written nowhere
        self.assertNotIn('203.0.113.9', kept); self.assertNotIn('X25519', noted); self.assertNotIn('pqc', noted)      # the visitor is not in the register; the result is not in the record of requests
        self.assertNotIn('mine.example.org', self.log.getvalue()); self.assertIn('GET /check/badge/ 200', self.log.getvalue())          # the service's output names no site, not even in a badge's address

    def test_the_service_starts_the_daily_round_and_allows_its_own_pictures(self):
        source = (HERE / 'service.py').read_text()
        self.assertEqual(source.count('badge.Refresher(STATE.badges, STATE.slots).start()'), 1); self.assertIn("img-src 'self'", service.HEADERS['Content-Security-Policy'])
        self.assertEqual(service.HEADERS['Content-Security-Policy'].count("'self'"), 4); self.assertNotIn('unsafe', service.HEADERS['Content-Security-Policy'])
        self.assertEqual({k: v for k, v in service.BADGE_HEADERS.items() if service.HEADERS.get(k) != v}, {'Cache-Control': 'public, max-age=3600', 'Cross-Origin-Resource-Policy': 'cross-origin'})


class Told(unittest.TestCase):
    """The page says what a badge keeps, in the three languages, before the button that asks for one."""
    html = (HERE / 'page/index.html').read_text(); js = (HERE / 'page/app.js').read_text(); css = (HERE / 'page/style.css').read_text()

    def texts(self):
        node = shutil.which('node')
        if not node: self.skipTest('no node program')
        block = self.js[self.js.index('const T = {'):self.js.index('\n};', self.js.index('const T = {')) + 3]
        return json.loads(subprocess.run([node, '-e', block + 'process.stdout.write(JSON.stringify(T))'], capture_output=True, text=True, timeout=30, check=True).stdout)

    def test_the_page_tells_what_a_badge_keeps_and_until_when(self):
        T = self.texts()
        for key in ('embedKeeps', 'about9'):
            for lang, words in enumerate((('name of your site', 'latest result', 'once a day', 'TXT record', 'three days in a row'), ('nombre de su sitio', 'último resultado', 'una vez por día', 'registro TXT', 'tres días seguidos'),
                                          ('nome do seu site', 'último resultado', 'uma vez por dia', 'registro TXT', 'três dias seguidos'))):
                for w in words: self.assertIn(w, T[key][lang], (key, lang, w))
        self.assertEqual(badge.ABSENT_DAYS, 3); self.assertEqual((badge.EVERY, badge.NIGHT), (20 * 3600, (22, 7)))      # the "three days" and the "once a day" of those texts: one look each night
        self.assertIn('shown to anyone at the address of the badge', T['embedKeeps'][0]); self.assertIn('The key is never kept, and no badge enters any figure', T['about9'][0])
        self.assertIn('value of its TXT record', T['about9'][0]); self.assertIn('are deleted', T['embedKeeps'][0]); self.assertIn('deletes all of that', T['about9'][0])
        # What was promised before still stands, with its one exception said where it is promised.
        self.assertIn('it is not stored, not published and does not enter any figure. The one exception is a badge, if you ask for one.', T['quick'][0])
        self.assertIn('insignia', T['quick'][1]); self.assertIn('selo', T['quick'][2]); self.assertIn('or ask for a badge', T['about1'][0]); self.assertIn('unless you asked for a badge', T['about6'][0])
        self.assertIn('neither the key nor what your site negotiates', T['about4'][0])              # the record of requests is as it was

    def test_the_explanation_comes_before_the_button_and_the_button_is_the_only_way(self):
        block = self.html.split('<div id="embed" hidden>')[1].split('<p class="actions">')[0]
        self.assertLess(block.index('data-t="embedKeeps"'), block.index('id="embedAsk"')); self.assertEqual(self.html.count('id="embedAsk"'), 1); self.assertEqual(self.html.count('data-t="about9"'), 1)
        self.assertEqual(self.js.count('badge: true'), 1); self.assertEqual(self.js.count('run(true)'), 1); self.assertIn("$('embedAsk').addEventListener('click', () => run(true));", self.js)
        self.assertIn("const embed = forBadge === true;", self.js)                              # a click on «Check now» passes its event, which is not true
        self.assertIn("can = Boolean(r) && !state.example && ['pqc', 'no_pqc'].includes(r.observatory)", self.js)          # never offered for an example or for a result that settles nothing
        self.assertIn('#embed,', self.css.split('@media print{')[1])                             # a printed result does not carry the offer

    def test_the_snippets_point_at_this_service_and_at_nothing_else(self):
        self.assertIn("const src = new URL(em.path, location.href).href, home = new URL('./', location.href).href", self.js)
        self.assertIn("$('embedMd').textContent = `[![${alt}](${src})](${home})`", self.js); self.assertIn('$(\'embedHtml\').textContent = `<a href="${home}"><img src="${src}" alt="${alt}" height="20"></a>`', self.js)
        self.assertIn('checked daily by Q-MONITOR-314', self.js); self.assertNotIn('erified by', self.js)

    def test_what_goes_to_the_machine_that_serves_it(self):
        deploy = (HERE / 'deploy.sh')
        if not deploy.is_file(): self.skipTest('a copy of the code without the installation')
        text = deploy.read_text(); unit = (HERE / 'deploy/qmonitor-check.service').read_text()
        self.assertIn('FILES=(check.py service.py badge.py page/index.html page/style.css page/app.js)', text); self.assertIn('-m unittest -q test_check.py test_badge.py', text)
        self.assertIn('Environment=QMONITOR_CHECK_STATE=/var/lib/qmonitor-check\n', unit); self.assertIn('StateDirectory=qmonitor-check\n', unit); self.assertIn('StateDirectoryMode=0750\n', unit)
        self.assertIn('ProtectSystem=strict', unit); self.assertIn('DynamicUser=yes', unit)                         # it writes its record and its register, and nothing else


if __name__ == '__main__': unittest.main()
