#!/usr/bin/env python3
"""Q-MONITOR-314 · self-check: the badge of a site. Standard library only, Python 3.11 or newer.

A badge is a small picture that says how one site's key exchange would be counted by the observatory and on which
day that was last seen. It is the one place where the result of a single site is shown to the public, and it exists
only because whoever controls the DNS of that site asked for it, with the TXT record that allows a check.

  - Asking. The request of a check may carry `"badge": true`. When the record was found and the measurement settled
    something, the site enters the register below. Nothing else creates a badge.
  - What is kept, and for how long: the name of the site, the value of its TXT record (it is public: it is in the
    DNS; the key it was made from is never kept), the latest result and four dates. All of it for as long as the
    badge exists, and no longer. The visitor's address is not kept here: the record of requests notes it once, as
    for any check (service.py, Journal).
  - Every day the record is looked for again, and the site is measured again only if it is there. The rule of a
    check, "without the record the site is not contacted", holds for every refresh.
  - That daily look happens at night only: between 22:00 and 07:00 in Buenos Aires (the operator's rule: nothing of
    the observatory is scheduled by day). By day the service does only what a visitor asks of it.
  - Withdrawing. Whoever controls the DNS deletes the record. After ABSENT_DAYS daily looks in a row that do not find
    it, the site leaves the register and the badge's address answers 404. A site whose DNS could not be read for
    FORGET_DAYS days leaves too.
  - A day's measurement that settles nothing changes nothing: the badge keeps the last result and its date, and says
    "no recent measurement" once that date is more than STALE_DAYS days old.

The badge says "checked", not "verified": it is the quick check of check.py, from one place, repeated daily. It is
not the verified measurement behind the observatory's figures, and no badge enters any figure.
"""
import datetime, json, os, re, sys, threading, time
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

import check

MAX_BADGES = 500                                          # the register is small on purpose: a day's refresh must not be noticed
ABSENT_DAYS, FORGET_DAYS, STALE_DAYS = 3, 30, 7
EVERY, PAUSE, WAKE = 20 * 3600, 3, 900                    # a site is looked at once a night (see NIGHT); seconds between two sites; between two rounds
NIGHT, ZONE = (22, 7), datetime.timezone(datetime.timedelta(hours=-3))      # the daily look runs from 22:00 to 07:00, Buenos Aires (no summer time there)
PATH, SUFFIX = '/check/badge/', '.svg'
VALUE = re.compile(re.escape(check.PREFIX) + r'[0-9a-f]{40}')
DAY = re.compile(r'\d{4}-\d{2}-\d{2}')
# state: (what the badge says, its colour, the sentence for whoever cannot see the picture). White text on each
# colour has a contrast of at least 4.5:1 (the test computes it).
STATES = {
    'pqc': ('PQC key exchange', '#1d5fa8', 'it negotiates a post-quantum key exchange ({group})'),
    # A badge made before 2 January 2027 for a site that prefers another ML-KEM group: its next daily look makes it 'pqc'.
    'pqc_other': ('PQC key exchange', '#1d5fa8', 'it asks for a post-quantum key exchange with another group ({group})'),
    'classical': ('classical key exchange', '#5b6472', 'it negotiates a classical key exchange ({group}), not a post-quantum one'),
    'no_tls13': ('no TLS 1.3', '#5b6472', 'it does not speak TLS 1.3, so it has no post-quantum key exchange'),
}
STALE = ('no recent measurement', '#5b6472')
NAME, DARK, DARKER = 'Q-MONITOR-314', '#374151', '#1f2937'


def state_of(result):
    """(state, group) of a badge for the result of a check: how the observatory would count the site. None when the
    check settles nothing (an identity that does not validate, or no readable answer)."""
    counted, exchange = result.get('observatory'), result.get('key_exchange') or {}
    group = exchange.get('group') if isinstance(exchange.get('group'), str) else None
    if counted == 'pqc': return 'pqc', group
    if counted == 'no_pqc': return ('no_tls13', None) if exchange.get('result') == 'no_tls13' else ('classical', group)
    return None


def at_night(clock=time.time):
    """Whether it is the time of day when the daily look may run."""
    hour = datetime.datetime.fromtimestamp(clock(), ZONE).hour
    return hour >= NIGHT[0] or hour < NIGHT[1]


def present(domain, value, find=check.find_txt):
    """Whether the DNS of `domain` still carries the record the badge was asked with. Compared as check.verified does."""
    values, _ = find(f'{check.LABEL}.{domain}')
    return any(v.strip().strip('"').lower() == value for v in values)


def _day(text):
    return datetime.date.fromisoformat(text) if isinstance(text, str) and DAY.fullmatch(text) else None


def _sound(domain, e):
    """An entry read from the file is used only if every part of it is what this program writes."""
    try:
        return (isinstance(e, dict) and check.hostname(domain) == domain and VALUE.fullmatch(e['record']) and e['state'] in STATES
                and (e['group'] is None or (isinstance(e['group'], str) and re.fullmatch(r'[A-Za-z0-9_-]{1,40}', e['group'])))
                and all(_day(e[k]) for k in ('since', 'measured', 'seen')) and isinstance(e['absent'], int) and 0 <= e['absent'] <= ABSENT_DAYS
                and isinstance(e['tried'], (int, float)))
    except (KeyError, TypeError, ValueError, check.Refused):
        return False


class Register:
    """The sites that have a badge. Kept in memory and, when a folder is given, in one file that is replaced whole.

    One entry: record (the value of the TXT record), state and group (the latest result that settled something),
    measured (its day), since (the day the badge was asked for), seen (the last day the record was found), absent
    (daily looks in a row that did not find it), tried (when it was last looked at, seconds)."""
    def __init__(self, folder=None, cap=MAX_BADGES, clock=time.time):
        self.file, self.cap, self.clock = (Path(folder) / 'badges.json' if folder else None), cap, clock
        self.lock, self.sites = threading.Lock(), {}
        if self.file:
            try: read = json.loads(self.file.read_text())
            except (OSError, ValueError): read = {}
            if isinstance(read, dict): self.sites = {d: e for d, e in list(read.items())[:cap] if isinstance(d, str) and _sound(d, e)}

    def today(self): return datetime.datetime.fromtimestamp(self.clock(), datetime.timezone.utc).date().isoformat()

    def _save(self):
        if not self.file: return
        try:
            tmp = self.file.with_suffix('.tmp')
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
            try: os.write(fd, (json.dumps(self.sites, indent=0, sort_keys=True) + '\n').encode())
            finally: os.close(fd)
            os.replace(tmp, self.file)
        except OSError as e:                              # a full disk does not stop the service; the operator sees why in its output
            sys.stderr.write('%s the register of badges could not be written: %s\n' % (time.strftime('%Y-%m-%dT%H:%M:%S'), type(e).__name__))

    def get(self, domain):
        with self.lock:
            e = self.sites.get(domain); return dict(e) if e else None

    def enter(self, domain, value, state, group):
        """A site that has just shown its record and been measured. False when the register is full."""
        with self.lock:
            if domain not in self.sites and len(self.sites) >= self.cap: return False
            day = self.today(); before = self.sites.get(domain)
            self.sites[domain] = {'record': value, 'state': state, 'group': group, 'measured': day, 'since': before['since'] if before else day,
                                  'seen': day, 'absent': 0, 'tried': self.clock()}
            self._save(); return True

    def due(self):
        """The sites not looked at since last night, the longest wait first."""
        with self.lock:
            now = self.clock(); return sorted((d for d, e in self.sites.items() if now - e['tried'] >= EVERY), key=lambda d: self.sites[d]['tried'])

    def found(self, domain, settled=None):
        """The record is there. `settled` is (state, group) when the day's measurement settled something."""
        with self.lock:
            e = self.sites.get(domain)
            if not e: return
            day = self.today(); e.update(seen=day, absent=0, tried=self.clock())
            if settled: e.update(state=settled[0], group=settled[1], measured=day)
            self._save()

    def missing(self, domain):
        """The record is not there. After ABSENT_DAYS daily looks in a row the site leaves. True when it left."""
        with self.lock:
            e = self.sites.get(domain)
            if not e: return False
            e.update(absent=e['absent'] + 1, tried=self.clock()); left = e['absent'] >= ABSENT_DAYS
            if left: del self.sites[domain]
            self._save(); return left

    def unread(self, domain):
        """The DNS could not be read: nothing is concluded, unless that has lasted FORGET_DAYS days. True when the site left."""
        with self.lock:
            e = self.sites.get(domain)
            if not e: return False
            e['tried'] = self.clock(); left = (datetime.date.fromisoformat(self.today()) - datetime.date.fromisoformat(e['seen'])).days > FORGET_DAYS
            if left: del self.sites[domain]
            self._save(); return left

    def __len__(self):
        with self.lock: return len(self.sites)


class Refresher(threading.Thread):
    """Once a day, at night, for each site of the register: look for its record and, only if it is there, measure
    the site. One site at a time, taking one of the service's two places, with a pause between sites."""
    def __init__(self, register, slots, look=present, measure=check.check, sleep=time.sleep, pause=PAUSE, wake=WAKE):
        super().__init__(daemon=True, name='badges')
        self.register, self.slots, self.look, self.measure, self.sleep, self.pause, self.wake = register, slots, look, measure, sleep, pause, wake

    def refresh(self, domain):
        entry = self.register.get(domain)
        if not entry: return 'gone'
        try: there = self.look(domain, entry['record'])
        except Exception: return 'left' if self.register.unread(domain) else 'unread'       # the DNS did not answer: the site is not contacted
        if not there: return 'left' if self.register.missing(domain) else 'missing'            # no record: the site is not contacted
        with self.slots:
            try: settled = state_of(self.measure(domain))
            except Exception: settled = None                                                    # unreachable today: the badge keeps what it had
        self.register.found(domain, settled); return 'measured' if settled else 'unsettled'

    def round(self):
        seen = {}
        for domain in self.register.due():
            if not at_night(self.register.clock): break   # by day nothing is scheduled; what is left waits for the night
            outcome = self.refresh(domain); seen[outcome] = seen.get(outcome, 0) + 1; self.sleep(self.pause)
        if seen:                                          # counts only: no site is named in the service's output
            sys.stderr.write('%s badges: %s\n' % (time.strftime('%Y-%m-%dT%H:%M:%S'), ', '.join('%d %s' % (n, k) for k, n in sorted(seen.items()))))
        return seen

    def run(self):
        while True:
            try: self.round()
            except Exception as e: sys.stderr.write('%s badges: the round stopped: %s\n' % (time.strftime('%Y-%m-%dT%H:%M:%S'), type(e).__name__))
            self.sleep(self.wake)


# ---- The picture ----

WIDTHS = {**dict.fromkeys("ijl.,:;'|!", 3.6), **dict.fromkeys(' ftrI-()[]', 4.6), **dict.fromkeys('mwMW', 10.4), **dict.fromkeys('ABCDEFGHJKLNOPQRSTUVXYZ', 7.8),
          **dict.fromkeys('0123456789', 7.0)}


def _width(text): return round(sum(WIDTHS.get(c, 6.6) for c in text) + 0.5)


def host_of(path):
    """The site a badge's address names, or None: `/check/badge/<site>.svg`, the site written as check.hostname gives it."""
    if not (path.startswith(PATH) and path.endswith(SUFFIX)): return None
    text = path[len(PATH):-len(SUFFIX)]
    try: return text if check.hostname(text) == text else None
    except check.Refused: return None


def svg(domain, entry, today):
    """The badge of a site: its name, what was last seen, and who looked and when. No script, no style, no outside reference."""
    said, colour, sentence = STATES[entry['state']]
    old = (_day(today) - _day(entry['measured'])).days > STALE_DAYS
    if old: said, colour = STALE
    parts = [(domain, DARK), (said, colour), ('%s · %s' % (NAME, entry['measured']), DARKER)]
    label = '%s: %s. Last measured on %s (UTC). Checked daily by %s at the request of whoever controls the DNS of the site.' % (
        domain, ('no measurement settled anything since then; before that, ' if old else '') + sentence.format(group=entry['group'] or 'group not named'), entry['measured'], NAME)
    boxes, texts, x = [], [], 0
    for text, fill in parts:
        w = _width(text); box = w + 14
        boxes.append('<rect x="%d" width="%d" height="20" fill="%s"/>' % (x, box, fill))
        texts.append('<text x="%d" y="14" textLength="%d" lengthAdjust="spacingAndGlyphs">%s</text>' % (x + 7, w, escape(text)))
        x += box
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="20" viewBox="0 0 %d 20" role="img" aria-label=%s><title>%s</title>'
            '<clipPath id="r"><rect width="%d" height="20" rx="3"/></clipPath><g clip-path="url(#r)">%s</g>'
            '<rect x="0.5" y="0.5" width="%d" height="19" rx="3" fill="none" stroke="#ffffff" stroke-opacity="0.25"/>'      # an edge, so that it is seen on a dark page too
            '<g fill="#ffffff" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">%s</g></svg>\n'
            % (x, x, quoteattr(label), escape(label), x, ''.join(boxes), x - 1, ''.join(texts))).encode()
