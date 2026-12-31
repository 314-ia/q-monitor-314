#!/usr/bin/env python3
"""Q-MONITOR-314 · self-check service: the page and its one request. Standard library only.

It listens on this machine only; in production a web server stands in front of it. What it takes care of:

  - A check is made only after the TXT record of the request's key was found in the DNS of the host.
  - The host travels in the body of a POST, never in an address, so it does not reach the web server's access log.
  - What is kept (decided by the operator, 2026-12-31, and told on the page and in the site's privacy note): one
    line per request with the time, the visitor's address, the host and whether the check was made. It is used for
    security and against abuse, and deleted after 12 months. The key and the result of a check are never written.
    The limits below are counted in memory.
  - Limits per hour: MAX_CLIENT requests from one visitor, MAX_DOMAIN for one host, MAX_ALL in total, and never
    more than two checks at the same time. A shared machine must not notice this service.
  - Only the page itself may call it: requests that come from another site are refused.
  - A badge (badge.py) is the one result shown to the public, and only for a site whose DNS carried the record when
    it was asked for. A request may carry `"badge": true`; the picture is served at /check/badge/<site>.svg, to any
    site that embeds it. What is kept for a badge, and until when, is told in badge.py and on the page.

    python3 service.py [PORT]      default 55558
"""
import collections, datetime, ipaddress, json, os, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import badge, check

HERE = Path(__file__).resolve().parent
PAGE = {'/check/': ('index.html', 'text/html; charset=utf-8'), '/check/style.css': ('style.css', 'text/css; charset=utf-8'),
        '/check/app.js': ('app.js', 'text/javascript; charset=utf-8')}
# The published aggregates the page compares with. In production the site already serves this address; here it is read
# from the release on screen, so the page is the same in both places.
AGGREGATES = Path(os.environ.get('QMONITOR_CHECK_AGGREGATES') or HERE.parent / 'public-edition/releases/current/qmonitor-tls-aggregates.json')
MAX_BODY, MAX_CLIENT, MAX_DOMAIN, MAX_ALL = 512, 20, 12, 120
LOG_DIR = os.environ.get('QMONITOR_CHECK_LOG')            # where requests are noted. Not set (a trial on a workstation): nothing is written
STATE_DIR = os.environ.get('QMONITOR_CHECK_STATE')        # where the register of badges is kept. Not set: in memory only, gone when the service stops
KEEP_DAYS, MAX_LINES = 365, 100_000                       # a note is deleted after 12 months; a flood cannot fill the disk
HEADERS = {'Cache-Control': 'no-store, no-transform', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
           'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"}
# A badge is a picture meant to be shown on other sites: they may load it, and it may be remembered for an hour.
BADGE_HEADERS = {**HEADERS, 'Cache-Control': 'public, max-age=3600', 'Cross-Origin-Resource-Policy': 'cross-origin'}
KNOWN = {*PAGE, '/check', '/', '/qmonitor-tls-aggregates.json', '/check/api/run'}
STATUS = {'invalid_domain': 400, 'invalid_key': 400, 'no_address': 422, 'no_public_address': 422, 'unreachable': 502, 'dns_unavailable': 502}


class Limiter:
    """At most `limit` events per key in `window` seconds. Memory only; forgotten when the service stops."""
    def __init__(self, limit, window=3600, clock=time.monotonic):
        self.limit, self.window, self.clock = limit, window, clock
        self.events, self.lock = collections.defaultdict(collections.deque), threading.Lock()

    def allow(self, key):
        with self.lock:
            now = self.clock()
            if len(self.events) > 5000:                   # keys nobody asked about for an hour are dropped
                for k in [k for k, q in self.events.items() if not q or now - q[-1] > self.window]: del self.events[k]
            q = self.events[key]
            while q and now - q[0] > self.window: q.popleft()
            if len(q) >= self.limit: return False
            q.append(now); return True


class Journal:
    """The record of requests: one line each, `time <tab> visitor's address <tab> host <tab> what happened`, in one file
    per day (checks-YYYY-MM-DD.log, UTC). What happened is one of: checked (the record was there and the site was
    measured), badge (the same, and the site entered the register of badges), no-record (it was not: the site was
    not contacted), failed:<why>, limited, busy. Neither the key nor what was measured is ever written. Files older than `keep` days are deleted when a day begins."""
    def __init__(self, folder, keep=KEEP_DAYS, cap=MAX_LINES, clock=lambda: datetime.datetime.now(datetime.timezone.utc)):
        self.folder, self.keep, self.cap, self.clock = Path(folder) if folder else None, keep, cap, clock
        self.lock, self.day, self.lines = threading.Lock(), None, 0

    def begin(self, now, day):
        self.day = day
        try: self.lines = (self.folder / f'checks-{day}.log').read_bytes().count(b'\n')
        except OSError: self.lines = 0
        limit = (now - datetime.timedelta(days=self.keep)).strftime('%Y-%m-%d')
        for old in self.folder.glob('checks-????-??-??.log'):
            if old.name[7:17] < limit: old.unlink(missing_ok=True)

    def note(self, visitor, host, outcome):
        if not self.folder: return
        now = self.clock(); day = now.strftime('%Y-%m-%d')
        with self.lock:
            try:
                if day != self.day: self.begin(now, day)
                if self.lines >= self.cap: return
                self.lines += 1
                line = '\t'.join((now.strftime('%Y-%m-%dT%H:%M:%SZ'), visitor, host, outcome if self.lines < self.cap else 'log-full')) + '\n'
                fd = os.open(self.folder / f'checks-{day}.log', os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
                try: os.write(fd, line.encode('ascii', 'replace'))
                finally: os.close(fd)
            except OSError as e:                          # a full disk does not stop the checks; the operator sees why in the service's output
                sys.stderr.write('%s the record of requests could not be written: %s\n' % (time.strftime('%Y-%m-%dT%H:%M:%S'), type(e).__name__))


class State:
    """What a running service holds: its limits, its record and the functions that touch the network (replaced in tests)."""
    def __init__(self, log=LOG_DIR, kept=STATE_DIR):
        self.client, self.domain, self.everyone = Limiter(MAX_CLIENT), Limiter(MAX_DOMAIN), Limiter(MAX_ALL)
        self.journal, self.badges = Journal(log), badge.Register(kept)
        self.slots = threading.BoundedSemaphore(2)
        self.verified, self.check = check.verified, check.check


STATE = State()


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version, protocol_version = 'qmonitor-check', '', 'HTTP/1.1'
    timeout = 20                                          # a connection that sends nothing is dropped

    def log_message(self, fmt, *args):
        # Time, method, path (only one of the service's own) and status. The host being checked travels in the request
        # body and is never logged; an address somebody typed with a host in it is not logged either.
        path = urlsplit(getattr(self, 'path', None) or '').path
        path = path if path in KNOWN else badge.PATH if path.startswith(badge.PATH) else '-'       # a badge's address is logged without its site
        sys.stderr.write('%s %s %s %s\n' % (time.strftime('%Y-%m-%dT%H:%M:%S'), self.command or '-', path, args[1] if len(args) > 1 else '-'))

    def reply(self, status, body, kind='application/json', headers=HEADERS):
        raw = body if isinstance(body, bytes) else (json.dumps(body, separators=(',', ':')) + '\n').encode()
        self.send_response(status); self.send_header('Content-Type', kind); self.send_header('Content-Length', str(len(raw)))
        for k, v in headers.items(): self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD': self.wfile.write(raw)

    def do_HEAD(self): self.do_GET()

    def do_GET(self):
        path = urlsplit(self.path).path                   # the page takes its language from the query; nothing else is read from it
        try:
            if path in PAGE:
                name, kind = PAGE[path]; return self.reply(200, (HERE / 'page' / name).read_bytes(), kind)
            if path == '/qmonitor-tls-aggregates.json': return self.reply(200, AGGREGATES.read_bytes())
        except OSError: return self.reply(503, {'error': 'unavailable'})
        site = badge.host_of(path)                        # a badge exists only for a site that asked for it; any other name is 404
        entry = STATE.badges.get(site) if site else None
        if entry: return self.reply(200, badge.svg(site, entry, STATE.badges.today()), 'image/svg+xml', BADGE_HEADERS)
        if path in ('/check', '/'):
            self.send_response(302); self.send_header('Location', '/check/'); self.send_header('Content-Length', '0'); return self.end_headers()
        self.reply(404, {'error': 'not_found'})

    def same_site(self):
        site, origin = self.headers.get('Sec-Fetch-Site'), self.headers.get('Origin')
        if site is not None and site != 'same-origin': return False
        return origin is None or origin.split('://', 1)[-1] == self.headers.get('Host')

    def visitor(self):
        # Behind the web server every request comes from this machine; it passes the visitor's address in a header.
        # Only an address is taken from it: whatever else arrives there is not written anywhere.
        peer = self.client_address[0]
        if peer in ('127.0.0.1', '::1'):
            try: return str(ipaddress.ip_address((self.headers.get('X-Real-IP') or '').strip()))
            except ValueError: pass
        return peer

    def do_POST(self):
        self.close_connection = True
        if self.path != '/check/api/run': return self.reply(404, {'error': 'not_found'})
        if not self.same_site(): return self.reply(403, {'error': 'cross_site'})
        if not (self.headers.get('Content-Type') or '').lower().startswith('application/json'): return self.reply(415, {'error': 'json_only'})
        try: size = int(self.headers.get('Content-Length') or '')
        except ValueError: return self.reply(411, {'error': 'length_required'})
        if not 0 < size <= MAX_BODY: return self.reply(413, {'error': 'too_large'})
        try:
            asked = json.loads(self.rfile.read(size))
            if not isinstance(asked, dict) or set(asked) - {'badge'} != {'domain', 'key'} or asked.get('badge', True) is not True: raise ValueError
            domain = check.hostname(asked['domain']); name, value = check.record(domain, asked['key'])
        except check.Refused as e: return self.reply(STATUS[e.code], {'error': e.code})
        except (ValueError, UnicodeDecodeError): return self.reply(400, {'error': 'bad_request'})
        state, visitor = STATE, self.visitor()
        if not (state.client.allow(visitor) and state.everyone.allow('all') and state.domain.allow(domain)):
            state.journal.note(visitor, domain, 'limited'); return self.reply(429, {'error': 'rate_limited'})
        if not state.slots.acquire(blocking=False):
            state.journal.note(visitor, domain, 'busy'); return self.reply(503, {'error': 'busy'})
        try:                                              # the place is given back before the answer is written to a slow visitor
            allowed, source = state.verified(domain, asked['key'])
            if not allowed: outcome, answer = 'no-record', (403, {'error': 'not_verified', 'dns': source, 'record': {'name': name, 'value': value}})
            else:
                result = state.check(domain); answer = 200, {**result, 'dns': source}; outcome = 'checked'
                if asked.get('badge'):                    # asked for with the record in place and the site just measured: the only way in
                    settled = badge.state_of(result)
                    if not settled: answer[1]['badge'] = {'error': 'not_conclusive'}
                    elif not state.badges.enter(domain, value, *settled): answer[1]['badge'] = {'error': 'full'}
                    else: answer[1]['badge'] = {'state': settled[0], 'path': badge.PATH + domain + badge.SUFFIX}; outcome = 'badge'
        except check.Refused as e: outcome, answer = 'failed:' + e.code, (STATUS.get(e.code, 502), {'error': e.code})
        except Exception: outcome, answer = 'failed:internal', (500, {'error': 'internal'})          # never a traceback to the visitor
        finally: state.slots.release()
        state.journal.note(visitor, domain, outcome)
        self.reply(*answer)


def main(argv):
    port = int(argv[1]) if len(argv) > 1 else int(os.environ.get('QMONITOR_CHECK_PORT') or 55558)
    server = ThreadingHTTPServer(('127.0.0.1', port), Handler); server.daemon_threads = True
    print('Q-MONITOR-314 self-check: http://127.0.0.1:%d/check/' % port, file=sys.stderr)
    badge.Refresher(STATE.badges, STATE.slots).start()    # once a day: the record of each badge, and the site only if the record is there
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    return 0


if __name__ == '__main__': sys.exit(main(sys.argv))
