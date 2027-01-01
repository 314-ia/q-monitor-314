# Check your own site

The self-check of Q-MONITOR-314, live at <https://qmonitor.i-314.com/check/>: whoever controls the DNS of a public
website can see what that site negotiates today.

- **Key exchange:** whether the site accepts X25519MLKEM768 (ML-KEM-768 combined with X25519) when it is offered.
- **Identity:** the key of its certificate, and where NIST's transition timelines put it.
- **Protocol and certificate:** the TLS version, and whether the certificate validates.
- **Next to it:** the figures the observatory publishes, for the country and industry the visitor picks.

It is a quick check, from one place and at one moment. It is not the measurement behind the published figures
([`reproduce/`](../reproduce/), [`qmonitor/`](../qmonitor/)): what a site negotiates is shown to whoever asked, is not
stored and enters no figure.

## Who may ask

Only a site whose DNS the visitor controls is ever contacted.

1. The visitor types the host. Their browser picks a random key (32 hex digits) that lives only in the address of the
   page, after the `#`, which a browser never sends.
2. The page shows a TXT record: name `_qmonitor-check.<host>`, value `qmonitor-check=` followed by the first 40 hex
   digits of `sha256("qmonitor-check:v1:<host>:<key>")`. Publishing it does not reveal the key.
3. On «Check now» the page sends host and key. The service computes the record again and looks for it, first at the
   name servers of the zone (a record just added is seen at once), then through a resolver. Without the record the
   site is not contacted. With it, the check runs and the result goes back to that visitor.

The service keeps no keys and no sessions: every request carries what is needed to verify it.

## How the key exchange is read

[`check.py`](check.py) builds a TLS 1.3 ClientHello by hand, with the Python standard library only. It offers what the
observatory's collector offers since engine 0.9.22 (2 January 2027): the six groups with ML-KEM, hybrid and pure, then
the classical ones, in the same order, with a key share for X25519MLKEM768 and one for X25519. It reads the server's
first message: a ServerHello with one of those two groups, or a HelloRetryRequest that names the group the server
wants instead. The connection is dropped there, so nothing is completed or decrypted. The first share has the form of
an ML-KEM-768 encapsulation key (FIPS 203), because a server checks it before it answers, but no key pair stands
behind either share.

Any group with ML-KEM counts as post-quantum, as in the nightly measurement. A site that does not negotiate TLS 1.3
gets no such greeting: it is reported as having no TLS 1.3, which the observatory counts as classical. A test compares
the groups and the key shares of this greeting with those of the engine.

This is why the service runs where OpenSSL 3.5 is not installed, which the observatory's own collector needs. The
certificate comes from an ordinary handshake with the system's TLS library; its key and expiry are read from the DER
bytes.

One check is: DNS questions about the host, then two connections to port 443 of one public address of the site, three
if its certificate does not validate. No web request is sent.

## A certificate of an internal system

A system that cannot be reached from the Internet cannot be checked as above. For it the page reads a certificate that
the visitor pastes or picks as a file: the names it covers, its key with the same NIST dates, and its validity.

- **It stays in the browser.** The reading is done by the page itself ([`page/app.js`](page/app.js), between the
  `certificate` marks) with functions that touch neither the page nor the network. The certificate is not sent to the
  service, so nothing about it is recorded.
- **No proof of control is asked.** A certificate is a public document, nothing is contacted and nothing leaves the
  browser. The DNS proof exists because, in the check of a site, it is the service that connects to it.
- **It says what it is.** The result is labelled as what the pasted certificate declares: the page does not verify who
  issued it or which system uses it, and it is not the measurement behind the published figures.
- **A private key pasted by mistake** is recognized before anything else: the page refuses it and empties the field.
- **The same reading as [`check.py`](check.py)** makes of the certificate a site presents. The tests compare both on
  the same certificates, feed the reader damaged ones, and have a browser paste a certificate while a local server
  notes every request it receives.

## Next steps, examples, printing and the margin calculator

All of this is done by the page in the browser, with no request to the service.

- **Next step.** A finding that asks for something says what to do about it; a finding that asks for nothing carries
  none. The advice follows the NIST dates the page already shows and names no supplier.
- **Examples.** "See an example" shows a sample result for a site and for a certificate, labelled as an example. No
  site is contacted.
- **Print or save as PDF.** Only the result whose button was pressed goes to paper, dark on white. Browsers print the
  address of the page, and that address carries the key of a check: the page takes it off before printing and puts it
  back afterwards. A result fits one sheet, upright or sideways, on letter or A4 paper: smaller type than on screen,
  two cards abreast, and no block cut in two by the end of the page. A test prints the longest result and counts the
  sheets.
- **Margin calculator.** Two numbers of the visitor's own (the years a migration would take and the years the
  information must stay secret) against an official date. It is Mosca's inequality, X + Y > Z, with an official
  deadline in the place of Z: the page gives no estimate of when a quantum computer able to break today's public-key
  cryptography will exist. The dates are the ones the dashboard publishes with their sources; a year published
  without a day is counted from its first day. The arithmetic is in [`page/app.js`](page/app.js), between the
  `margin` marks, and the tests check that it touches neither the page nor the network.

## A badge for a site

A badge is a small picture that names one site, says how the observatory would count its key exchange and gives the
day it was last measured. It is the one result of a single site that is ever shown to the public, and it exists only
because whoever controls the DNS of that site asked for it ([`badge.py`](badge.py)).

- **Asking.** After a check that settled something, the page offers "Get the badge". The request is the request of a
  check with `"badge": true`: the TXT record is looked for again, the site is measured again, and only then the site
  enters the register. Nothing else creates a badge; a result is never taken from the request.
- **What is kept, and until when.** The name of the site, the value of its TXT record (public: it is in the DNS; the
  key is never kept), the latest result and four dates. Nothing about the visitor. All of it for as long as the badge
  exists, and no longer.
- **Every day** the record is looked for again, and the site is measured again only if it is there. "Without the
  record the site is not contacted" holds for every refresh. The observatory's deployment does this at night only
  (`NIGHT` in `badge.py`): by day the service does only what a visitor asks of it.
- **Withdrawing.** Delete the TXT record. After three daily looks in a row that do not find it, the site leaves the
  register and the address of the badge answers 404. A site whose DNS could not be read for 30 days leaves too.
- **What it says.** `PQC key exchange`, `classical key exchange` or `no TLS 1.3`, with the day of the last measurement
  that settled something. After 7 days without one it says `no recent measurement`. It says "checked", never
  "verified": it is this quick check repeated daily, not the verified measurement behind the figures, and no badge
  enters any figure.
- **The picture** is served at `/check/badge/<site>.svg` to any site that embeds it. It carries no script, no style
  and no outside reference.

## Safeguards

| Risk | How it is avoided |
|---|---|
| Measuring somebody else's site | No connection to a site without the TXT record of the request's key |
| Reaching internal networks through the service | Public addresses only, for the site and for its name servers; the address is resolved once and that one is used; port 443 only |
| Load | Per hour: 20 requests per visitor, 12 per site, 120 in all; never more than two checks at once. The web server in front adds its own limit |
| Another website using it from a visitor's browser | JSON requests from the page's own origin only |
| The site ending up in the web server's access log | It travels in the body of a POST, never in an address |

## What is recorded

When `QMONITOR_CHECK_LOG` names a folder, the service writes one line per request: time (UTC), the visitor's address,
the host and what happened (`checked`, `badge`, `no-record`, `failed:<why>`, `limited`, `busy`). It never writes the key or
what the site negotiates. Files are one per day and are deleted after 365 days. Without that variable nothing is
written.

The observatory's deployment keeps this record, uses it for security and against abuse, and says so on the page and in
the privacy note of the dashboard. If you run your own copy, make your page say what yours keeps.

When `QMONITOR_CHECK_STATE` names a folder, the register of badges is kept there in one file, `badges.json`; without
that variable it lives in memory and is gone when the service stops.

## Run it

```bash
# The page and its one request, on this machine only: http://127.0.0.1:55558/check/
QMONITOR_CHECK_AGGREGATES=reproduce/published/qmonitor-tls-aggregates.json python3 self-check/service.py

# Without a page: the check of a host whose DNS carries the record of that key
python3 self-check/check.py www.example.org 0123456789abcdef0123456789abcdef
```

Python 3.11 or newer; nothing to install. In production the service listens on the loopback interface behind a web
server that passes the visitor's address in `X-Real-IP`, and runs as an unprivileged, sandboxed system service.

## Tests

```bash
cd self-check && python3 -B -m unittest -q test_check.py test_badge.py
```

They do not leave the machine: the DNS server and the TLS servers of the tests are started on 127.0.0.1. The parts that
need `openssl s_server` with the ML-KEM groups (OpenSSL 3.5), `node` or a headless browser are skipped where those are
missing.

| File | |
|---|---|
| [`check.py`](check.py) | The check: DNS, the hand-built greeting, the certificate |
| [`service.py`](service.py) | The page's one request, the limits and the record of requests |
| [`badge.py`](badge.py) | The badge of a site: the register, the daily look and the picture |
| [`page/`](page/) | The page, in English, Spanish and Portuguese: the reader of a pasted certificate, the examples and the margin calculator |
| [`test_check.py`](test_check.py), [`test_badge.py`](test_badge.py) | The tests |
