# Q-MONITOR-314 · Post-quantum adoption observatory

**English** · [Español](README.es.md)

[![license: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![OpenSSL](https://img.shields.io/badge/OpenSSL-3.5%2B-721412.svg)](https://www.openssl.org/)
[![TLS 1.3](https://img.shields.io/badge/TLS-1.3-0F62FE.svg)](https://www.rfc-editor.org/rfc/rfc8446)
[![ML-KEM](https://img.shields.io/badge/ML--KEM-NIST%20FIPS%20203-529a63.svg)](https://csrc.nist.gov/pubs/fips/203/final)
[![tests](https://img.shields.io/badge/tests-645%20passing-brightgreen.svg)](#run-the-tests)
[![reproducible](https://img.shields.io/badge/figures-reproducible-5c8ec9.svg)](REPRODUCE.txt)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25885826.svg)](https://doi.org/10.5281/zenodo.25885826)

**[Live dashboard](https://qmonitor.i-314.com)** · **[Check your own site](https://qmonitor.i-314.com/check/)** · **[Reproduce the figures](REPRODUCE.txt)** · **[Open data](reproduce/published/)** · **[Target list](reproduce/targets.csv)**

> The figures describe **public websites, not organizations**. Part of what is observed is switched on by the shared infrastructure that serves a site, not by the institution behind it. No result of any individual institution is published, here or on the dashboard, with one exception: a [badge](#check-your-own-site) shows the result of a single site because whoever controls its DNS asked for it. See [What can and cannot be claimed](#what-can-and-cannot-be-claimed).

Which post-quantum cryptography do the public websites of banks, fintechs, hospitals, governments, energy and telecom companies negotiate **today**? Q-MONITOR-314 asks each website directly: it opens one TLS connection, offers the post-quantum key exchanges with ML-KEM next to the classical ones, and writes down which one the server chooses.

This repository holds the measurement engine of the observatory and everything needed to **repeat the measurement and check the published figures yourself**.

**And your own site?** Whoever controls its DNS can [see what it negotiates today](https://qmonitor.i-314.com/check/). The result is shown only to whoever asked: it is not stored and enters no figure, unless they ask for a badge to show it. More in [Check your own site](#check-your-own-site).

## How the measurement works

<p align="center">
  <img src="assets/how-the-measurement-works.svg" width="100%" alt="Animation of the measurement. One TLS hello is sent to the public website of an institution, offering the post-quantum ML-KEM groups next to classical ones. The group the server chooses is the measurement. A group with ML-KEM counts as post-quantum key exchange. The address that answered tells shared infrastructure from an address that is not shared. Only aggregates are published.">
</p>

The animation is redrawn from the published figures every time they change; the cut-off date is in its top right corner. The same path, step by step:

```mermaid
sequenceDiagram
    autonumber
    participant L as Target list<br/>(reproduce/targets.csv)
    participant C as Collector<br/>(OpenSSL 3.5 client)
    participant W as Public website<br/>(port 443)
    participant K as Classifier
    participant A as Aggregator

    L->>C: one website at a time, 3 seconds apart
    C->>W: ClientHello, TLS 1.2 and 1.3<br/>offers the ML-KEM groups and classical groups
    W->>C: ServerHello with the group it chose,<br/>certificate and handshake signature
    Note over C,W: one session · no web request · no login · no retry
    C->>K: negotiated group, signature scheme,<br/>verified identity, address that answered
    Note over K: group with ML-KEM: post-quantum key exchange<br/>X25519, P-256, P-384, or TLS 1.2: classical<br/>not verified or not decoded: indeterminate
    K->>A: latest result of each website, last 30 days
    Note over A: shared infrastructure or non-shared address<br/>totals by country and industry<br/>small segments are withheld
    A->>A: published aggregates (JSON and CSV)
```

What sets the method apart: **it does not scan, it asks once**. A single handshake, the same first step any browser takes, is enough to know what the server negotiates. And the result is split by who most likely enabled it, because a provider that turns the hybrid group on for all its clients says little about each client.

## What the dashboard shows

<!-- figures:begin · rewritten from reproduce/published/qmonitor-tls-aggregates.json every time the dashboard is updated -->
Cut-off of 2027-01-02: 11,766 institutions, 11,612 websites, 69 countries, 8 industries. 9,246 websites have a conclusive measurement; the percentages are over those.

| What the website negotiated | Websites | Share |
|---|---|---|
| ✳️ Post-quantum key exchange on a **non-shared address**: possibly the institution's own deployment | 1,716 | **18.6%** |
| 🔷 Post-quantum key exchange on **shared infrastructure**: usually enabled by a provider for all its clients | 3,664 | **39.6%** |
| Classical key exchange only, or no TLS 1.3 | 3,866 | **41.8%** |
| Post-quantum authentication (ML-DSA signature in the handshake) | 0 | 0.0% |
<!-- figures:end -->

The dashboard is updated every night, and this table with it. The figures by country and industry are at [qmonitor.i-314.com](https://qmonitor.i-314.com) and in its open data files.

## Check your own site

At [qmonitor.i-314.com/check](https://qmonitor.i-314.com/check/), whoever controls the DNS of a website can see what that site negotiates today: whether its key exchange is post-quantum, which key proves its identity, and where that leaves it against the NIST transition dates. Control is shown with a DNS TXT record; without it the site is not contacted.

The same page also works without contacting anything: it reads a certificate pasted for an internal system, shows an example of a result, tells the next step for each finding, prints a result or saves it as PDF, and works out the margin of a migration against the official deadlines. All of that runs in the browser and sends nothing.

It is a quick check, separate from the measurement behind the figures above: what a site negotiates is shown to whoever asked, is not stored and enters no figure. The code, its safeguards and its tests are in [`self-check/`](self-check/).

Whoever made the check can also ask for a **badge**: a small picture that names the site, says what its key exchange is and gives the day it was last measured, to show on the site's own pages or repository. It is the one result of a single site that is shown to the public. For a badge the service keeps the name of the site, the value of its TXT record and its latest result, and measures the site again once a day while the record is in its DNS; after three days in a row without the record, all of that is deleted. A badge says "checked", not "verified", and enters no figure.

## What can and cannot be claimed

- **A website with PQC is not an organization that migrated.** The measurement sees the public front door. Internal systems, APIs, email, VPNs and stored data are not measured.
- **The non-shared share is a ceiling, not a count.** "Non-shared address" includes providers the catalog cannot detect, so it overstates the institutions' own deployments.
- **A website without PQC is not insecure for that reason.** Classical TLS 1.3 is the norm today. The question the hybrid group answers is about data recorded now and decrypted later.
- **Two key shares, one vantage point, one attempt.** Since 2 January 2027 (engine 0.9.22) one hello admits TLS 1.2 and 1.3 and names six ML-KEM groups, hybrid and pure, with key shares for X25519MLKEM768 and X25519. A server that holds pure ML-KEM at the same level as a classical group takes the classical share and reads as classical. A site that negotiates TLS 1.2 with a valid certificate counts as classical: before that date most of these sites were left without a result, so the share of websites with PQC goes down by about three points as they are measured again, without any site having changed. Since 3 January 2027 (engine 0.9.23) a domain whose own address never opens port 443 is looked for under `www.`, still in one session; it used to end without a result. Sites that block the client's network, time out or fail certificate validation are "no result", not "no PQC". A substantial part of the catalog has no conclusive measurement: the dashboard shows the coverage of every segment.
- **The catalog is a list, not a sample.** It is curated by country and industry and it grows every night. The figures describe the list; they do not estimate adoption across all organizations.
- **Aggregates only.** Segments with fewer than five conclusive websites are withheld; a country joins the published figures once 25 of its websites have a conclusive measurement, and an industry added later once 100 do (`minimum`, `country_minimum` and `sector_minimum` in the published JSON). Institutions whose segment has a uniform result are not even named.

## Reproduce the figures

The full guide is **[REPRODUCE.txt](REPRODUCE.txt)** ([REPRODUCIR.txt](REPRODUCIR.txt) in Spanish). In short:

```bash
git clone https://github.com/314-ia/q-monitor-314.git
cd q-monitor-314
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt

# 1. Is everything in place? OpenSSL 3.5+, CA store, target list
.venv/bin/python reproduce/reproduce.py check

# 2. Measure one country (or --industry BANKING, or no option: the whole list)
.venv/bin/python reproduce/reproduce.py measure --country AR

# 3. Compute the indicators with the code that builds the dashboard
.venv/bin/python reproduce/reproduce.py aggregate

# 4. Yours against the published figures
.venv/bin/python reproduce/reproduce.py compare
```

- Needs Linux, Python 3.11+ and **OpenSSL 3.5 or newer**. No account, no key.
- One country takes minutes. The whole list takes several hours, about six seconds per website: one at a time, three seconds apart, never twice.
- The target list and the copy of the published figures in this repository are refreshed every time the dashboard is. Run `git pull` before you measure.
- Expect close numbers, not identical ones: websites change, and the place you measure from matters. The guide explains each source of difference and how large it is.

Checked on 12 December 2026: running the last two steps on the observatory's own records for the listed websites, every country, industry and region came out exactly as published, except those that include websites absent from the target list. The guide explains which websites are absent and why.

## Contents

| | |
|---|---|
| [`reproduce/`](reproduce/) | `reproduce.py` (check, measure, aggregate, compare), the target list and a copy of the published aggregates |
| [`qmonitor/`](qmonitor/) | The engine. The collector is [`public_tls_pilot.py`](qmonitor/public_tls_pilot.py); the classifier, [`native_observation.py`](qmonitor/native_observation.py); the selection of the latest result per site, [`public_pilot_science.py`](qmonitor/public_pilot_science.py) |
| [`public-edition/`](public-edition/) | [`generate.py`](public-edition/generate.py): how the published indicators are computed (shared infrastructure, thresholds, what is withheld). `edge_networks.json`: the address ranges one edge-network operator publishes, used to recognize shared infrastructure; their `retrieved` date, repeated in the published JSON, is when those ranges were downloaded, not when the websites were measured |
| [`tests/`](tests/) | 645 tests of the engine, offline or against a loopback server |
| [`docs/`](docs/) | Design notes of each module, in the order they were written |
| [`catalog-growth/`](catalog-growth/) | How the catalog grows and how measurements are renewed inside a daily quota |
| [`scripts/`](scripts/) | The wrappers the observatory uses to run reviewed campaigns |
| [`self-check/`](self-check/) | The self-check of one's own site: the DNS proof, a TLS 1.3 greeting built by hand that reads the key exchange without OpenSSL 3.5, the service and its page, and the badge of a site |
| [`assets/`](assets/) | The animation above, in both languages, and the script that draws it from the published figures |

**Not in this repository:** the signing keys and the signed history of the observatory, any per-site result, the pages of the public dashboard (the self-check page is here) and the scripts that operate its servers.

### Run the tests

```bash
.venv/bin/python -m unittest discover -s tests
(cd self-check && python3 -B -m unittest -q test_check.py)      # the self-check: standard library only
```

## Responsible measurement

The collector opens one TLS session per website and sends nothing else. If you repeat the measurement, keep the pause and the single pass. Operators who want a site left out, or a result reviewed, can write to **contact@i-314.com** from an address of the institution; an excluded site is not contacted again and leaves the figures and the lists.

## How to cite

The method paper, version 1.1 of January 2027. It describes the method of engine 0.9.22 (commit `a450645`); the results it reports have cut-off 14 December 2026 (commit `d341dd3`). The PDF is also in [`research/`](research/). Every version: [doi:10.5281/zenodo.25216930](https://doi.org/10.5281/zenodo.25216930).

```bibtex
@techreport{brana2027qmonitor,
  author      = {Bra{\~n}a, Juan Pablo},
  title       = {{Q-MONITOR-314}: An Open, Reproducible Method for Measuring Post-Quantum Key Exchange on Institutional Websites, and the Effect of Shared Infrastructure},
  institution = {I-314, Research Division},
  type        = {Technical report},
  number      = {Version 1.1},
  year        = {2027},
  publisher   = {Zenodo},
  doi         = {10.5281/zenodo.25885826},
  url         = {https://doi.org/10.5281/zenodo.25885826}
}
```

The software and the open data:

```bibtex
@misc{i314qmonitor2026,
  author       = {{I-314 S.A. Research Division}},
  title        = {Q-MONITOR-314: Global Post-Quantum Cryptography Observatory},
  year         = {2026},
  howpublished = {Software and open data},
  url          = {https://qmonitor.i-314.com},
  note         = {Code: https://github.com/314-ia/q-monitor-314}
}
```

The open data, as a dated copy of the published aggregates under CC BY 4.0: [doi:10.5281/zenodo.25640305](https://doi.org/10.5281/zenodo.25640305) (all versions; the cut-off of 25 December 2026 is [10.5281/zenodo.25640306](https://doi.org/10.5281/zenodo.25640306)).

## License

MIT: see [LICENSE](LICENSE). The world map geometry in `qmonitor/static/` comes from Natural Earth (public domain). The target list and the published aggregates are provided as they are, with no warranty; they are not a rating of any institution.

## Authors

[I-314 S.A.](https://i-314.com) · Research Division

## Related

- [What is post-quantum cryptography?](https://i-314.com/post-quantum-cryptography.html): a practical guide to the threat, the NIST standards and the timelines.
- [Q-MONITOR-314 is now citable](https://i-314.com/article-qmonitor-citable-en.html): open data, open code and a DOI.
- I-314 services for organizations that want to act on these figures: [post-quantum migration](https://i-314.com/pqc-migration.html) and [CBOM & cryptographic pentesting](https://i-314.com/cryptographic-security-testing.html).
