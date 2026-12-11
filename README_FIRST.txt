CivicInsight Cyber — COSC 6050 Iteration 3
Bismark Asare | November 24, 2026 (America/Chicago)

DEADLINE AND DELIVERABLES
The professor's Iteration 3 handout and November 16 course schedule list
Monday, November 30, by midnight. The handout requires project documents and
code in D2L and a class software demonstration. This package has not been submitted.

The guide asks for all user stories, an SRS, design for 4–6 stories with use
case, interaction and class diagrams, details and acceptance tests for 3–5
stories, and code for 3–5 stories. This package includes all eight stories,
six selected designs and five detailed implemented stories. The report
identifies the retained Iteration 2 features and the new Iteration 3 work.

START ON UBUNTU
Stop the earlier CivicInsight server with Ctrl+C before starting this version.
Download Asare_CivicInsight_Iteration3_2026-11-24.zip to Downloads, then run:

mkdir -p "$HOME/Documents/School_work"
unzip -n "$HOME/Downloads/Asare_CivicInsight_Iteration3_2026-11-24.zip" -d "$HOME/Documents/School_work"
cd "$HOME/Documents/School_work/CivicInsight_Iteration3_2026-11-24/app"
bash start_ubuntu.sh

Keep that terminal open and visit http://127.0.0.1:8000 on the same computer.
The header should say Iteration 3. The launcher creates .venv and installs
the pinned Python dependencies. Initial installation needs Internet access.
The saved source responses and built interface then run locally. Node/npm is
not needed for the supplied build. Run without sudo.

WHAT CHANGED
US07: dated CISA KEV evidence, catalog provenance and explicit listed,
not-listed and unavailable states.
US08: dated FIRST EPSS probability and percentile as separate measures.
US03: KEV and minimum-EPSS filters combine with keyword, severity and year.
US02: details include the new evidence alongside the original CVSS source.
US06: CSV includes evidence values, source dates and all applied filters.
US01 search, US04 severity counts and US05 NVD import remain available.

THE ACTUAL DATA
The original NVD file contains 119 raw records published January 1–2, 2024.
Two rejected records remain excluded, leaving 117 active records.
CISA's catalog released 2026-11-24T17:47:46.199Z has 1,795 entries and zero
matches in this fixed NVD sample. That result does not establish absence of
exploitation. The unavailable state is used when a catalog has not been loaded.
FIRST returned scores dated 2026-11-24 for all 117 requested CVEs. Probability
and percentile remain separate. Missing values remain unavailable, not zero.
There are six records at a minimum EPSS probability of 1%, two at 10%, and
zero at 50% in this frozen sample.

The CISA primary feed returned an access error from the preparation environment,
so the downloaded source is CISA's official cisagov/kev-data GitHub mirror.
FIRST scores were requested in small CVE batches using its dated lookup API.
Original responses, source URLs, retrieval timestamps and SHA-256 values are
in app/data/enrichment/manifest.json and the files it identifies.
Retrieval times are UTC. Downloads made November 24 in America/Chicago can
therefore have November 25 UTC timestamps.
The NVD publication window and later evidence snapshots describe different
dates. This is not a historical backtest or an assessment of local assets.

IMPORT AND SOURCE HANDLING
Startup validates the saved files and imports them without contacting providers.
Provider updates are atomic. A failed or older source cannot partially overwrite
the valid evidence. Repeated unchanged sources do not create duplicate evidence.
KEV uses its original raw-file SHA-256. The EPSS batch fingerprint is SHA-256
of the ordered, newline-separated raw-response hashes. Individual response hashes
also remain in the manifest. NVD latest-import metadata is not complete
record-level lineage.

REVIEW MATERIALS
documents/: Requirements and design, Ubuntu demo guide and current individual
progress report. All use Times New Roman 12 pt black text.
figures/: Use case, class and interaction diagrams plus editable DOT/SVG sources.
app/: Python backend, React/TypeScript source, built interface, saved public data
and isolated acceptance tests. Synthetic test fixtures do not enter the demo.
evidence/: Backend test XML, interface verification record, browser verification
and the actual CSV downloads from the built application.
CHECKSUMS.sha256: Integrity values for every packaged file except this checksum list.

EXECUTED CHECKS
88 backend tests passed with one Starlette/httpx test-integration warning.
17 interface component tests passed. TypeScript check and production build passed.
The built browser workflow passed search, record details, combined filters,
pagination, source provenance, empty results and mobile layout checks with no
browser page errors. Real browser downloads contained 117 full-cohort rows,
14 Critical rows and two rows at the 10% EPSS threshold. The zero-match KEV
export contained only the headings.
These new checks used the Linux preparation environment, Python 3.12, SQLite
and Chromium. Running Iteration 3 on Bismark's Ubuntu computer is the next check.
The earlier Iteration 2 Ubuntu check does not count as verification of this version.

In a second terminal in app/, run:
.venv/bin/python -m pytest -q tests

For frontend development only, enter app/frontend/ and run in this order:
npm ci
npm run check
npm test
npm run build

The offline_demo.html file is an identified snapshot fallback. Its browser-side
filters can display the saved evidence, but it disables the server CSV export.
Use the actual running server for the software demonstration.

REFRESHING EVIDENCE
The package already includes the evidence needed for the demonstration.
Optional: python refresh_evidence.py downloads newer public responses.
Optional: python refresh_evidence.py --date 2026-11-24 pins the EPSS date.
The CISA catalog is still the available catalog at retrieval time. A refresh
changes evidence dates or values and can require updating frozen-data acceptance
checks and documents. Restart the application to validate and import saved changes.

SCOPE AND REMAINING WORK
User evaluation, performance measurement, PostgreSQL runtime validation and
external deployment remain unfinished. No asset inventory, scanning or user
authentication is included. The professor's direction is still needed for an
individual-project alternative to team meeting and peer reports.
No D2L work was submitted, removed or changed as part of this preparation.

ATTRIBUTION
NVD: https://nvd.nist.gov/developers/vulnerabilities
This product uses NVD API data but is not endorsed or certified by the NVD.
CISA official data mirror: https://github.com/cisagov/kev-data
FIRST EPSS: https://www.first.org/epss/
FIRST API documentation: https://api.first.org/epss/
Third-party software licenses remain with the supplied application files.
