# ADR-003: Incremental dataset, no full NVD download

**Status:** Accepted (2026-12-05)

- Slice 0: KEV JSON, EPSS (current + first-of-month history), Exploit-DB CSV, CWE list.
- Slice 1: NVD CVEs published 2023-01..2023-06 (pipeline development).
- Slice 3 (model data): NVD CVEs published 2021-01-01 onwards (snapshot model population).
- The platform fetches any other CVE **on demand** from the NVD API and caches it.
- Every downloaded file is recorded in `ml/data/MANIFEST.md` (source, date, rows, sha256).

**Population restriction (documented limitation):** KEV additions of CVEs published before 2021 are not
in the training population, so the model is trained on "CVEs from the last ~5 years".
