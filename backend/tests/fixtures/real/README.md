# Real scanner fixtures (not synthetic)

Generated on 2026-12-05 with **Trivy 0.77.0** (official Windows binary, SHA-256 verified against the release
checksums file), vulnerability DB v2 updated 2026-12-05 07:03 UTC. Targets are the IVMP lab application
filesystems (`lab/app`), staged under the directory name `lab-app` so v1 and its rescans map to the same asset.
Log4j JARs were downloaded from Maven Central and verified against the published `.sha1` files.

| File | Command (run from the staging dir) | Content |
|---|---|---|
| `trivy_fs_lab-app_v1.json` | `trivy fs --scanners vuln --format json lab-app` | `lab/app/v1/requirements.txt` (36 vulns) |
| `trivy_rootfs_lab-app_v1.json` | `trivy rootfs --scanners vuln --format json lab-app` | `log4j-core-2.14.1.jar` (8 vulns) |
| `cyclonedx_lab-app_v1.json` | `trivy fs --format cyclonedx lab-app` | SBOM of v1 |
| `trivy_fs_lab-app_v2partial.json` | as above, staged with `lab/app/v2` | pins chosen in 2025 – still 12 vulns today |
| `trivy_rootfs_lab-app_v2partial.json` | as above, with `log4j-core-2.25.1.jar` | still 5 vulns today |
| `trivy_fs_lab-app_v3.json` | as above, staged with `lab/app/v3` | the analyst-approved IVMP targets (`docs/evidence/approved_targets.json`) applied manually → 0 vulns |
| `trivy_rootfs_lab-app_v3.json` | as above, with `log4j-core-2.25.4.jar` | 0 vulns |

`v2partial` is a *partial* remediation: newer CVEs were published after those versions were pinned. The tests use it
to check that the verification loop closes only the findings that really disappeared. `v3` is the rescan after the
approved fixes and is used in phase 2 of the end-to-end validation (`backend/scripts/e2e_validation.py`).
PyYAML: IVMP recommended `5.4` (first fixed release). `5.4` has no wheel for Python 3.12, so `lab/app/v3` pins `6.0.2`.
This is a later release in the same fixed range, and Trivy reports no vulnerabilities for it.
Nmap / ZAP fixtures will be added from real lab scans when the Docker engine is available (see PROGRESS.md).
