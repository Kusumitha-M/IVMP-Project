# Authorised Lab Rules

1. Scans run **only** against targets defined in `lab/docker-compose.lab.yml` (OWASP Juice Shop, DVWA,
   the deliberately outdated `ivmp-lab-app` image) on the isolated Docker network `ivmp_lab`
   (`internal: true`, no internet egress), or against local container images built from `lab/app`.
2. The helper scripts in `lab/scripts/` refuse targets that are not on the allow-list in `lab/targets.txt`.
3. No scanning of external hosts, public IP ranges, employer or college networks.
4. No exploitation. Scanners run in detection mode only (ZAP baseline/passive scan, Nmap service detection,
   Trivy image/file-system scan).
5. Remediation is applied **manually** by a person, inside the lab only. IVMP never executes commands.
6. Lab containers are stopped after use: `docker compose -f lab/docker-compose.lab.yml down`.
