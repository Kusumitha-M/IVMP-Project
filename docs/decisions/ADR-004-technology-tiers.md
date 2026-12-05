# ADR-004: Technology tiers

MVP: FastAPI, PostgreSQL, SQLAlchemy/Alembic, React+Vite+Tailwind+Recharts, scikit-learn, XGBoost,
LightGBM, SHAP, Trivy/Nmap/ZAP (via Docker images), Docker Compose.

Phase 2 / Stretch features are added only after the MVP workflow passes end-to-end tests:
Celery+Redis (optional task backend; inline mode stays the default for development), OpenVAS and Nessus
parsers, NLP advisory analysis (classical NLP: pattern extraction + TF-IDF classifier; transformer models
remain optional because of their size), Isolation Forest, ATT&CK mapping (CWE -> CAPEC -> ATT&CK),
Jira/Slack/email, PDF reports, SBOM, GitHub Actions gate, Prometheus/Grafana, risk acceptance,
TOTP MFA, API keys.

Not implemented (documented): OpenSearch (PostgreSQL search is sufficient at project scale), SAML/OIDC SSO
(requires an identity provider), Kubernetes, cloud-account inventory (requires cloud credentials).
