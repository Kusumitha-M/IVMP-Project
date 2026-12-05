"""ORM models. Importing this package registers every table on Base.metadata."""
from app.models.assets import Asset, AssetControl, AssetService, SbomComponent, SbomDocument  # noqa: F401
from app.models.findings import (  # noqa: F401
    AnomalyAlert, Finding, FindingEvent, FindingObservation, RiskAcceptance, RiskScore, ScanImport,
    ScoreOverride, ScoringConfig,
)
from app.models.identity import ApiKey, AuditLog, Notification, Tenant, User  # noqa: F401
from app.models.intel import (  # noqa: F401
    AttackTechnique, Cve, CweEntry, EpssScore, Exploit, FeedStatus, KevEntry, MlPrediction, ModelRegistry, OsvCache,
)
from app.models.remediation import Remediation, remediation_findings  # noqa: F401
