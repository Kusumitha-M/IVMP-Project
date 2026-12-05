# ADR-006: Delivery approach

The plan was written for an individual developer (24 weeks). On 2026-12-05 the project owner requested
continuous implementation of all stages. Implementation follows the 15-stage order with two
pragmatic adjustments:
1. Authentication (Stage 13) is wired into the backend from Stage 2 so no route is ever written unauthenticated;
   the RBAC matrix, MFA and UI are completed in Stage 13.
2. The "v1 static" model was a learning step for a human developer; implementation goes directly to the
   synopsis-exact v2 monthly-snapshot model.
