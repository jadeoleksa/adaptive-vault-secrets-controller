# Architectural Limitations & Production Considerations

This repository is a clean PoC (`v1.1`) based on the Master's thesis research. Before enabling `DRY_RUN=false` in production, consider the following:

1. **False Positives & Calibration:**
   - Run the controller in `DRY_RUN=true` (audit-only) for 14 days to calibrate Falco rules, `w_i`, `LAMBDA`, and `R_CRIT` against real cluster noise.
2. **Active Database Sessions on Revoke:**
   - Calling `/v1/sys/leases/revoke` drops the dynamic role, but depending on the DB engine and connection pool, existing TCP sessions may stay open until terminated (e.g., via `pg_terminate_backend` on PostgreSQL revocation statements).
3. **Post-Revocation Token Scope:**
   - `NetworkPolicy` isolates the pod at L3/L4 using `security-status=compromised`, but in production you should also revoke or tightly scope the pod's Vault auth token and Kubernetes `ServiceAccount` RBAC permissions.
4. **Control-Plane Security:**
   - Use mTLS between Falco, the controller, and Vault in production, and run 2 replicas with leader election for high availability.