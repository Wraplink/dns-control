# Shared allocation authority (proposed)

Backend owns the lease lifecycle. DNS controllers consume a read-only snapshot; edge agents retain the existing poll, report and heartbeat semantics. Existing route inventory remains authoritative for route IP and generation.

## Internal API

All endpoints require the existing X-Network-Control-Key authentication. Edge-facing endpoints additionally enforce agent identity using the existing agent authentication model.

GET /api/v1/internal/network/allocations/snapshot returns HTTP 200 with revision (uint64), generated_at (UTC RFC3339), and leases (array of the existing allocation.Lease JSON shape). Only active, unexpired, successfully provisioned leases are returned. Empty snapshots explicitly revoke previous allocations. Revision must advance for any change including expiry renewal, removal and policy invalidation. Snapshot reads must be consistent and atomic.

Poll, report and heartbeat must be handled by one authoritative lifecycle service. Poll assigns pending leases transactionally. Report activates only an assigned, unexpired lease owned by the reporting agent; route generation and reserved IP must match inventory. Heartbeat renews only valid owned leases and returns release IDs for invalid leases. Failed provisioning never appears in the active snapshot.

## DNS consumer

Validate the entire snapshot before atomically replacing the read cache. Reject older revisions, duplicate lease IDs, invalid addresses and unsupported types. Enforce lease expiry and independent agent health on every answer. Reconcile against current domain policy and route generation; never publish an allocation for a removed or changed policy. A failed refresh retains the last valid snapshot only until its freshness limit and individual lease expiry. No fallback to unprovisioned addresses.

## Migration

Introduce explicit opt-in; legacy deployments remain unchanged. Do not mix independent lease writers with the authoritative service. Migrate by draining legacy leases and reprovisioning through the authority, then enable snapshot readers. Verify rollback and full-route generation fencing before production rollout.

## Acceptance

Two controllers resolve the same active lease; restarting a reader restores it; expired, revoked, stale, offline and policy-mismatched allocations are excluded. Test concurrent polling, duplicate activation, heartbeat renewal, empty snapshots, IPv6 SNI and full-route IP reservation.
