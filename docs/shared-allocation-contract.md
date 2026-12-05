# Shared allocation authority (opt-in)

Backend owns the lease lifecycle. DNS controllers consume a read-only snapshot; edge agents retain the existing poll, report and heartbeat semantics. Existing route inventory remains authoritative for route IP and generation.

## Internal API

The snapshot endpoint requires X-Network-Control-Key. Edge-facing poll, report and heartbeat endpoints use X-Network-Agent-ID and an individual bearer token (WRAPLINK_SESSION_AGENT_TOKEN). Existing health and DNS registration credentials remain separate.

GET /api/v1/internal/network/allocations/snapshot returns HTTP 200 with revision (uint64), generated_at (UTC RFC3339), and leases (array of the existing allocation.Lease JSON shape). Only active, unexpired, successfully provisioned leases are returned. Empty snapshots explicitly revoke previous allocations. Revision must advance for any change including expiry renewal, removal and policy invalidation. Snapshot reads must be consistent and atomic.

Poll, report and heartbeat must be handled by one authoritative lifecycle service. Poll assigns pending leases transactionally. Report activates only an assigned, unexpired lease owned by the reporting agent; route generation and reserved IP must match inventory. Heartbeat renews only valid owned leases and returns release IDs for invalid leases. Failed provisioning never appears in the active snapshot.

## DNS consumer

Validate the entire snapshot before atomically replacing the read cache. Reject older revisions and out-of-order generation timestamps, duplicate lease IDs, invalid addresses and unsupported types. Enforce lease expiry and independent agent health on every answer. Reconcile against current domain policy and route generation; never publish an allocation for a removed or changed policy. A failed refresh retains the last valid snapshot only until its freshness limit and individual lease expiry. No fallback to unprovisioned addresses.

## Migration

Introduce explicit opt-in; legacy deployments remain unchanged. Do not mix independent lease writers with the authoritative service. Follow the coordinated platform migration: drain legacy leases, enable backend authority, enable DNS snapshot readers, then restart edges in shared mode. Verify rollback and full-route generation fencing before production rollout.

## Acceptance

Two controllers resolve the same active lease; restarting a reader restores it; expired, revoked, stale, offline and policy-mismatched allocations are excluded. Test concurrent polling, duplicate activation, heartbeat renewal, empty snapshots, IPv6 SNI and full-route IP reservation.

## Configuration and verification

Enable both WRAPLINK_SHARED_ALLOCATIONS_ENABLED and WRAPLINK_BACKEND_AGENT_SNAPSHOT_ENABLED, with backend sync and node registration configured. Snapshot polling is every five seconds with a 15-second freshness limit. The default is legacy mode. Unit and HTTP controller synchronization tests passed CI; live cross-service and dataplane validation remain outstanding.

See [backend operations](https://github.com/Wraplink/backend/blob/main/docs/shared-allocations.md) and [platform migration](https://github.com/Wraplink/platform/blob/main/docs/shared-allocations-migration.md).
