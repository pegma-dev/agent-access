# Changelog

## 0.3.0

Minor release: additive public API with unchanged defaults and dependency pins;
`limits` validation is stricter (see the plain-object requirement below).

- Export the frozen `MAX_LIMITS` ceilings alongside the unchanged, frozen
  `DEFAULT_LIMITS`. Hosts may explicitly raise `configuration.limits` up to
  `accessLifetimeSeconds: 86400` (24-hour opaque access tokens),
  `refreshFamilyLifetimeSeconds: 31536000` (365-day absolute refresh-family
  lifetime), `maxRotations: 40000`, and `maxRows: 80005`. Every other ceiling
  equals its default. Hosts that supply no overrides keep the existing behavior.
- When `maxRotations` is supplied without `maxRows`, `maxRows` becomes
  `Math.max(300, 2 * maxRotations + 5)`: four issuance rows, two rows per
  rotation, and one reserved terminal row. An explicit `maxRows` is honored
  exactly, even if it requires relinking before the rotation cap.
- `limits` must now be a plain object with the local `Object.prototype` or a
  null prototype. Every own string-keyed data property is validated, including
  non-enumerable ones; unknown keys, symbol keys, accessors, class instances,
  and cross-realm objects are rejected without invoking getters.
- Stored grant validation accepts heads up to the new row and rotation ceilings.
- Document the per-family storage footprint, bounded post-expiry cleanup, and
  the wider exposure of longer-lived grants in the
  [API guide](docs/API.md) and package README.

### Host upgrade

No storage migration is required. Hosts that pass `limits` as a class instance
or other non-plain object must copy its values into a plain object. Before
raising limits, size storage and retention
cleanup for up to roughly 80000 rows per family, and pair longer lifetimes with
owner grant listing and revocation. Each resource request still rechecks the
grant head and current host authority. Grants that exceed the 0.2.0 caps of
300 rows or 128 rotations fail stored-record validation if a host rolls back to
0.2.0.

### Release tooling

Since 0.2.0, publication uses bounded post-upload confirmation polling that
tolerates npm's publish-time scanning delay, as described in
[release operations](docs/RELEASING.md). This changes release tooling only, not
the package contents.

## 0.2.0

- Add `listGrants(browserContext, { ownerPrincipal, cursor?, limit?, statuses? })` for
  owner-scoped grant discovery. Pages return safe grant views, default to 20
  entries, allow at most 100 entries, and use owner-bound opaque cursors. Each
  call rechecks the trusted browser session and current owner authority. The optional
  `statuses` filter accepts `pending`, `active`, `revoked`, and `expired`; filtering
  can return fewer items than the page limit while a continuation cursor remains.
- Maintain the new `agent-access.owner-index.v1` Storage Core collection during
  approval. The owner index uses a separate partition from each grant; listing
  re-reads authoritative grant heads and claims no cross-partition atomicity.
- Add the bounded, idempotent `backfillGrantIndex({ cursor, limit })` maintenance
  API to index approved grants created before 0.2.0. Each call scans at most
  `limit` physical grant rows (default 100, maximum 1000).
- Add opt-in `multipart: { maxBytes }` mode to
  `createProtectedResourceAuthenticator`. `maxBytes` defaults to 1 MiB
  (1048576 bytes) and must be a positive integer no greater than 16 MiB
  (16777216 bytes). Bearers remain header-only; credential fields in parts are
  rejected, parsed form data is returned as `result.form`, and authorization is
  rechecked after parsing.

### Host upgrade

Before deploying, provision `agent-access.owner-index.v1` with the same
read/write/transaction rights as `agent-access.records.v1` if the host explicitly
provisions collections, tables, or roles. Run `backfillGrantIndex` once to
completion for each configured issuer/resource: pass each returned `nextCursor`
to the next call until it is null. Run this through host maintenance, never an
agent-facing route. Existing grants remain usable and revocable by ID before
backfill, but do not appear in owner listings until indexed. Hosts that prune
index entries also need recurring backfill as described in [the API
guide](docs/API.md#owner-grant-listing).

Multipart remains off by default. Enable it explicitly only on authenticators
that accept uploads and select an appropriate body limit; omitting `maxBytes`
within the option uses the 1 MiB default.

## 0.1.1

- Published package baseline preceding the owner-listing and opt-in multipart
  additions in 0.2.0.
