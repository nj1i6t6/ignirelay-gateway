# Status

## Completed

- Created Gateway fake receiver prototype.
- Added SQLite schema for `events`, `event_routes`, and `packet_logs`.
- Added `event_id` dedupe for canonical events.
- Preserved repeated route/log records for duplicate forwarding.
- Added placeholder columns/checkpoints for expiry, replay epoch, and security
  validation status without defining the final security contract.
- Added JSON and CSV export commands.
- Added fake packet fixtures and integration tests from JSONL ingest to SQLite
  and CSV/JSON export.

## Incomplete

- No real LoRa receiver.
- No web UI/API server yet; CLI is the current testable surface.
- No PDF export.
- No final App-to-Node/Gateway packet schema.
- Expired/replay handling is a placeholder checkpoint, not final validation.

## Blockers

- Gateway packet contract is not frozen.
- Radio profile and security/MAC validation are not frozen.
- App-to-Node EventEnvelope/GATT contract remains outside this repo.

## Next Steps

- Wire more lab scenarios into gateway CLI integration.
- Replace placeholder replay/expired checks after contract freeze.
- Add a local read-only event API when CLI behavior stabilizes.

## App-to-Node Contract Dependency

Yes. Imported fake packets are JSON placeholders, not final wire or GATT
payloads. The schema preserves room for future MAC/checksum fields via raw
packet logs.
