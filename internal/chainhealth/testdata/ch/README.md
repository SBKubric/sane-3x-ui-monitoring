# CH v1 health fixtures

`evidence.json`, `health.json`, and `effective-health.json` are byte-for-byte copies from the E00 coordinator snapshot `s03-inputs/fleet/contracts/v1/ch/fixtures` (artifact version `1.0.0`). Keeping the copies here lets this package's offline tests run from the monitoring checkout alone.

The tests exercise the evidence vectors, the health page's successful **row** projections, and the effective-revision constraints. They do not ingest CH requests, authenticate readers, validate whole pages, or replace the contract owner's wire conformance suite.
