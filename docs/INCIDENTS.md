# Incident correlation and evidence

`sysspectogram incidents list` correlates the configured alert JSONL sources and
updates `reports/incidents.jsonl`. Input is bounded by `--max-events` (default
100,000). Incident detail includes normalized entities, rule matches, risk
context, and a timestamp-ordered timeline.
Timeline entries retain valid `event_id`, `source`, `source_quality`, and
`timestamp_source` fields when the producer supplies them.

The incident store is limited by `incident_store.max_records` (default 10,000;
range 1–100,000) and `incident_store.max_disk_mb` (default 256 MB; range
1–10,240 MB), and prunes records older than
`incident_store.retention_days` (default 365; range 1–3650) whenever it is
updated. Retention and capacity keep incidents by their latest event timestamp
(`last_ts`), falling back to `first_ts` for older records. The JSONL write is
atomic, bounded to 1 MiB per record, and uses owner-only file permissions.
Malformed, nonfinite, and oversized legacy lines are skipped when reading;
updating the store rewrites valid retained records.

## Optional evidence capture

Evidence capture is disabled by default. Set `forensic.enabled: true` in the
operator configuration to capture a bundle when the incidents command saves
results. The Control Center refresh uses the same command path. Bundles are
written under `state/evidence/`; the incident record keeps the opaque filename,
size, counts, and SHA-256 digest.

Each bundle may include up to five minutes before and one minute after the
incident, bounded to a one-hour span, with at most 360 points for each of eight
allowlisted host metrics. It contains normalized rule IDs, times, severities,
incident entities, risk context, and up to 100 response-action metadata records
from the same time window. Action records include only timestamp, action name,
actor, dry-run state, and success state. They omit action details and payloads,
as well as alert messages, arbitrary extras, command lines, environment
variables, network payloads, and file contents. Actions with a known different
host ID are excluded.

`forensic.retention_days` defaults to 7 (range 1–3650). `forensic.max_disk_mb`
defaults to 256 MB (range 1–10240). Capture never deletes earlier bundles: if
the disk cap is full, the new capture is skipped and any previous incident
reference remains intact. Apply retention explicitly with
`sysspectogram incidents prune-evidence`; that command removes expired bundles
and oldest files needed to meet the configured cap. Each bundle is written
atomically with owner-only file permissions inside an owner-only directory. A
hash detects accidental or unauthorized content changes when checked; local
hashes do not protect against local root compromise.

The configured timeseries database is local to the current host and has no
host dimension. The CLI attaches those samples only when the incident's
`host_id` matches `host.id` in the config, falling back to the local hostname.
Imported incidents from other hosts can still be correlated and stored, but
they do not receive misleading local metrics. When a refresh skips or fails
capture, the incident-store lock preserves the latest evidence reference already
committed by another refresh.

Verify a saved bundle with:

```bash
sysspectogram incidents verify-evidence INCIDENT_ID
sysspectogram incidents prune-evidence
```

This checks the incident's stored digest against the local file. It does not
assert that the data is truthful or protected from deletion. Timeseries and
alert sources retain their existing independent retention policies.
