#!/usr/bin/env bash
# Restore a logical Postgres backup and the data/ file archive into an empty target.
# The source and target URLs are read only from the process environment and never printed.
set -Eeuo pipefail
umask 077

: "${SECGUARD_DRILL_SOURCE_POSTGRES_URL:?Set the source Postgres URL}"
: "${SECGUARD_DRILL_TARGET_POSTGRES_URL:?Set a separate, empty restore-target Postgres URL}"
: "${SECGUARD_DRILL_DATA_DIR:=data}"
: "${SECGUARD_DRILL_OUTPUT_DIR:=.restore-drill}"
: "${SECGUARD_DRILL_DELETION_LEDGER_FILE:?Set the separately backed-up external deletion ledger file}"

if [[ "$SECGUARD_DRILL_SOURCE_POSTGRES_URL" == "$SECGUARD_DRILL_TARGET_POSTGRES_URL" ]]; then
  echo "Source and restore target must be different databases." >&2
  exit 2
fi
if [[ ! -d "$SECGUARD_DRILL_DATA_DIR" ]]; then
  echo "Data directory does not exist." >&2
  exit 2
fi
if [[ ! -f "$SECGUARD_DRILL_DELETION_LEDGER_FILE" ]]; then
  echo "External deletion ledger is missing; restore must stop to prevent deleted data from returning." >&2
  exit 2
fi

mkdir -p "$SECGUARD_DRILL_OUTPUT_DIR"
OUT="$(cd "$SECGUARD_DRILL_OUTPUT_DIR" && pwd)"
DUMP="$OUT/secguard.dump"
DATA_ARCHIVE="$OUT/secguard-data.tar.gz"
RESTORED_DATA="$OUT/restored-data"
STARTED="$(date +%s)"

# Refuse to overwrite a target. Operators must restore into a fresh database.
TARGET_TABLES="$(psql "$SECGUARD_DRILL_TARGET_POSTGRES_URL" -X -A -t -v ON_ERROR_STOP=1 \
  -c "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE'")"
if [[ "$TARGET_TABLES" != "0" ]]; then
  echo "Restore target is not empty; refusing to overwrite it." >&2
  exit 2
fi

pg_dump --format=custom --no-owner --no-acl --dbname="$SECGUARD_DRILL_SOURCE_POSTGRES_URL" --file="$DUMP"
pg_restore --list "$DUMP" > "$OUT/restore-list.txt"
test -s "$OUT/restore-list.txt"

(
  cd "$SECGUARD_DRILL_DATA_DIR"
  find . -type f -print0 | sort -z | xargs -0 -r sha256sum
) > "$OUT/data.sha256"
tar -czf "$DATA_ARCHIVE" -C "$SECGUARD_DRILL_DATA_DIR" .

pg_restore --no-owner --no-acl --exit-on-error --dbname="$SECGUARD_DRILL_TARGET_POSTGRES_URL" "$DUMP"

mkdir -p "$RESTORED_DATA"
tar -xzf "$DATA_ARCHIVE" -C "$RESTORED_DATA"
if [[ -s "$OUT/data.sha256" ]]; then
  (cd "$RESTORED_DATA" && sha256sum --check "$OUT/data.sha256")
fi

DATABASE_URL="$SECGUARD_DRILL_TARGET_POSTGRES_URL" \
SECGUARD_DELETION_LEDGER_PATH="$SECGUARD_DRILL_DELETION_LEDGER_FILE" \
python scripts/replay_deletions.py \
  --ledger "$SECGUARD_DRILL_DELETION_LEDGER_FILE" \
  --data-dir "$RESTORED_DATA" \
  --output "$OUT/deletion-replay.json" > "$OUT/deletion-replay.stdout.json"
DELETION_REPLAYS="$(python -c 'import json; print(json.load(open("'"$OUT/deletion-replay.json"'")).__len__())')"

SCHEMA_VERSION="$(psql "$SECGUARD_DRILL_TARGET_POSTGRES_URL" -X -A -t -v ON_ERROR_STOP=1 \
  -c "SELECT COALESCE(MAX(version), 0) FROM schema_migrations")"
APPLICATIONS="$(psql "$SECGUARD_DRILL_TARGET_POSTGRES_URL" -X -A -t -v ON_ERROR_STOP=1 \
  -c "SELECT count(*) FROM applications")"
FINDINGS="$(psql "$SECGUARD_DRILL_TARGET_POSTGRES_URL" -X -A -t -v ON_ERROR_STOP=1 \
  -c "SELECT count(*) FROM findings")"
AUDIT_ENTRIES="$(psql "$SECGUARD_DRILL_TARGET_POSTGRES_URL" -X -A -t -v ON_ERROR_STOP=1 \
  -c "SELECT count(*) FROM audit_log" 2>/dev/null || echo 0)"
DATA_FILES="$(find "$RESTORED_DATA" -type f | wc -l | tr -d ' ')"
ELAPSED="$(( $(date +%s) - STARTED ))"

sha256sum "$DUMP" "$DATA_ARCHIVE" > "$OUT/backup.sha256"
python - "$OUT/result.json" "$SCHEMA_VERSION" "$APPLICATIONS" "$FINDINGS" "$AUDIT_ENTRIES" "$DATA_FILES" "$ELAPSED" "$DELETION_REPLAYS" <<'PY'
import json
import sys
path, schema, applications, findings, audit, files, elapsed, deletion_replays = sys.argv[1:]
result = {
    "status": "passed",
    "schema_version": int(schema),
    "applications": int(applications),
    "findings": int(findings),
    "audit_entries": int(audit),
    "restored_data_files": int(files),
    "elapsed_seconds": int(elapsed),
    "deletion_replays": int(deletion_replays),
}
with open(path, "w", encoding="utf-8") as stream:
    json.dump(result, stream, indent=2, sort_keys=True)
    stream.write("\n")
print(json.dumps(result, sort_keys=True))
PY
