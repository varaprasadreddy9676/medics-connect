#!/usr/bin/env bash
set -euo pipefail
umask 077
bin=$1
scratch=$2
expected_rows=$3
[[ $scratch == /tmp/dc-history.* && -O "$scratch" && -S "$scratch/socket/.s.PGSQL.55457" ]]
psql=( "$bin/psql" -XqAt -v ON_ERROR_STOP=1 -h "$scratch/socket" -p 55457 -U history_admin )
source_db=dc_history_fixture
restored_db=dc_history_restored
[[ $("${psql[@]}" -d "$source_db" -c "SELECT current_setting('dc.history_fixture',true)") == on ]]

# Generate ordered COPY statements once from the source. Each table's stable
# primary key supplies a total order, including composite tenant-scoped keys.
"${psql[@]}" -d "$source_db" > "$scratch/history-compare.sql" <<'SQL'
SET TIME ZONE 'UTC';
SELECT format('COPY (SELECT to_jsonb(row_record) FROM %I.%I AS row_record ORDER BY %s) TO STDOUT;',
              n.nspname,t.relname,string_agg(format('%I',a.attname),', ' ORDER BY k.ordinality))
FROM pg_class t JOIN pg_namespace n ON n.oid=t.relnamespace
JOIN pg_index i ON i.indrelid=t.oid AND i.indisprimary
CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY k(attnum,ordinality)
JOIN pg_attribute a ON a.attrelid=t.oid AND a.attnum=k.attnum
WHERE n.nspname='dc' AND t.relkind='r' AND k.ordinality<=i.indnkeyatts
GROUP BY n.nspname,t.relname ORDER BY n.nspname,t.relname;
SQL
keyed_tables=$(wc -l < "$scratch/history-compare.sql")
all_tables=$("${psql[@]}" -d "$source_db" -c "SELECT count(*) FROM pg_tables WHERE schemaname='dc'")
[[ $keyed_tables -eq $all_tables && $all_tables -gt 0 ]]
printf "SET TIME ZONE 'UTC';\nSET bytea_output TO 'hex';\n" > "$scratch/history-snapshot.sql"
cat "$scratch/history-compare.sql" >> "$scratch/history-snapshot.sql"

snapshot() {
    "${psql[@]}" -d "$1" -f "$scratch/history-snapshot.sql" |
        python3 -c 'import hashlib,sys; print(hashlib.file_digest(sys.stdin.buffer,"sha256").hexdigest())'
}
now() {
    python3 -c 'import time; print(time.monotonic_ns())'
}
original_digest=$(snapshot "$source_db")
dump_start=$(now)
"$bin/pg_dump" -h "$scratch/socket" -p 55457 -U history_admin -d "$source_db" \
    --schema=dc --format=custom --compress=3 --file="$scratch/history.dump"
dump_end=$(now)
restore_start=$(now)
"${psql[@]}" -d postgres -c "CREATE DATABASE $restored_db"
"$bin/pg_restore" -h "$scratch/socket" -p 55457 -U history_admin -d "$restored_db" \
    --exit-on-error --single-transaction "$scratch/history.dump"
restore_end=$(now)
restored_digest=$(snapshot "$restored_db")
[[ $original_digest == "$restored_digest" ]]
[[ $("${psql[@]}" -d "$restored_db" -c 'SELECT count(*) FROM dc.raw_record') == "$expected_rows" ]]
[[ $("${psql[@]}" -d "$restored_db" -c 'SET ROLE dc_ingress; SELECT count(*) FROM dc.raw_record') == 0 ]]
verified=$(now)
python3 - "$scratch/history.dump" "$dump_start" "$dump_end" "$restore_start" "$restore_end" "$verified" "$all_tables" <<'PY'
import json
import os
import sys
archive, dump_start, dump_end, restore_start, restore_end, verified, tables = sys.argv[1:]
def elapsed(start, end):
    return round((int(end) - int(start)) / 1e9, 6)
print(json.dumps({
    "backupArchiveBytes": os.path.getsize(archive),
    "backupElapsedSeconds": elapsed(dump_start, dump_end),
    "restoreElapsedSeconds": elapsed(restore_start, restore_end),
    "restoreWithVerificationElapsedSeconds": elapsed(restore_start, verified),
    "exactOrderedTableBytesMatch": True,
    "matchedTables": int(tables),
    "unscopedIngressReadDenied": True,
}))
PY
