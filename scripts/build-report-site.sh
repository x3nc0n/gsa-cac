#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 5 || "$5" != "--allow-plaintext" ]]; then
    printf '%s\n' \
        'Usage: bash scripts/build-report-site.sh OBSERVED_ENC NEW_REPORT_DIR NEW_SITE_DIR TENANT_UUID --allow-plaintext' >&2
    exit 1
fi

observed=$1
reports=$2
site=$3
tenant=$4

if [[ -e "$reports" || -L "$reports" || -e "$site" || -L "$site" ]]; then
    printf '%s\n' 'build-report-site: output paths must not exist (paths withheld)' >&2
    exit 1
fi

python3 - "$reports" "$site" <<'PY'
import sys
from pathlib import Path

try:
    reports, site = (Path(value).resolve() for value in sys.argv[1:])
except (OSError, RuntimeError):
    print("build-report-site: cannot validate output directories (paths withheld)", file=sys.stderr)
    sys.exit(1)
if reports.is_relative_to(site) or site.is_relative_to(reports):
    print("build-report-site: output directories must be separate (paths withheld)", file=sys.stderr)
    sys.exit(1)
PY

if command -v uv >/dev/null 2>&1; then
    runner=(uv)
else
    runner=(python3 -m uv)
fi

site_status=0
"${runner[@]}" run --frozen gsa-state site \
    --observed "$observed" --output-directory "$site" --tenant-id "$tenant" \
    --allow-plaintext || site_status=$?
case "$site_status" in
    0|2) ;;
    *) exit 1 ;;
esac

report_status=0
"${runner[@]}" run --frozen gsa-state report \
    --observed "$observed" --output-directory "$reports" \
    --allow-plaintext || report_status=$?
case "$report_status" in
    0|2) ;;
    *) exit 1 ;;
esac

if [[ "$site_status" -eq 2 || "$report_status" -eq 2 ]]; then
    exit 2
fi
exit 0
