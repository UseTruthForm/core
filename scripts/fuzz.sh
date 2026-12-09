#!/usr/bin/env bash
# Runs every fuzz target for FUZZTIME each (default 30s). Their seeds run
# with the unit tests anyway; this searches past them. A failure leaves
# its input under the package's testdata/fuzz/, to be committed with the
# fix so that the unit tests run it from then on.
#
#   scripts/fuzz.sh                 every target, 30s each
#   FUZZTIME=5m scripts/fuzz.sh     longer, before a release
set -euo pipefail
cd "$(dirname "$0")/.."
fuzztime=${FUZZTIME:-30s}
status=0
while IFS=: read -r file func; do
  pkg="./$(dirname "$file")"
  echo "== $pkg $func ($fuzztime)"
  if ! go test "$pkg" -run "^${func}\$" -fuzz "^${func}\$" -fuzztime "$fuzztime" -parallel 4; then
    status=1
  fi
done < <(grep -rEo --include='*_test.go' '^func Fuzz[A-Za-z0-9_]+' . | sed -E 's#^\./##; s#:func #:#' | sort)
exit $status
