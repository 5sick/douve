#!/bin/bash
# 퍼징: Go(Hub·Agent·공용 패키지의 모든 Fuzz 대상)를 FUZZTIME초씩 돌린다.
#   scripts/fuzz.sh [go] (FUZZTIME=60 기본)
# 찾은 입력은 Go가 testdata/fuzz/에 자동 저장한다 (회귀 시험 씨앗으로 커밋).
set -euo pipefail
cd "$(dirname "$0")/.."
T=${FUZZTIME:-60}
fail=0

for target in $(grep -rl '^func Fuzz' --include=*_test.go internal); do
    pkg=./$(dirname "$target")
    for fn in $(grep -o '^func Fuzz[A-Za-z0-9]*' "$target" | awk '{print $2}'); do
        if (go test "$pkg" -run '^$' -fuzz "^$fn\$" -fuzztime "${T}s" >/dev/null 2>&1); then
            echo "ok   $pkg $fn"
        else
            echo "FAIL $pkg $fn — 재현: go test $pkg -run '^$' -fuzz '^$fn\$'"; fail=1
        fi
    done
done
exit $fail
