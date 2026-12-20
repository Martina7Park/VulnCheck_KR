#!/bin/bash
# 웹서버/WAS(Unix/Linux) 점검 실행기 — 주요정보통신
# 같은 폴더의 check_webwas.sh 를 기준 고정(mi) 으로 실행한다. 점검 로직은 check_webwas.sh 에 있다.
# 실행: sudo bash ./run_webwas.sh > ./$(hostname)_webwas.txt
[ -z "$BASH_VERSION" ] && exec bash "$0" "$@"
_D=$(cd "$(dirname "$0")" 2>/dev/null && pwd)
[ -f "$_D/check_webwas.sh" ] || { echo "# [오류] check_webwas.sh 가 같은 폴더에 없습니다" >&2; exit 1; }
exec bash "$_D/check_webwas.sh" mi "$@"
