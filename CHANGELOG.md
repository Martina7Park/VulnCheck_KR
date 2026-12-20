# CHANGELOG

## 2026-12-21 — 컨버터 공개 저장소에서 분리

- `converter/` 의 `convert_v4.py`·`check_patch.py`·`compare_results.py`·`kisa26_cases.json`·`install_prereq.*` 제거 — 별도 저장소로 분리
- `converter/eos_checker.py` 는 유지: server(SRV)·webwas·dbms(MSSQL) 스크립트가 `../converter/eos_checker.py` 로 EoS 판정
- `converter/README.md`, `README.md`, `사용설명서.md`: 분리 안내로 갱신

## 2026-12-21 — 전자금융 스크립트 12월 수정분 반영

- `server/check_server_srv.sh`: 결과·증적을 스크립트 폴더에 저장, 프로세스·timeout 처리 보완
- `server/check_server.ps1`: w32tm·icacls·net localgroup OEM 코드페이지 출력 처리, SRV-125·SRV-128 등 보완
- `security/check_security.sh`: 결과·증적 저장 위치 변경, ISS-040 등 판정 보완
- `pc/check_pc_mac.sh`, `pc/check_pc.ps1`: 화면잠금·공유·자동실행·SmartScreen 판정 문구·조건 보완
- 공용 파일(check_dbms·check_webwas·mssql)은 앞 커밋의 12-16판이 더 최신이라 유지. 실행기(bat·run_*.sh)·converter 는 미반영
- 검증: bash -n · PowerShell 파서 통과

## 2026-12-21 — 주요정보 스크립트 12월 수정분 반영

- `dbms/check_dbms.sh`: CUBRID·Altibase 판정 추가, ps 없는 최소 Linux(컨테이너) /proc 조회, 결과·증적을 스크립트 폴더에 저장(OUT_DIR 지정 가능), 항목코드 순 출력, Oracle·Tibero EoS 표
- `dbms/check_dbms_mssql.ps1`: D-03 조회 불가 항목 구분, 열 이름 없는 조회 파싱·중첩 배열 수정
- `server/check_server_u.sh`, `server/check_server_w.ps1`: 서버 점검 보완 (Windows w32tm·icacls OEM 코드페이지 출력 한글 깨짐 수정 등)
- `webwas/check_webwas.sh`, `webwas/check_webwas.ps1`: 웹/WAS 점검 보완, eos_checker 경로 탐색(같은 폴더 → converter → 패키지 구조)
- `pc/check_pc_kisa.ps1`, `pc/check_pc_mac_kisa.sh`: PC-16 미설정 값 표기 등 보완
- `converter/eos_checker.py`: JEUS·WebtoB EoS 를 TmaxSoft 2026 EOL/EOS 공지 기준으로 갱신
- 신규 `dbms/run_dbms.sh`, `webwas/run_webwas.sh`: 주요정보(mi) 기준 고정 실행기
- 실행기(bat)·전자금융 전용 스크립트는 기존 것 유지 (기준 선택 메뉴 유지)
- 검증: bash -n · PowerShell 파서 · py_compile 통과

## 2026-11-03 — DBMS 접속 계정·비밀번호 실행 중 입력

- `dbms/check_dbms.sh`: 터미널 실행 시 점검 기준 선택 뒤 `[DBMS] DB 접속 계정` → `비밀번호(숨김)` 를 묻는 `_ask_cred` 추가 (Oracle·MySQL/MariaDB·PostgreSQL·Tibero·MSSQL)
  - 계정 Enter = 기본 계정(root·postgres·tibero·sa·system) 또는 OS 인증. Oracle 로컬은 계정 Enter 시 `/ as sysdba` 로 비밀번호 질문 생략
  - 환경변수로 지정한 계정·비밀번호는 묻지 않음. 터미널이 아니면(자동 실행) 묻지 않음 — 기존 동작 유지
  - Oracle 로컬에서 `sys` + 비밀번호로 접속할 때 `as sysdba` 붙임 (ORA-28009 방지)
  - 앞에서 이미 물었으면 Tibero·MSSQL·Oracle 원격의 기존 비밀번호 질문은 중복으로 묻지 않음 (MySQL·PostgreSQL·Oracle OS 인증 실패 시 재질문은 유지)
- `dbms/check_dbms_mssql.ps1`: 콘솔 실행 시 계정·비밀번호 입력. 계정 Enter = Windows 인증 → 실패 시 sa 비밀번호, 계정 입력 시 SQL 인증
- `dbms/run_dbms_mssql.bat`, `dbms/README.md`, `사용설명서.md`: 안내 문구 갱신 (비밀번호를 명령줄·환경변수에 적는 예시 제거)
- 검증: MariaDB 11(root/별도 계정·특수문자 비밀번호/틀린 비밀번호/비대화형), PostgreSQL 16(TCP·peer), MSSQL 2022 Linux — 57/57/31 항목, 결과·증적에 비밀번호 원문 없음
