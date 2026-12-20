#!/usr/bin/env python3
# ================================================================
# EoS (End of Support) 자동 판정 모듈 v2.0
# 데이터 기준일: 2026-09-28 (endoflife.date 스냅샷 + 벤더 공지 수기 데이터)
# 판정 기준일 : 실행일(오늘) — 환경변수 EOS_CHECK_DATE=YYYY-MM-DD 로 고정 가능
#
# [조회 순서]
#   1) 인터넷 연결 시 endoflife.date 제품 전체 목록(/api/<제품>.json) 조회 → 버전(cycle) 매칭
#   2) 실패·미연결 시 내장 스냅샷(EOL_SNAPSHOT, 2026-09-28 수집) 사용
#   3) endoflife.date 에 없는 제품(HP-UX·JEUS·WebtoB·Tibero·Cisco IOS·Junos 등)은 MANUAL_DB
#   EOS_OFFLINE=1 이면 온라인 조회 생략
#
# [사용법]
#   python eos_checker.py mysql 8.0.46
#   python eos_checker.py amazon-linux 2
#   python eos_checker.py mssql 2016
#   python eos_checker.py --no-api postgresql 13.22
#   python eos_checker.py centos 9-stream      (CentOS Stream)
#   python eos_checker.py iis 8.5              (IIS 는 호스트 Windows Server 지원 주기를 따름)
#   python eos_checker.py            (EoS 현황 목록)
#
# [반환] check_eos() → (결과, EoS일자, 설명)   결과: 양호 / 취약 / 수동확인
#
# [판정 원칙]
#   - 하위 버전(SP·TL·마이너)을 지정하지 않아 지원 상태가 갈리는 입력(sles 15, ubuntu 22, AIX 7.2, Solaris 11, HP-UX 11)은
#     하위 주기 전부가 종료일 때만 '취약', 그 외는 '수동확인'(정확한 버전 필요)
#   - 종료일이 불확실한 값(UNCERTAIN_SNAPSHOT·MANUAL_DB 의 '확인 필요')은 '양호'로 단정하지 않고 '수동확인'
#     (이미 1년 넘게 지난 날짜는 날짜가 다소 틀려도 결과가 같으므로 '취약' 유지)
#   - 이 모듈의 날짜는 학습 지식·스냅샷 기준이며 벤더 공지로 재확인해야 한다
# ================================================================
import re, sys, os, datetime, json
try:
    from urllib.request import urlopen, Request
    HAS_URLLIB = True
except ImportError:
    HAS_URLLIB = False

DATA_DATE = datetime.date(2026, 9, 28)   # 내장 데이터 수집일


def _check_date():
    v = os.environ.get("EOS_CHECK_DATE", "")
    try:
        return datetime.date.fromisoformat(v) if v else datetime.date.today()
    except ValueError:
        return datetime.date.today()


CHECK_DATE = _check_date()
RESULT_GOOD, RESULT_BAD, RESULT_MANUAL = "양호", "취약", "수동확인"
IMMINENT_DAYS = 90   # 종료 임박(수동확인) 기준

# 입력 제품명 → endoflife.date 제품 식별자
ALIASES = {
    "rhel": "rhel", "redhat": "rhel", "red hat": "rhel", "centos": "centos", "centos-stream": "centos-stream",
    "centos stream": "centos-stream", "centosstream": "centos-stream",
    "rocky": "rocky-linux", "rocky-linux": "rocky-linux", "almalinux": "almalinux", "alma": "almalinux",
    "ubuntu": "ubuntu", "debian": "debian", "sles": "sles", "suse": "sles",
    "amazon-linux": "amazon-linux", "amazon": "amazon-linux", "amzn": "amazon-linux",
    "oracle-linux": "oracle-linux", "ol": "oracle-linux", "aix": "ibm-aix", "ibm-aix": "ibm-aix",
    "solaris": "solaris", "oracle-solaris": "solaris", "sunos": "solaris",
    "windows-server": "windows-server", "windows": "windows-server",
    "oracle": "oracle-database", "oracle-database": "oracle-database", "mysql": "mysql", "mariadb": "mariadb",
    "postgresql": "postgresql", "postgres": "postgresql", "pgsql": "postgresql",
    "mssql": "mssqlserver", "sqlserver": "mssqlserver", "sql-server": "mssqlserver", "mssqlserver": "mssqlserver",
    "apache": "apache-http-server", "httpd": "apache-http-server", "apache-http-server": "apache-http-server",
    "nginx": "nginx", "tomcat": "tomcat", "cisco-ios-xe": "cisco-ios-xe", "ios-xe": "cisco-ios-xe",
    "redis": "redis", "mongodb": "mongodb", "linux": "linux", "kernel": "linux",
}

# endoflife.date 미등재 제품 (벤더 공지 기준 수기 데이터) — 버전 키: (종료일 | None, 확정 여부)
#   종료일 None  = 종료일을 확인하지 못함 → 수동확인 (기존의 '무기한 지원' 표기를 폐기: 근거가 없으면 양호로 보지 않음)
#   확정 False   = 일자 불확실('확인 필요') → 종료일이 1년 이내거나 미래면 수동확인, 1년 넘게 지났으면 취약 유지
#   출처: 각 벤더 공식 수명주기 공지 (HPE HP-UX 11i 로드맵, TmaxSoft 제품 지원 정책, Cisco End-of-Sale/Support 공지,
#         Juniper EOL 공지) — 모두 학습 지식 기준 수기 입력이라 실제 계약(연장 지원 등)과 다를 수 있음
MANUAL_DB = {
    # HPE: 11i v3 표준 지원 2025-12-31 종료(연장 지원 계약 가능). v1/v2 는 오래전 종료 - 정확한 일자는 확인 필요
    "hp-ux":    {"11i v1": ("2012-12-31", False), "11i v2": ("2015-12-31", False), "11i v3": ("2025-12-31", True),
                 "11.11": ("2012-12-31", False), "11.23": ("2015-12-31", False), "11.31": ("2025-12-31", True)},
    # TmaxSoft: 지원 정책 공지 확인 불가 - 5·6·7 일자는 확인 필요, 8·9 는 종료일 미확인(수동확인)
    # JEUS·WebtoB 4: tmaxsoft.com 「2026년 TmaxSoft 제품군 EOL/EOS 공지」의 서비스종료일(EOS) 기준 (2026-11-13 확인)
    #   WebtoB 4 는 4.1.9(마지막 버전)의 EOS. 4.1.8 이하는 더 일찍 종료. WebtoB 5 는 공지 표에 없음(지원 중으로 보이나 종료일 미확인)
    "jeus":     {"5": ("2014-12-31", True), "6": ("2018-12-31", True), "7": ("2022-06-30", True),
                 "8": ("2027-03-31", True), "9": (None, False)},
    "webtob":   {"3": ("2016-12-31", False), "4": ("2022-06-30", True), "5": (None, False)},
    "tibero":   {"4": ("2016-12-31", False), "5": ("2021-12-31", False), "6": (None, False), "7": (None, False)},
    # Cisco IOS: 열차(train)별 End of SW Maintenance - 일자 확인 필요, 15.7~15.9 는 종료일 미확인
    "cisco-ios": {"12": ("2016-04-29", False), "15.0": ("2019-07-31", False), "15.1": ("2022-08-31", False),
                  "15.2": ("2023-03-31", False), "15.4": ("2022-10-31", False), "15.5": ("2023-06-30", False),
                  "15.6": ("2023-04-29", False), "15.7": (None, False), "15.8": (None, False), "15.9": (None, False)},
    # Cisco ASA: End of SW Maintenance - 9.8·9.12·9.14 일자 확인 필요, 9.16 이후는 종료일 미확인
    "cisco-asa": {"9.8": ("2022-09-30", False), "9.12": ("2024-03-31", False), "9.14": ("2024-09-30", False),
                  "9.16": (None, False), "9.18": (None, False), "9.20": (None, False)},
    # Juniper Junos: 릴리스별 EOL 일자 확인 필요, 22 이후는 종료일 미확인
    "junos":    {"18": ("2023-10-31", False), "20": ("2024-10-31", False), "21": ("2025-10-31", False),
                 "22": (None, False), "23": (None, False), "24": (None, False)},
}

# endoflife.date 스냅샷·MANUAL_DB 외에 일자가 불확실한 주기 → (제품, cycle): 사유 (온라인 조회 값에는 적용하지 않음)
#   종료일이 미래이거나 1년 이내에 지났으면 '양호/취약' 대신 수동확인 (확인 필요)
UNCERTAIN_SNAPSHOT = {}
for _c in ("19", "21", "23"):
    UNCERTAIN_SNAPSHOT[("oracle-database", _c)] = "Oracle DB 지원 기간은 연장·변경 이력이 있어 My Oracle Support 공지로 재확인 (확인 필요)"
for _c in ("7.3.0", "7.3.1", "7.3.2", "7.3.3", "7.3.4", "7.2.5"):
    UNCERTAIN_SNAPSHOT[("ibm-aix", _c)] = "IBM AIX TL 별 서비스 종료일은 IBM 공지로 재확인 (확인 필요)"
for _c in ("8.10", "8.8", "8.6", "8.4", "8.2", "8.0", "7.4", "7.2", "6.2"):
    UNCERTAIN_SNAPSHOT[("redis", _c)] = "Redis 는 공식 EOL 일정이 없어 파생 일자임 (확인 필요)"
for _c in ("6.18", "6.12", "6.6", "6.1", "5.15", "5.10"):
    UNCERTAIN_SNAPSHOT[("linux", _c)] = "LTS 커널 종료일은 kernel.org 공지로 재확인 (확인 필요)"
for _c in ("13.0", "12.3", "12.2", "12.1"):
    UNCERTAIN_SNAPSHOT[("mariadb", _c)] = "MariaDB 최신 릴리스 지원 일자는 재확인 (확인 필요)"
for _c in ("17.18", "17.17", "17.16", "17.15", "17.12", "17.9", "26.1"):
    UNCERTAIN_SNAPSHOT[("cisco-ios-xe", _c)] = "Cisco IOS XE 는 릴리스별 End-of-Support 공지로 재확인 (확인 필요)"
del _c
UNCERTAIN_MARGIN_DAYS = 365   # 불확실한 날짜가 이 기간 이상 지났으면 날짜 오차와 무관하게 '종료'로 본다

_ONLINE_CACHE = {}
LAST_SOURCE = ""


def fetch_online(slug):
    """endoflife.date 제품 전체 목록 조회 (성공 시 [(cycle, label, eol)], 실패 시 None). 리다이렉트 추적"""
    if slug in _ONLINE_CACHE:
        return _ONLINE_CACHE[slug]
    data = None
    if HAS_URLLIB and os.environ.get("EOS_OFFLINE") != "1":
        try:
            req = Request(f"https://endoflife.date/api/{slug}.json",
                          headers={"Accept": "application/json", "User-Agent": "eos-checker/2.0"})
            with urlopen(req, timeout=5) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
            if isinstance(raw, list) and raw:
                data = [(str(x.get("cycle")), (x.get("releaseLabel") or "").replace("'__CODENAME__'", "").strip(),
                         x.get("eol")) for x in raw]
        except Exception:
            data = None
    _ONLINE_CACHE[slug] = data
    return data


def _cycle_candidates(slug, version):
    """입력 버전 → endoflife.date cycle 후보 (긴 것 우선)"""
    v = version.strip().lower()
    v = re.sub(r"^v", "", v)
    out = []
    if slug == "oracle-database":
        m = re.match(r"(\d+)(?:\.(\d+))?\s*([cgi]|ai)?", v)
        if m:
            if m.group(2) and m.group(1) in ("10", "11", "12", "9"):
                out.append(f"{m.group(1)}.{m.group(2)}")
            out.append(m.group(1))
            if m.group(1) in ("10", "11", "12"):
                out.append(m.group(1) + ".2")
        return out
    if slug == "windows-server":
        m = re.search(r"(2003|2008|2012|2016|2019|2022|2025)\s*-?\s*(r2)?", v)
        if m:
            return [f"{m.group(1)}-r2" if m.group(2) else m.group(1), m.group(1)]
    if slug == "mssqlserver":
        return [v]   # 연도(2016 등)는 releaseLabel 로 매칭
    if slug == "amazon-linux":
        if re.match(r"^20(1[0-9])\.\d+", v):
            return [re.match(r"^\d{4}\.\d+", v).group()]
        if v.startswith("2023"):
            return ["2023"]
        if re.match(r"^2(\.|$)", v):
            return ["2"]
        if re.match(r"^1(\.|$)", v):
            return ["2018.03"]
    if slug == "ibm-aix":
        m = re.match(r"^(\d)(\d)00-0*(\d+)", v)               # oslevel -s: 7200-05-03-2148 → 7.2.5
        if m:
            return [f"{m.group(1)}.{m.group(2)}.{m.group(3)}"]
        m = re.match(r"^(\d+\.\d+)\s*tl\s*0*(\d+)", v)        # 7.2 TL5 → 7.2.5
        if m:
            return [f"{m.group(1)}.{m.group(2)}"]
    parts = re.findall(r"\d+", v)
    for n in range(min(len(parts), 3), 0, -1):
        out.append(".".join(parts[:n]))
    return out


def _family_rows(slug, rows, version):
    """하위 버전을 지정하지 않은 입력(sles 15 · ubuntu 22 · AIX 7.2 · mysql 8)의 하위 주기 목록. 해당 없으면 []"""
    if slug in ("mssqlserver", "windows-server"):
        return []
    cands = _cycle_candidates(slug, version)
    if not cands:
        return []
    pre = cands[0] + "."   # 입력이 가진 가장 구체적인 버전의 하위 주기
    fam = [r for r in rows if r[0].startswith(pre)]
    return sorted(fam, key=lambda r: [int(x) for x in re.findall(r"\d+", r[0])])


def _match(slug, rows, version):
    """rows 에서 버전에 맞는 (cycle, label, eol) 반환 (정확히 일치하는 주기만; 하위 버전 미지정은 _family_rows)"""
    if slug == "mssqlserver":
        y = re.search(r"(2008|2012|2014|2016|2017|2019|2022|2025)", version)
        if y:
            cand = [r for r in rows if r[1].startswith(y.group(1))]
            sp = re.search(r"sp\s*(\d)", version, re.I)
            if sp:
                c2 = [r for r in cand if f"SP{sp.group(1)}" in r[1]]
                cand = c2 or cand
            if cand:   # 서비스팩 미지정 → 최신 SP(종료일 가장 늦은 행) 기준
                return max(cand, key=lambda r: str(r[2]))
        return None
    cmap = {r[0]: r for r in rows}
    for c in _cycle_candidates(slug, version):
        if c in cmap:
            return cmap[c]
    return None


def _judge(product, version, eol, src, cycle="", uncertain=""):
    """종료일 → (결과, EoS일자, 설명). uncertain(사유 문자열)이 있으면 일자가 불확실하므로 양호로 단정하지 않는다"""
    tag = f"{product} {version}" + (f" (주기 {cycle})" if cycle and cycle != version else "")
    note = f" - {uncertain}" if uncertain else ""
    if eol is True:
        return RESULT_BAD, "종료", f"{tag} 지원 종료 [{src}]"
    if eol is False or eol is None:
        if uncertain:
            return RESULT_MANUAL, None, f"{tag} 종료일 미확인 - 벤더 지원 정책 수동 확인{note} [{src}]"
        return RESULT_GOOD, None, f"{tag} 지원 기간 내 (종료 일자 미공지) [{src}]"
    try:
        d = datetime.date.fromisoformat(str(eol)[:10])
    except ValueError:
        return RESULT_MANUAL, str(eol), f"{tag} 종료일 형식 확인 필요({eol}) [{src}]"
    days = (d - CHECK_DATE).days
    if days < 0:
        if uncertain and -days <= UNCERTAIN_MARGIN_DAYS:
            return RESULT_MANUAL, str(d), f"{tag} EoS {d} ({-days}일 경과)로 알려져 있으나 일자 불확실{note} [{src}]"
        return RESULT_BAD, str(d), f"{tag} EoS {d} ({-days}일 경과) [{src}]"
    if days <= IMMINENT_DAYS:
        return RESULT_MANUAL, str(d), f"{tag} EoS {d} ({days}일 남음, 임박){note} [{src}]"
    if uncertain:
        return RESULT_MANUAL, str(d), f"{tag} 지원 기간 내로 알려져 있으나 EoS {d} 일자 불확실{note} [{src}]"
    return RESULT_GOOD, str(d), f"{tag} 지원 기간 내 (EoS {d}) [{src}]"


def _row_uncertain(slug, cycle, online):
    return "" if online else UNCERTAIN_SNAPSHOT.get((slug, cycle), "")


def _judge_family(product, version, slug, fam, src, online):
    """하위 주기가 여럿인 입력 → 전부 종료면 취약, 전부 지원 중이면 양호, 섞여 있으면 수동확인"""
    judged = []
    for cyc, lab, eol in fam:
        r, e, d = _judge(product, version, eol, src, lab or cyc, _row_uncertain(slug, cyc, online))
        judged.append((cyc, lab, r, e))
    results = {j[2] for j in judged}
    unit = "TL" if slug == "ibm-aix" else "하위 버전"
    brief = " / ".join(f"{j[0]}:{('EoS ' + j[3]) if j[3] else j[2]}" for j in judged[:6]) + (" 외" if len(judged) > 6 else "")
    if results == {RESULT_BAD}:
        last = max((j[3] for j in judged if j[3] and j[3][:1].isdigit()), default=None)
        return RESULT_BAD, last, f"{product} {version} {unit} 미지정이나 모든 {unit}이 지원 종료 ({brief}) [{src}]"
    if results == {RESULT_GOOD}:
        first = min((j[3] for j in judged if j[3] and j[3][:1].isdigit()), default=None)
        return RESULT_GOOD, first, f"{product} {version} {unit} 미지정이나 모든 {unit}이 지원 기간 내 ({brief}) [{src}]"
    hint = " - oslevel -s 로 TL 확인" if slug == "ibm-aix" else ""
    return RESULT_MANUAL, None, (f"{product} {version} {unit} 미지정 - {unit}별 지원 상태가 달라 판정 불가 ({brief}) - "
                                 f"정확한 버전 확인 필요{hint} [{src}]")


def _norm_name(p):
    return re.sub(r"[\s_]+", "-", p.strip().lower())


def _find_alias(p):
    """제품명 → endoflife.date 식별자: 정확 일치 → 가장 긴 별칭 단어 일치 ('oracle solaris' 가 'ol' 로 오인되지 않게 영문 경계 검사)"""
    pn = _norm_name(p)
    if p in ALIASES:
        return ALIASES[p]
    if pn in ALIASES:
        return ALIASES[pn]
    for k in sorted(ALIASES, key=len, reverse=True):
        kn = _norm_name(k)
        if re.search(r"(?<![a-z])" + re.escape(kn) + r"(?![a-z])", pn):
            return ALIASES[k]
    return None


def _find_manual(p):
    pn = _norm_name(p).replace("hpux", "hp-ux")
    if pn in MANUAL_DB:
        return pn
    for k in sorted(MANUAL_DB, key=len, reverse=True):
        if re.search(r"(?<![a-z])" + re.escape(k) + r"(?![a-z])", pn):
            return k
    return None


# IIS 버전 → 기본 탑재 Windows Server (IIS 는 별도 수명주기가 없고 호스트 Windows 지원 주기를 따름)
IIS_TO_WINDOWS = {"6.0": "2003", "7.0": "2008", "7.5": "2008 R2", "8.0": "2012", "8.5": "2012 R2"}


def _check_iis(product, version, use_api):
    v = version.strip().lower()
    m = re.search(r"(2003|2008|2012|2016|2019|2022|2025)\s*-?\s*(r2)?", v)
    if m:   # 'IIS 10.0 / Windows Server 2019' 처럼 OS 가 함께 오면 그 OS 로 판정
        win = m.group(1) + (" R2" if m.group(2) else "")
        r, e, d = check_eos("windows-server", win, use_api)
        return r, e, f"{product} {version}: IIS 는 호스트 Windows Server 지원 주기를 따름 - {d}"
    mv = re.match(r"\s*v?(\d+)(?:\.(\d+))?", v)
    if mv:
        ver = f"{mv.group(1)}.{mv.group(2) or '0'}"
        if ver in IIS_TO_WINDOWS:
            win = IIS_TO_WINDOWS[ver]
            r, e, d = check_eos("windows-server", win, use_api)
            return r, e, f"{product} {version}: Windows Server {win} 기본 탑재 버전으로 OS 지원 주기를 따름 - {d}"
        if ver == "10.0":
            return RESULT_MANUAL, None, (f"{product} {version}: IIS 10.0 은 Windows Server 2016/2019/2022/2025 에 공통 탑재되어 "
                                         f"OS 버전 없이 판정 불가 - 호스트 Windows Server 버전의 EoS 항목으로 판정")
    return RESULT_MANUAL, None, f"{product} {version}: IIS 버전을 해석할 수 없음 - 호스트 Windows Server 지원 주기로 수동 확인"


def check_eos(product, version, use_api=True):
    """EoS 판정 → (결과, EoS일자|None, 설명)"""
    global LAST_SOURCE
    p = (product or "").lower().strip()
    v = (version or "").strip()
    if not v:
        return RESULT_MANUAL, None, f"{product} 버전 미확인 - 수동 확인"
    if re.search(r"(?<![a-z])iis(?![a-z])", p):
        return _check_iis(product, v, use_api)
    slug = _find_alias(p)
    if slug == "centos" and (re.search(r"stream", v, re.I) or re.match(r"^\D*(?:9|1\d)(?!\d)", v)):
        slug = "centos-stream"   # CentOS Linux 는 8 에서 종료 - '9-stream'·'stream 9'·9 이상은 CentOS Stream
    if slug == "solaris":
        sv = re.match(r"^\s*(?:sunos\s*)?5\.(\d+)\s*$", v, re.I)   # SunOS 5.11 → Solaris 11
        if sv:
            v = sv.group(1)
        if re.fullmatch(r"\s*11\s*", v):
            return RESULT_MANUAL, None, (f"{product} 11 - Solaris 11 은 업데이트(11.4 지원 중 ~2031-11, 11.3 이하 종료)에 따라 지원 상태가 달라 "
                                         f"OS 버전 상세 필요 (pkg info entire / uname -v 로 11.x 확인)")
    if slug:
        rows, src, online = None, "", False
        if use_api:
            rows = fetch_online(slug)
            online = bool(rows)
            src = "endoflife.date 온라인 조회" if rows else ""
        if not rows:
            rows = EOL_SNAPSHOT.get(slug)
            src = f"내장 데이터 {DATA_DATE}"
        if rows:
            hit = _match(slug, rows, v)
            if hit:
                LAST_SOURCE = src
                res = _judge(product, v, hit[2], src, hit[1] or hit[0], _row_uncertain(slug, hit[0], online))
                if slug == "centos-stream" and ALIASES.get(p) == "centos":
                    res = (res[0], res[1], res[2] + " (CentOS Stream 으로 판단)")
                return res
            fam = _family_rows(slug, rows, v)
            if fam:
                LAST_SOURCE = src
                return _judge_family(product, v, slug, fam, src, online)
            return RESULT_MANUAL, None, f"{product} {v} 버전 주기 미등재 - 벤더 지원 정책 수동 확인 [{src}]"
    key = _find_manual(p)
    if key:
        db = MANUAL_DB[key]
        vv = v.lower()
        if key == "hp-ux":
            vv = re.sub(r"^b\.", "", vv)                # uname -r: B.11.31
            vv = re.sub(r"^11i\s*v", "11i v", vv)       # 11iv3 → 11i v3
            if re.fullmatch(r"11", vv):
                return RESULT_MANUAL, None, (f"{product} 11 - HP-UX 11i 은 v1(11.11)·v2(11.23)·v3(11.31)별 지원 종료일이 달라 "
                                             f"세부 버전 필요 (uname -r 의 B.11.xx 확인)")
        for k in sorted(db, key=len, reverse=True):
            if re.match(re.escape(k) + r"(?![0-9])", vv):   # 구성요소 경계 일치 ('15.1' 이 '15.10' 에 걸리지 않게)
                eol, confirmed = db[k]
                src = f"벤더 공지 수기 데이터 {DATA_DATE}"
                unc = "" if confirmed else ("종료일 미확인 (확인 필요)" if eol is None else "수기 일자 (확인 필요)")
                return _judge(product, v, eol if eol else None, src, k, unc)
        return RESULT_MANUAL, None, f"{product} {v} 버전 정보 없음 - 벤더 지원 정책 수동 확인"
    return RESULT_MANUAL, None, f"{product} {v} EoS 정보 없음 - 벤더 지원 정책 수동 확인"


def kernel_status(kernel, use_api=True):
    """리눅스 커널 버전 → 업스트림(kernel.org) 기준 지원 상태 (참고용: 배포판 커널은 배포판 지원 정책을 따름)"""
    m = re.match(r"(\d+)\.(\d+)", kernel or "")
    if not m:
        return RESULT_MANUAL, None, "커널 버전 미확인"
    r, e, d = check_eos("linux", f"{m.group(1)}.{m.group(2)}", use_api)
    return r, e, d.replace("linux ", "커널 ")


def detect_and_check(product, version):
    result, _, desc = check_eos(product, version)
    return f"{result}|{desc}"


def batch_check(items):
    return [(code,) + check_eos(product, version) for product, version, code in items]


EOL_SNAPSHOT = {   # endoflife.date /api/<제품>.json 스냅샷 (2026-09-28 수집) - (cycle, releaseLabel, eol[날짜|True=종료|False=지원중])
    # 기준: 제조사 일반(표준) 지원 종료일 — 유료 연장 지원(RHEL ELS·Ubuntu Pro/ESM·SUSE LTSS·Windows ESU·Solaris Extended 등)은 반영하지 않음
    #   예) Windows Server 2008/2008 R2 는 일반 지원 2020-01-14 종료(ESU 는 2023-01-10, Azure 는 2024-01-09 종료), 2012/2012 R2 는 ESU 도 2026-10-13 종료
    # eol=False 는 '종료 일자 미공지(지원 중)'. 일자가 불확실한 주기는 UNCERTAIN_SNAPSHOT 에 표시(수동확인으로 처리)
    # 이 스냅샷의 미래 일자는 학습 지식으로 검증할 수 없는 값을 포함하므로 중요 판정은 벤더 공지로 재확인
    "almalinux": [
        ('10', '', '2035-05-31'), ('9', '', '2032-05-31'), ('8', '', '2029-05-31'),
    ],
    "amazon-linux": [
        ('2023', '', '2029-06-30'), ('2', '', '2026-06-30'), ('2018.03', 'AMI 2018.03', '2023-12-31'),
        ('2017.09', 'AMI 2017.09', '2023-12-31'), ('2017.03', 'AMI 2017.03', '2023-12-31'), ('2016.09', 'AMI 2016.09', '2023-12-31'),
        ('2016.03', 'AMI 2016.03', '2023-12-31'), ('2015.09', 'AMI 2015.09', '2023-12-31'), ('2015.03', 'AMI 2015.03', '2023-12-31'),
        ('2014.09', 'AMI 2014.09', '2023-12-31'), ('2014.03', 'AMI 2014.03', '2023-12-31'), ('2013.09', 'AMI 2013.09', '2023-12-31'),
        ('2013.03', 'AMI 2013.03', '2023-12-31'), ('2012.09', 'AMI 2012.09', '2023-12-31'), ('2012.03', 'AMI 2012.03', '2023-12-31'),
        ('2011.09', 'AMI 2011.09', '2023-12-31'), ('2010.11', 'AMI 2010.11', '2023-12-31'),
    ],
    "apache-http-server": [
        ('2.4', '', False), ('2.2', '', '2017-07-11'), ('2.0', '', '2013-07-10'),
        ('1.3', '', '2010-02-03'),
    ],
    "centos-stream": [
        ('10', '', '2030-05-31'), ('9', '', '2027-05-31'), ('8', '', '2024-05-31'),
    ],
    "centos": [
        ('8', '', '2021-12-31'), ('7', '', '2024-06-30'), ('6', '', '2020-11-30'),
        ('5', '', '2017-03-31'),
    ],
    "cisco-ios-xe": [
        ('26.1', '', False), ('17.18', '', '2029-08-08'), ('17.17', '', '2026-07-30'),
        ('17.16', '', '2026-01-13'), ('17.15', '', '2028-09-30'), ('17.14', '', '2025-05-31'),
        ('17.13', '', '2024-12-31'), ('17.12', '', '2027-09-30'), ('17.11', '', '2024-05-14'),
        ('17.10', '', '2024-01-03'), ('17.9', '', '2026-09-30'), ('17.8', '', '2023-05-30'),
        ('17.7', '', '2023-01-30'), ('17.6', '', '2024-09-30'), ('17.5', '', '2022-05-30'),
        ('17.4', '', '2022-01-28'), ('17.3', '', '2023-09-30'), ('17.2', '', '2021-07-15'),
        ('17.1', '', '2020-12-30'), ('16.12', '', '2022-08-18'),
    ],
    "debian": [
        ('13', '', '2030-06-30'), ('12', '', '2028-06-30'), ('11', '', '2026-08-31'),
        ('10', '', '2024-06-30'), ('9', '', '2022-07-01'), ('8', '', '2020-06-30'),
        ('7', '', '2018-05-31'), ('6', '', '2016-02-29'), ('5', '', '2012-02-06'),
        ('4', '', '2010-02-15'), ('3.1', '', '2008-03-31'), ('3.0', '', '2006-06-30'),
        ('2.2', '', '2003-06-30'), ('2.1', '', '2000-10-30'), ('2.0', '', '1999-02-15'),
        ('1.3', '', '1998-12-08'), ('1.2', '', '1997-10-23'), ('1.1', '', '1996-12-12'),
    ],
    "ibm-aix": [
        ('7.3.4', '', '2028-12-31'), ('7.3.3', '', '2027-12-31'), ('7.3.2', '', '2026-11-30'),
        ('7.3.1', '', '2025-12-31'), ('7.3.0', '', '2024-12-31'), ('7.2.5', '', False),
        ('7.2.4', '', '2022-11-30'), ('7.2.3', '', '2021-09-30'), ('7.2.2', '', '2020-10-31'),
        ('7.2.1', '', '2019-11-30'), ('7.2.0', '', '2018-12-31'), ('7.1.5', '', '2023-04-30'),
        ('6.1.9', '', '2017-04-30'),
    ],
    "linux": [
        ('7.2', '', False), ('7.1', '', '2026-09-02'), ('7.0', '', '2026-06-27'),
        ('6.19', '', '2026-04-22'), ('6.18', '', '2028-12-31'), ('6.17', '', '2025-12-18'),
        ('6.16', '', '2025-10-12'), ('6.15', '', '2025-08-20'), ('6.14', '', '2025-06-10'),
        ('6.13', '', '2025-04-20'), ('6.12', '', '2028-12-31'), ('6.11', '', '2024-12-05'),
        ('6.10', '', '2024-10-10'), ('6.9', '', '2024-07-27'), ('6.8', '', '2024-05-30'),
        ('6.7', '', '2024-04-03'), ('6.6', '', '2027-12-31'), ('6.5', '', '2023-11-28'),
        ('6.4', '', '2023-09-13'), ('6.3', '', '2023-07-11'), ('6.2', '', '2023-05-17'),
        ('6.1', '', '2027-12-31'), ('6.0', '', '2023-01-12'), ('5.19', '', '2022-10-24'),
        ('5.18', '', '2022-08-21'), ('5.17', '', '2022-06-14'), ('5.16', '', '2022-04-13'),
        ('5.15', '', '2026-12-31'), ('5.14', '', '2021-11-21'), ('5.13', '', '2021-09-18'),
        ('5.12', '', '2021-07-20'), ('5.11', '', '2021-05-19'), ('5.10', '', '2026-12-31'),
        ('5.4', '', '2025-12-03'), ('4.19', '', '2024-12-05'), ('4.14', '', '2024-01-10'),
        ('4.9', '', '2023-01-07'),
    ],
    "mariadb": [
        ('13.0', '', '2026-12-31'), ('12.3', '', '2029-06-12'), ('12.2', '', '2026-05-28'),
        ('12.1', '', '2026-02-13'), ('12.0', '', '2025-11-18'), ('11.8', '', '2028-06-04'),
        ('11.7', '', '2025-05-12'), ('11.6', '', '2025-02-13'), ('11.5', '', '2024-11-21'),
        ('11.4', '', '2029-05-29'), ('11.3', '', '2024-05-29'), ('11.2', '', '2024-11-21'),
        ('11.1', '', '2024-08-21'), ('11.0', '', '2024-06-06'), ('10.11', '', '2028-02-16'),
        ('10.10', '', '2023-11-17'), ('10.9', '', '2023-08-22'), ('10.8', '', '2023-05-20'),
        ('10.7', '', '2023-02-09'), ('10.6', '', '2026-07-06'), ('10.5', '', '2025-06-24'),
        ('10.4', '', '2024-06-18'), ('10.3', '', '2023-05-25'), ('10.2', '', '2022-05-23'),
        ('10.1', '', '2020-10-17'), ('10.0', '', '2019-03-31'), ('5.5', '', '2020-04-11'),
        ('5.3', '', '2017-03-01'), ('5.2', '', '2015-11-10'), ('5.1', '', '2015-02-01'),
    ],
    "mongodb": [
        ('8.3', '', '2029-10-31'), ('8.2', '8.2 (Rapid Release)', '2026-07-31'), ('8.1', '8.1 (Rapid Release)', '2025-09-30'),
        ('8.0', '', '2029-10-31'), ('7.3', '7.3 (Rapid Release)', '2024-10-02'), ('7.2', '7.2 (Rapid Release)', '2024-03-27'),
        ('7.1', '7.1 (Rapid Release)', '2024-01-23'), ('7.0', '', '2027-08-31'), ('6.3', '6.3 (Rapid Release)', '2023-08-31'),
        ('6.2', '6.2 (Rapid Release)', '2023-04-24'), ('6.1', '6.1 (Rapid Release)', '2023-02-09'), ('6.0', '', '2025-07-31'),
        ('5.3', '5.3 (Rapid Release)', '2022-07-19'), ('5.2', '5.2 (Rapid Release)', '2022-03-23'), ('5.1', '5.1 (Rapid Release)', '2022-01-19'),
        ('5.0', '', '2024-10-31'), ('4.4', '', '2024-02-29'), ('4.2', '', '2023-04-30'),
        ('4.0', '', '2022-04-30'), ('3.6', '', '2021-04-30'), ('3.4', '', '2020-01-31'),
        ('3.2', '', '2018-09-30'), ('3.0', '', '2018-02-28'), ('2.6', '', '2016-10-31'),
        ('2.4', '', '2013-03-31'), ('2.2', '', '2014-02-28'), ('2.0', '', '2013-03-31'),
        ('1.8', '', '2012-09-30'), ('1.6', '', '2012-02-28'), ('1.4', '', '2012-09-30'),
        ('1.2', '', '2011-06-30'), ('1.0', '', '2010-08-31'),
    ],
    "mssqlserver": [
        ('17.0', '2025', '2036-01-06'), ('16.0', '2022', '2033-01-11'), ('13.0-sp3-acp', '2016 SP3 Azure Connect Pack', '2026-07-14'),
        ('13.0-sp3', '2016 SP3', '2026-07-14'), ('15.0', '2019', '2030-01-08'), ('12.0-sp3', '2014  SP3', '2024-07-09'),
        ('13.0-sp2', '2016 SP2', '2022-10-11'), ('11.0-sp4', '2012  SP4', '2022-07-12'), ('14.0', '2017', '2027-10-12'),
        ('13.0-sp1', '2016 SP1', '2019-07-09'), ('12.0-sp2', '2014  SP2', '2020-01-14'), ('13.0', '2016', '2018-01-09'),
        ('11.0-sp3', '2012  SP3', '2018-10-09'), ('12.0-sp1', '2014  SP1', '2017-10-10'), ('10.50-sp3', '2008 R2  SP3', '2019-07-09'),
        ('10.0-sp4', '2008  SP4', '2019-07-09'), ('11.0-sp2', '2012  SP2', '2017-01-10'), ('12.0', '2014', '2016-07-12'),
        ('11.0-sp1', '2012  SP1', '2015-07-14'), ('10.50-sp2', '2008 R2  SP2', '2015-10-13'), ('11.0', '2012', '2014-01-14'),
        ('10.00-sp3', '2008  SP3', '2015-10-13'), ('10.50-sp1', '2008 R2  SP1', '2013-10-08'), ('9.0-sp4', '2005  SP4', '2016-04-12'),
        ('10.00-sp2', '2008  SP2', '2012-10-09'), ('10.50-r2', '2008  R2', '2012-07-10'), ('10.00-sp1', '2008  SP1', '2011-10-11'),
        ('9.00-sp3', '2005  SP3', '2012-01-10'), ('10.00', '2008', '2010-04-13'), ('9.00-sp2', '2005  SP2', '2010-01-12'),
        ('9.0-sp1', '2005  SP1', '2008-04-08'), ('9.0', '2005', '2007-07-10'), ('8.0-sp4', '2000  SP4', '2013-04-09'),
        ('7.0-sp4', '7.0  SP4', '2011-01-11'), ('6.50-sp5a', '6.5  SP5a', '2002-01-01'), ('6.0-sp3', '6.0  SP3', '1999-03-31'),
    ],
    "mysql": [
        ('9.7', '', '2034-04-30'), ('9.6', '', '2026-04-21'), ('9.5', '', '2026-01-20'),
        ('9.4', '', '2025-10-21'), ('9.3', '', '2025-07-22'), ('9.2', '', '2025-04-15'),
        ('9.1', '', '2025-01-21'), ('9.0', '', '2024-10-15'), ('8.4', '', '2032-04-30'),
        ('8.3', '', '2024-04-30'), ('8.2', '', '2024-01-16'), ('8.1', '', '2023-10-25'),
        ('8.0', '', '2026-04-30'), ('5.7', '', '2023-10-31'), ('5.6', '', '2021-02-28'),
        ('5.5', '', '2018-12-31'),
    ],
    "nginx": [
        ('1.31', '', False), ('1.30', '', False), ('1.29', '', '2026-05-13'),
        ('1.28', '', '2026-04-14'), ('1.27', '', '2025-06-24'), ('1.26', '', '2025-04-23'),
        ('1.25', '', '2024-05-29'), ('1.24', '', '2024-04-23'), ('1.23', '', '2023-05-23'),
        ('1.22', '', '2023-04-11'), ('1.21', '', '2022-06-21'), ('1.20', '', '2022-05-24'),
        ('1.19', '', '2021-05-25'), ('1.18', '', '2021-04-20'), ('1.16', '', '2020-04-20'),
        ('1.14', '', '2019-04-23'), ('1.12', '', '2018-04-17'), ('1.10', '', '2017-04-12'),
        ('1.8', '', '2016-04-26'), ('1.6', '', '2015-04-21'), ('1.4', '', '2014-04-24'),
        ('1.2', '', '2013-04-24'), ('1.0', '', '2012-04-23'),
    ],
    "oracle-database": [
        ('23', '26ai', '2031-12-31'), ('21', '21c', '2027-07-31'), ('19', '19c', '2029-12-31'),
        ('18', '18c', '2021-06-30'), ('12.2', '12c Release 2', '2022-03-31'), ('12.1', '12c Release 1', '2018-07-31'),
        ('11.2', '11g Release 2', '2015-01-31'), ('11.1', '11g Release 1', '2012-08-31'), ('10.2', '10g Release 2', '2010-07-31'),
        ('10.1', '10g Release 1', '2009-01-31'), ('9.2', '9i Release 2', '2007-07-31'), ('9.0', '9i Release 1', '2003-12-31'),
    ],
    "oracle-linux": [
        ('10', '', '2035-06-30'), ('9', '', '2032-06-30'), ('8', '', '2029-07-31'),
        ('7', '', '2024-12-31'), ('6', '', '2021-03-31'),
    ],
    "postgresql": [
        ('18', '', '2030-11-14'), ('17', '', '2029-11-08'), ('16', '', '2028-11-09'),
        ('15', '', '2027-11-11'), ('14', '', '2026-11-12'), ('13', '', '2025-11-13'),
        ('12', '', '2024-11-21'), ('11', '', '2023-11-09'), ('10', '', '2022-11-10'),
        ('9.6', '', '2021-11-11'), ('9.5', '', '2021-02-11'), ('9.4', '', '2020-02-13'),
        ('9.3', '', '2018-11-08'), ('9.2', '', '2017-11-09'), ('9.1', '', '2016-10-27'),
        ('9.0', '', '2015-10-08'), ('8.4', '', '2014-07-24'), ('8.3', '', '2013-02-07'),
        ('8.2', '', '2011-12-05'), ('8.1', '', '2010-11-08'), ('8.0', '', '2010-10-01'),
        ('7.4', '', '2010-10-01'), ('7.3', '', '2007-11-27'), ('7.2', '', '2007-02-04'),
        ('7.1', '', '2006-04-13'), ('7.0', '', '2005-05-08'), ('6.5', '', '2004-06-09'),
        ('6.4', '', '2003-10-30'), ('6.3', '', '2003-03-01'),
    ],
    "redis": [
        ('8.10', '', False), ('8.8', '', False), ('8.6', '', False),
        ('8.4', '', False), ('8.2', '', '2030-09-01'), ('8.0', '', '2026-12-01'),
        ('7.4', '', '2029-12-01'), ('7.2', '', '2029-12-01'), ('7.0', '', '2024-07-29'),
        ('6.2', '', '2027-04-01'), ('6.0', '', '2022-05-31'), ('5.0', '', '2022-04-27'),
    ],
    "rhel": [
        ('10', '', '2035-05-31'), ('9', '', '2032-05-31'), ('8', '', '2029-05-31'),
        ('7', '', '2024-06-30'), ('6', '', '2020-11-30'), ('5', '', '2017-03-31'),
        ('4', '', '2012-02-29'),
    ],
    "rocky-linux": [
        ('10', '', '2035-05-31'), ('9', '', '2032-05-31'), ('8', '', '2029-05-31'),
    ],
    "sles": [
        ('16.0', '', '2027-11-30'), ('15.7', '', '2031-07-31'), ('15.6', '', '2025-12-31'),
        ('15.5', '', '2024-12-31'), ('15.4', '', '2023-12-31'), ('15.3', '', '2022-12-31'),
        ('15.2', '', '2021-12-31'), ('12.5', '', '2024-10-31'), ('15.1', '', '2021-01-31'),
        ('12.4', '', '2020-06-30'), ('15.0', '', '2019-12-31'), ('12.3', '', '2019-06-30'),
        ('12.2', '', '2018-03-31'), ('12.1', '', '2017-05-31'), ('11.4', '', '2019-03-31'),
        ('12.0', '', '2016-06-30'), ('11.3', '', '2016-01-31'), ('11.2', '', '2014-01-31'),
        ('10.4', '', '2013-07-31'), ('11.1', '', '2012-08-31'), ('10.3', '', '2011-10-11'),
        ('11.0', '', '2010-12-31'), ('10.2', '', '2010-04-11'), ('10.1', '', '2008-11-30'),
        ('10.0', '', '2007-12-31'),
    ],
    "solaris": [
        ('11.4', '', '2031-11-01'), ('11.3', '', '2021-01-01'), ('11.2', '', True),
        ('11.1', '', True), ('10', '', '2018-01-01'),   # '11' 단독 행 없음: 11.4 만 지원 중(Premier ~2031-11), 11.3 이하 종료 - 주 버전만 오면 수동확인
        ('9', '', '2011-10-01'), ('8', '', '2009-03-01'),
    ],
    "tomcat": [
        ('11.0', '', False), ('10.1', '', False), ('10.0', '', '2022-10-31'),
        ('9.0', '', '2027-03-31'), ('8.5', '', '2024-03-31'), ('8.0', '', '2018-06-30'),
        ('7', '', '2021-03-31'), ('6', '', '2016-12-31'), ('5', '', '2012-09-30'),
    ],
    "ubuntu": [
        ('26.04', '', '2031-05-29'), ('25.10', '', '2026-07-01'), ('25.04', '', '2026-01-17'),
        ('24.10', '', '2025-07-10'), ('24.04', '', '2029-05-31'), ('23.10', '', '2024-07-12'),
        ('23.04', '', '2024-01-20'), ('22.10', '', '2023-07-20'), ('22.04', '', '2027-06-01'),
        ('21.10', '', '2022-07-14'), ('21.04', '', '2022-01-20'), ('20.10', '', '2021-07-22'),
        ('20.04', '', '2025-05-31'), ('19.10', '', '2020-07-06'), ('19.04', '', '2020-01-23'),
        ('18.10', '', '2019-07-18'), ('18.04', '', '2023-05-31'), ('17.10', '', '2018-07-19'),
        ('17.04', '', '2018-01-13'), ('16.10', '', '2017-07-20'), ('16.04', '', '2021-04-02'),
        ('15.10', '', '2016-07-28'), ('15.04', '', '2016-02-04'), ('14.10', '', '2015-07-23'),
        ('14.04', '', '2019-04-02'), ('13.10', '', '2014-07-17'), ('13.04', '', '2014-01-27'),
        ('12.10', '', '2014-05-16'), ('12.04', '', '2017-04-28'), ('11.10', '', '2013-05-09'),
        ('11.04', '', '2012-10-28'), ('10.10', '', '2012-04-10'), ('10.04', '', '2013-05-09'),
        ('9.10', '', '2011-04-30'), ('9.04', '', '2010-10-23'), ('8.10', '', '2010-04-30'),
        ('8.04', '', '2013-05-09'), ('7.10', '', '2009-04-18'), ('7.04', '', '2008-10-19'),
        ('6.10', '', '2008-04-26'), ('6.06', '', '2011-06-01'), ('5.10', '', '2007-04-13'),
        ('5.04', '', '2006-10-31'), ('4.10', '', '2006-04-30'),
    ],
    "windows-server": [
        ('2025', '', '2034-11-14'), ('23h2-ac', 'Windows Server 23H2 AC', '2026-05-12'), ('2022', '', '2031-10-14'),
        ('20h2-sac', 'Windows Server 20H2 SAC', '2022-08-09'), ('2004-sac', 'Windows Server 2004 SAC', '2021-12-14'), ('1909-sac', 'Windows Server 1909 SAC', '2021-05-11'),
        ('1903-sac', 'Windows Server 1903 SAC', '2020-12-08'), ('1809-sac', 'Windows Server 1809 SAC', '2020-11-10'), ('2019', '', '2029-01-09'),
        ('1803-sac', 'Windows Server 1803 SAC', '2019-11-12'), ('1709-sac', 'Windows Server 1709 SAC', '2019-04-09'), ('2016', '', '2027-01-12'),
        ('2012-r2', 'Windows Server 2012 R2', '2023-10-10'), ('2012', '', '2023-10-10'), ('2008-r2', 'Windows Server 2008 R2', '2020-01-14'),
        ('2008', 'Windows Server 2008', '2020-01-14'), ('2008-r2-sp1', 'Windows Server 2008 R2 SP1', '2020-01-14'),
        ('2008-sp2', 'Windows Server 2008 SP2', '2020-01-14'), ('2003-sp2', 'Windows Server 2003 SP2', '2015-07-14'), ('2003-sp1', 'Windows Server 2003 SP1', '2009-04-14'),
        ('2003', '', '2007-04-10'), ('2000', '', '2010-07-13'),
    ],
}


# ================================================================
# CLI
# ================================================================
if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--no-api"]
    use_api = "--no-api" not in sys.argv
    if len(args) < 2:
        print("사용법: python eos_checker.py [--no-api] <제품> <버전>")
        print("  예) mysql 8.0.46 / postgresql 13.22 / amazon-linux 2 / rhel 7.9 / mssql 2016 / tomcat 9.0.85 / windows-server 2012r2 / centos 9-stream / iis 8.5")
        print("=" * 70)
        print(f"  EoS 현황 (판정 기준일 {CHECK_DATE}, 내장 데이터 {DATA_DATE}) - 최근 종료·임박 주기")
        print("=" * 70)
        rows = []
        for slug, lst in EOL_SNAPSHOT.items():
            for cyc, lab, eol in lst:
                if isinstance(eol, str):
                    d = datetime.date.fromisoformat(eol[:10])
                    if datetime.date(2024, 1, 1) <= d <= CHECK_DATE + datetime.timedelta(days=365):
                        rows.append((d, slug, lab or cyc))
        for d, slug, c in sorted(rows, reverse=True):
            flag = "종료" if d < CHECK_DATE else "예정"
            print(f"  [{flag}] {slug:20} {c:28} {d}")
        sys.exit(0)
    r, e, d = check_eos(args[0], args[1], use_api)
    print(f"제품:   {args[0]} {args[1]}")
    print(f"결과:   {r}")
    print(f"EoS:    {e or 'N/A'}")
    print(f"설명:   {d}")
