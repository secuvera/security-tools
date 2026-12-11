#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 secuvera GmbH
"""
AhoIIS Remote (ahoiis_remote.py) - by secuvera GmbH - https://github.com/secuvera/security-tools
Developed by secuvera GmbH with AI assistance (Claude, Anthropic); reviewed and tested by secuvera.
Full legal notice, data and AI transparency statement: DISCLAIMER.md

External, non-invasive check for three IIS / ASP.NET vulnerabilities
and the typical weaknesses of internet-facing IIS and Exchange servers.

  * NemesIIS          CVE-2026-142748  ASP.NET / .NET Framework, unauthenticated code execution
  * iis2bleed         CVE-2026-145705  HTTP.sys memory disclosure (HTTP/2, HTTP/3)
  * IIS path bypass   CVE-2026-105519  access bypass for ASP.NET forms authentication

What it does (only normal requests and TLS handshakes, about 60-75 per target):
  - TLS: protocol, ALPN (HTTP/2), HTTP/3 advertisement, legacy TLS 1.0/1.1, certificate
  - detects IIS, classic ASP.NET and whether ASP.NET handles arbitrary .aspx paths (attack path of NemesIIS)
  - detects Exchange (OWA, EWS, ActiveSync, Autodiscover, ECP, MAPI, RPC, OAB, remote PowerShell),
    reads the Exchange build from OWA and rates it (supported / outdated / end of support)
  - reads the public NTLM challenge (like nmap http-ntlm-info): internal host / domain names and the
    Windows build -> tells you which update the server needs
  - finds forms-authentication logins on ~40 typical login paths (precondition CVE-2026-105519), other IIS apps,
    information leaks,
    detailed error pages, Basic authentication, published admin endpoints, Exchange back-end port 444
  - optional (--shortname): 8.3 short-name difference test

What it does NOT do:
  - no exploit requests, no injected code, no range requests, no bypass attempts, no logins
  - it cannot see the patch level of Windows / .NET. Run AhoIIS Local (Start-AhoIISLocal.ps1) on the server.

Use only against systems you are authorized to test. Python >= 3.8, standard library only.

DISCLAIMER: provided by secuvera GmbH "as is", without warranty of any kind. Use only on systems you own or are
explicitly authorized to test - unauthorized testing may be illegal under the laws that apply to you. The tool only
starts after you actively confirm that you are authorized. To the extent permitted by law, secuvera GmbH accepts no
liability for damage or consequences arising from its use. Results are indications, not a guarantee of security.
"""

import argparse
import base64
import csv
import html
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import struct
import sys
import tempfile
import textwrap
import threading
import time
import uuid
import warnings
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

warnings.filterwarnings("ignore", category=DeprecationWarning)   # TLS 1.0/1.1 probes

TOOL = "AhoIIS Remote"
VERSION = "1.0"
RELEASED = "2026-12-11"          # release date of this version
DATA_AS_OF = "2026-12-11"        # state of the build / KB tables
VENDOR = "secuvera GmbH"
REPO_URL = "https://github.com/secuvera/security-tools"
TOOLKIT_URL = REPO_URL + "/tree/main/ahoiis"
LOCAL_TOOL = "AhoIIS Local"
LOCAL_CHECK = "Start-AhoIISLocal.ps1"
DISCLAIMER = ("Provided by secuvera GmbH \"as is\", without warranty. Use only on systems you own or are explicitly "
              "authorized to test - unauthorized testing may be illegal under the laws that apply to you. "
              "No liability for damage or consequences of its use, to the extent permitted by law. Results are "
              "indications, not a guarantee of security.")
UA = f"Mozilla/5.0 (compatible; AhoIIS-Remote/{VERSION}; +{REPO_URL})"
BODY_LIMIT = 128 * 1024

EXCHANGE_PATHS = [
    ("OWA", "/owa/auth/logon.aspx"),
    ("OWA", "/owa/"),
    ("EWS", "/EWS/Exchange.asmx"),
    ("ActiveSync", "/Microsoft-Server-ActiveSync"),
    ("Autodiscover", "/autodiscover/autodiscover.xml"),
    ("ECP", "/ecp/"),
    ("MAPI", "/mapi/"),
    ("RPC", "/rpc/rpcproxy.dll"),
    ("OAB", "/OAB/"),
    ("PowerShell", "/PowerShell/"),
]
EXCHANGE_HEADERS = ("x-feserver", "x-beserver", "x-owa-version", "x-calculatedbetarget", "x-diaginfo",
                    "x-owa-diagnosticsid", "x-ms-diagnostics")
OTHER_APPS = {
    "RD Web Access": "/RDWeb/Pages/",
    "SharePoint": "/_layouts/15/start.aspx",
    "WSUS": "/ClientWebService/client.asmx",
    "Citrix StoreFront": "/Citrix/StoreWeb/",
}
# Typical login pages of classic ASP.NET applications (CVE-2026-105519 bypasses ASP.NET forms authentication).
# IIS is case-insensitive, so each path appears once. Own paths: --login-paths <file>.
LOGIN_PATHS: List[Tuple[str, str]] = [
    # generic ASP.NET WebForms / MVC
    ("/login.aspx", ""), ("/logon.aspx", ""), ("/signin.aspx", ""), ("/default.aspx", ""),
    ("/Account/Login.aspx", ""), ("/Account/Login", "MVC"), ("/Account/LogOn", "MVC"), ("/Login", ""),
    ("/admin/", ""), ("/admin/login.aspx", ""), ("/admin/default.aspx", ""), ("/administrator/", ""),
    ("/Admin/Login", "MVC"), ("/manage/", ""), ("/manager/login.aspx", ""), ("/backend/", ""),
    ("/portal/", ""), ("/portal/login.aspx", ""), ("/secure/", ""), ("/secure/login.aspx", ""),
    ("/members/", ""), ("/members/login.aspx", ""), ("/intranet/", ""), ("/extranet/", ""),
    ("/webadmin/", ""), ("/cms/", ""), ("/cms/login.aspx", ""), ("/dashboard/", ""),
    ("/Users/Login.aspx", ""), ("/auth/login.aspx", ""), ("/customer/login.aspx", ""), ("/partner/", ""),
    # products built on ASP.NET forms authentication
    ("/RDWeb/Pages/en-US/login.aspx", "RD Web Access"),
    ("/_forms/default.aspx", "SharePoint forms login"),
    ("/_login/default.aspx", "SharePoint login selector"),
    ("/CMSPages/logon.aspx", "Kentico"),
    ("/sitecore/login", "Sitecore"),
    ("/util/login.aspx", "Optimizely / Episerver"),
    ("/Sitefinity/", "Sitefinity"),
    ("/umbraco/", "Umbraco"),
    ("/WorkArea/login.aspx", "Ektron"),
    ("/Users/Account/LogOn", "Orchard"),
    # ASP.NET pages that ship with Exchange and are reachable without a login
    ("/owa/auth/expiredpassword.aspx", "Exchange password change page"),
    ("/owa/auth/logoff.aspx", "Exchange OWA logoff"),
    ("/ecp/default.aspx", "Exchange admin center"),
    ("/aspnet_client/", "ASP.NET client files (Default Web Site)"),
]
ASPNET_ERROR_MARKERS = ["Server Error in '/' Application", "Serverfehler in der Anwendung"]
ASPNET_BODY_MARKERS = ASPNET_ERROR_MARKERS + ["System.Web", "ASP.NET is configured", "__VIEWSTATE",
                                              "aspxerrorpath", "Runtime Error"]
YSOD_DETAIL_MARKERS = ["Stack Trace", "Stapelüberwachung", "Source Error", "Quellfehler", "Version Information:",
                       "Versionsinformationen:"]
IIS_BODY_MARKERS = ["Microsoft-IIS", "IIS Windows Server", "HTTP Error 404.0", "HTTP-Fehler 404.0",
                    "The resource you are looking for has been removed", "IIS 10.0 Detailed Error",
                    "Internet Information Services"]
OWA_BUILD_RE = re.compile(r"/owa/(?:auth/)?(1[45]\.\d+\.\d+(?:\.\d+)?)/", re.I)

# Known Exchange Server SE builds (newest last). Newer builds may exist - verify against Microsoft's list.
EXCHANGE_BUILDS = [   # (build, name, release, KB) - sources: Microsoft build list, Exchange team blog
    ("15.2.2562.17", "RTM", "Jul 2025", "KB5047155"),
    ("15.2.2562.20", "RTM SU1", "Aug 2025", "KB5063224"),
    ("15.2.2562.27", "RTM HU2", "Sep 2025", "KB5066373"),
    ("15.2.2562.29", "RTM SU3/SU4", "Oct/Dec 2025", "KB5066366 / KB5071876"),
    ("15.2.2562.37", "RTM SU5", "Feb 2026", "KB5074992"),
    ("15.2.2562.41", "RTM HU6", "May 2026", "KB5081755"),
    ("15.2.2562.43", "RTM SU7", "Jun 2026", "KB5094139"),
    ("15.2.2562.45", "RTM Jul26SU", "Jul 2026", "KB5103212"),
    ("15.2.2562.49", "RTM Sep26SU", "Sep 2026", "KB5121608"),
    ("15.2.2562.56", "RTM Oct26SU", "Oct 2026", "KB5128895"),
    ("15.2.2562.57", "RTM Nov26SU", "Nov 2026", "KB5133453"),
    ("15.2.2562.58", "RTM Dec26SU (SU13)", "Dec 2026", "KB5133455"),
    ("15.2.2956.6", "CU1 Dec26SU", "Dec 2026", "KB5133456"),
]
EXCHANGE_BUILD_LIST = "https://learn.microsoft.com/exchange/new-features/build-numbers-and-release-dates"

# Windows build -> name and fixed build for CVE-2026-105519 (out-of-band update 2026-12-10)
WINDOWS = {
    14393: ("Windows Server 2016 / Windows 10 1607", "14393.9784", "KB5143581"),
    17763: ("Windows Server 2019 / Windows 10 1809", "17763.9625", "KB5143582"),
    19044: ("Windows 10 21H2", "19044.7943", "KB5143583"),
    19045: ("Windows 10 22H2", "19045.7943", "KB5143583"),
    20348: ("Windows Server 2022", "20348.6019", "KB5143584"),
    26100: ("Windows Server 2025 / Windows 11 24H2", "26100.34034 (Server) / 26100.10251 (Client)",
            "KB5143580 (Server) / KB5143579 (Client)"),
    26200: ("Windows 11 25H2", "26200.10251", "KB5143579"),
    26300: ("Windows 11", "26300.10251", "KB5143579"),
    28000: ("Windows Server / Windows 11 (28000)", "28000.3782", "KB5143578"),
    9600: ("Windows Server 2012 R2 / Windows 8.1", "-", "out of support"),
    9200: ("Windows Server 2012", "-", "out of support"),
    7601: ("Windows Server 2008 R2 / Windows 7", "-", "out of support"),
}

SEV_ORDER = {"HIGH": 0, "CHECK": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
CVE_URL = "https://msrc.microsoft.com/update-guide/vulnerability/"


# --------------------------------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------------------------------
@dataclass
class Finding:
    severity: str
    title: str
    detail: str = ""
    fix: str = ""
    local: bool = False      # covered by the local check -> no separate recommended action


@dataclass
class Result:
    target: str
    scheme: str = ""
    host: str = ""
    port: int = 0
    reachable: bool = False
    error: str = ""
    tls_version: str = ""
    alpn: str = ""
    http3_advertised: bool = False
    legacy_tls: Dict[str, str] = field(default_factory=dict)
    cert: Dict[str, str] = field(default_factory=dict)
    server_header: str = ""
    iis_detected: bool = False
    httpapi_detected: bool = False
    iis_hints: List[str] = field(default_factory=list)
    aspnet_hints: List[str] = field(default_factory=list)
    root_aspnet: bool = False
    exchange_detected: bool = False
    exchange_hints: List[str] = field(default_factory=list)
    exchange_endpoints: List[str] = field(default_factory=list)
    exchange_build: str = ""
    exchange_product: str = ""
    ntlm: Dict[str, str] = field(default_factory=dict)
    windows: str = ""
    apps_detected: List[str] = field(default_factory=list)
    forms_hints: List[str] = field(default_factory=list)
    forms_paths: List[str] = field(default_factory=list)
    login_checked: int = 0
    path_filter: bool = False
    backend_names: List[str] = field(default_factory=list)
    good: List[str] = field(default_factory=list)
    version_sources: List[str] = field(default_factory=list)
    basic_auth: List[str] = field(default_factory=list)
    leaks: List[str] = field(default_factory=list)
    extra_ports: Dict[str, str] = field(default_factory=dict)
    shortname_tested: bool = False
    shortname_hint: str = ""
    nemesiis: str = ""
    iis2bleed: str = ""
    cve105519: str = ""
    findings: List[Finding] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    requests: int = 0


# --------------------------------------------------------------------------------------------------
# Network
# --------------------------------------------------------------------------------------------------
def make_ctx(alpn: Optional[List[str]] = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False          # test systems often use self-signed certificates
    ctx.verify_mode = ssl.CERT_NONE
    if alpn:
        ctx.set_alpn_protocols(alpn)
    return ctx


class SNIHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection with a freely chosen SNI name (testing an IP with a host name)."""

    def __init__(self, host: str, port: int, sni: str, timeout: float):
        super().__init__(host, port, timeout=timeout, context=make_ctx())
        self._sni = sni

    def connect(self):
        sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = make_ctx().wrap_socket(sock, server_hostname=self._sni)


def http_req(scheme: str, host: str, port: int, path: str, timeout: float, host_header: str, sni: str,
             method: str = "GET", extra: Optional[Dict[str, str]] = None) -> Tuple[int, Dict[str, str], str]:
    if scheme == "https":
        conn = SNIHTTPSConnection(host, port, sni, timeout)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host_header)
        conn.putheader("User-Agent", UA)
        conn.putheader("Accept", "text/html,application/xhtml+xml,*/*")
        for k, v in (extra or {}).items():
            conn.putheader(k, v)
        conn.putheader("Connection", "close")
        conn.endheaders()
        resp = conn.getresponse()
        headers: Dict[str, str] = {}
        for k, v in resp.getheaders():
            k = k.lower()
            headers[k] = f"{headers[k]}, {v}" if k in headers else v
        body = resp.read(BODY_LIMIT).decode("utf-8", "replace") if method != "HEAD" else ""
        return resp.status, headers, body
    finally:
        conn.close()


def tls_handshake(host: str, port: int, sni: str, timeout: float):
    """ALPN, protocol version and certificate (DER)."""
    ctx = make_ctx(["h2", "http/1.1"])
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=sni) as tls:
            return (tls.selected_alpn_protocol() or "none"), (tls.version() or ""), tls.getpeercert(binary_form=True)


def cert_info(der: bytes, host: str, port: int, sni: str, timeout: float) -> Dict[str, str]:
    info: Dict[str, str] = {}
    try:   # decode with the stdlib (CPython helper); fails silently on other interpreters
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
            name = f.name
        try:
            d = ssl._ssl._test_decode_cert(name)  # type: ignore[attr-defined]
        finally:
            os.unlink(name)
        subj = dict(x[0] for x in d.get("subject", ()))
        iss = dict(x[0] for x in d.get("issuer", ()))
        info["subject"] = subj.get("commonName", "")
        info["issuer"] = iss.get("commonName", iss.get("organizationName", ""))
        info["san"] = ", ".join(v for k, v in d.get("subjectAltName", ()) if k in ("DNS", "IP Address"))
        info["not_after"] = d.get("notAfter", "")
        if info["not_after"]:
            exp = ssl.cert_time_to_seconds(info["not_after"])
            info["days_left"] = str(int((exp - time.time()) // 86400))
    except Exception as e:  # noqa: BLE001
        info["decode_error"] = str(e)[:80]
    try:   # is the chain trusted and does the name match?
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni):
                info["trusted"] = "yes"
    except ssl.SSLCertVerificationError as e:
        info["trusted"] = f"no ({e.verify_message})"
    except Exception as e:  # noqa: BLE001
        info["trusted"] = f"unknown ({str(e)[:60]})"
    return info


def legacy_tls(host: str, port: int, sni: str, timeout: float) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for label, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = ver
            ctx.maximum_version = ver
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            out[label] = "not testable (local OpenSSL)"
            continue
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=sni):
                    out[label] = "accepted"
        except ssl.SSLError as e:
            msg = str(e)
            if "NO_PROTOCOLS_AVAILABLE" in msg or "no protocols available" in msg:
                out[label] = "not testable (local OpenSSL)"
            else:
                out[label] = "rejected"
        except (ConnectionError, socket.timeout, OSError):
            out[label] = "rejected"
    return out


def tcp_tls_open(host: str, port: int, sni: str, timeout: float) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            try:
                with make_ctx().wrap_socket(sock, server_hostname=sni):
                    return "open (TLS)"
            except ssl.SSLError:
                return "open (no TLS)"
    except (ConnectionError, socket.timeout, OSError):
        return "closed / filtered"


# --------------------------------------------------------------------------------------------------
# NTLM challenge (public information, no credentials)
# --------------------------------------------------------------------------------------------------
NTLM_FLAGS = 0x00000001 | 0x00000002 | 0x00000004 | 0x00000200 | 0x00008000 | 0x00080000 | 0x00800000 \
    | 0x02000000 | 0x20000000 | 0x80000000


def ntlm_negotiate() -> str:
    msg = b"NTLMSSP\x00" + struct.pack("<II", 1, NTLM_FLAGS) + b"\x00" * 16 + bytes([10, 0]) + struct.pack("<H", 0) \
        + b"\x00\x00\x00\x0f"
    return base64.b64encode(msg).decode()


def ntlm_parse(b64: str) -> Dict[str, str]:
    raw = base64.b64decode(b64)
    if raw[:8] != b"NTLMSSP\x00" or struct.unpack("<I", raw[8:12])[0] != 2:
        return {}
    out: Dict[str, str] = {}
    tlen, _, toff = struct.unpack("<HHI", raw[12:20])
    flags = struct.unpack("<I", raw[20:24])[0]
    if tlen and toff + tlen <= len(raw):
        out["target"] = raw[toff:toff + tlen].decode("utf-16-le", "replace")
    ilen, _, ioff = struct.unpack("<HHI", raw[40:48])
    names = {1: "netbios_computer", 2: "netbios_domain", 3: "dns_computer", 4: "dns_domain", 5: "dns_forest"}
    pos, end = ioff, ioff + ilen
    while pos + 4 <= min(end, len(raw)):
        av_id, av_len = struct.unpack("<HH", raw[pos:pos + 4])
        if av_id == 0:
            break
        if av_id in names:
            out[names[av_id]] = raw[pos + 4:pos + 4 + av_len].decode("utf-16-le", "replace")
        pos += 4 + av_len
    if flags & 0x02000000 and len(raw) >= 56 and ioff >= 56:
        major, minor, bld = raw[48], raw[49], struct.unpack("<H", raw[50:52])[0]
        out["os_version"] = f"{major}.{minor}.{bld}"
        out["os_build"] = str(bld)
    return out


# --------------------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------------------
def parse_target(raw: str) -> Tuple[str, str, int]:
    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw
    u = urlsplit(raw)
    scheme = (u.scheme or "https").lower()
    host = u.hostname or ""
    port = u.port or (443 if scheme == "https" else 80)
    return scheme, host, port


def vtuple(v: str) -> Tuple[int, ...]:
    try:
        return tuple(int(x) for x in v.split("."))
    except ValueError:
        return ()


def classify_exchange(build: str) -> Tuple[str, str, str]:
    """-> (product text, state: current / newer / outdated / eos / unknown, newest build of the same branch)"""
    p = vtuple(build)
    if not p:
        return "", "unknown", ""
    if p[:2] == (15, 2) and len(p) >= 3 and p[2] >= 2562:
        known = {vtuple(b): (n, d, kb) for b, n, d, kb in EXCHANGE_BUILDS}
        branch = [e for e in EXCHANGE_BUILDS if vtuple(e[0])[:3] == p[:3]]
        if p in known:
            n, d, kb = known[p]
            label = f"Exchange Server SE {n} ({d}, {kb})"
        else:
            label = "Exchange Server SE"
        if branch:
            newest = branch[-1]
            if len(p) >= 4 and p < vtuple(newest[0]):
                return label, "outdated", f"{newest[0]} = {newest[1]}, {newest[2]}, {newest[3]}"
            return label, ("current" if p in known else "newer"), ""
        newest_all = max(vtuple(e[0]) for e in EXCHANGE_BUILDS)
        return label, ("newer" if p > newest_all else "unknown"), ""
    if p[:2] == (15, 2):
        return "Exchange Server 2019 (end of support October 2025)", "eos", ""
    if p[:2] == (15, 1):
        return "Exchange Server 2016 (end of support October 2025)", "eos", ""
    if p[:2] == (15, 0):
        return "Exchange Server 2013 (end of support)", "eos", ""
    if p[0] == 14:
        return "Exchange Server 2010 (end of support)", "eos", ""
    return "", "unknown", ""


# --------------------------------------------------------------------------------------------------
# Check one target
# --------------------------------------------------------------------------------------------------
def list_paths() -> None:
    """--list-paths: shows every path and port the tool checks, without sending anything."""
    def block(title: str, rows: List[Tuple[str, str]]) -> None:
        print(f"\n  {title}")
        for path, label in rows:
            print(f"    {path:<44} {label}")
    print(f"{TOOL} {VERSION} - everything that is checked per target (only GET/OPTIONS requests and TLS handshakes)")
    block("Basics", [("TLS handshake", "protocol, ALPN (HTTP/2), certificate, TLS 1.0 / 1.1"), ("/", "start page, headers, Alt-Svc (HTTP/3)"),
                     ("/<random>.aspx + /<random>.html", "does ASP.NET answer on arbitrary .aspx paths?")])
    block("Exchange endpoints (skip: --no-exchange)", [(pth, lbl) for lbl, pth in EXCHANGE_PATHS])
    block("Other IIS applications (skip: --no-apps)", [(pth, lbl) for lbl, pth in OTHER_APPS.items()])
    block(f"Login paths - forms authentication, CVE-2026-105519 ({len(LOGIN_PATHS)}, skip: --no-login, "
          f"add own: --login-paths <file>)", [(pth, lbl or "generic") for pth, lbl in LOGIN_PATHS])
    block("NTLM (skip: --no-ntlm)", [("first 1-2 endpoints that offer NTLM", "negotiate message only, no credentials")])
    block("Extra ports when Exchange is found (skip: --no-extra-ports)", [("TCP 444", "Exchange back end (TLS handshake only)"),
                                                                       ("http://<host>/owa/", "plain HTTP / redirect")])
    block("Optional (--shortname)", [("/*~1*/a.aspx  (GET + OPTIONS)", "8.3 short-name difference test")])
    print()


def check_target(raw: str, args) -> Result:
    r = Result(target=raw.strip())
    r._no_login = args.no_login  # type: ignore[attr-defined]
    try:
        r.scheme, r.host, r.port = parse_target(raw)
    except ValueError as e:
        r.error = f"invalid target: {e}"
        return r
    if not r.host:
        r.error = "invalid target"
        return r

    name = args.host or args.sni or r.host
    host_header = name if r.port in (80, 443) else f"{name}:{r.port}"
    sni = args.sni or args.host or r.host
    t = args.timeout
    seen = set()
    unusual: List[str] = []     # answers / errors the checks do not cover -> reported, never silently dropped
    progress = getattr(args, "progress", None)

    def stage(label: str):
        if progress:
            progress.update(r.target, label, r.requests)

    auth_offers: Dict[str, str] = {}

    def req(path: str, method: str = "GET", extra: Optional[Dict[str, str]] = None):
        if args.delay:
            time.sleep(args.delay)
        r.requests += 1
        try:
            res = http_req(r.scheme, r.host, r.port, path, t, host_header, sni, method, extra)
        except Exception as e:  # noqa: BLE001
            unusual.append(f"{method} {path}: no answer ({type(e).__name__}) - not checked")
            raise
        if res[0] >= 500 or res[0] < 100:
            unusual.append(f"{method} {path}: HTTP {res[0]} - an answer this tool does not interpret, check manually")
        return res

    def note(lst: List[str], key, text: str) -> bool:
        if key in seen:
            return False
        seen.add(key)
        lst.append(text)
        return True

    def scan(st: int, hdrs: Dict[str, str], text: str, where: str):
        sv = hdrs.get("server", "")
        if "microsoft-iis" in sv.lower():
            r.iis_detected = True
            note(r.iis_hints, ("server", sv), f"Server: {sv.strip()} (first at {where})")
        if "microsoft-httpapi" in sv.lower():
            r.httpapi_detected = True
            note(r.iis_hints, ("server", sv), f"Server: {sv.strip()} - HTTP.sys answers directly (first at {where})")
        for m in IIS_BODY_MARKERS:
            if m in text:
                r.iis_detected = True
                note(r.iis_hints, ("iis", m), f"IIS page/marker '{m}' (first at {where})")
                break
        xpb = hdrs.get("x-powered-by", "")
        if "asp.net" in xpb.lower():
            note(r.aspnet_hints, ("xpb", xpb), f"X-Powered-By: {xpb} (first at {where})")
        for hname in ("x-aspnet-version", "x-aspnetmvc-version"):
            if hname in hdrs:
                if note(r.aspnet_hints, (hname, hdrs[hname]), f"{hname}: {hdrs[hname]} (first at {where})"):
                    r.leaks.append(f"{hname}: {hdrs[hname]}")
        ck = hdrs.get("set-cookie", "")
        for c in ("ASP.NET_SessionId", "__RequestVerificationToken"):
            if c.lower() in ck.lower():
                note(r.aspnet_hints, ("cookie", c), f"cookie {c} (first at {where})")
        for m in ASPNET_BODY_MARKERS:
            if m in text:
                note(r.aspnet_hints, ("aspbody", m), f"page content '{m}' (first at {where})")
                break
        if any(m in text for m in ASPNET_ERROR_MARKERS) and any(m in text for m in YSOD_DETAIL_MARKERS):
            note(r.leaks, ("ysod",), f"detailed ASP.NET error page (stack trace / version info) at {where}")
        for hname in ("x-feserver", "x-beserver"):
            if hname in hdrs and hdrs[hname].strip() and hdrs[hname].strip() not in r.backend_names:
                r.backend_names.append(hdrs[hname].strip())
        for hname in EXCHANGE_HEADERS:
            if hname in hdrs:
                r.exchange_detected = True
                if note(r.exchange_hints, ("ex", hname), f"{hname}: {hdrs[hname][:80]} (first at {where})") \
                        and hname in ("x-feserver", "x-beserver", "x-calculatedbetarget"):
                    r.leaks.append(f"{hname}: {hdrs[hname][:80]} (internal server name)")
        ver = hdrs.get("x-owa-version", "")
        if ver:
            note(r.version_sources, ("vhdr",), f"X-OWA-Version header (first at {where})")
        m = OWA_BUILD_RE.search(text)
        if m:
            note(r.version_sources, ("vpage",), f"OWA page resources /owa/auth/<build>/ (at {where})")
        for cand in (ver, m.group(1) if m else ""):
            if cand and re.match(r"^\d+\.\d+\.\d+", cand) and len(vtuple(cand)) >= len(vtuple(r.exchange_build)):
                r.exchange_build = cand
        if "outlook" in text.lower() and "/owa/auth" in text.lower():
            r.exchange_detected = True
            note(r.exchange_hints, ("owa",), f"OWA logon page ({where})")
        loc = hdrs.get("location", "")
        if st in (301, 302, 303, 307, 308) and "returnurl=" in loc.lower():
            if note(r.forms_hints, ("ret", where), f"redirect to login with ReturnUrl ({where} -> {loc[:100]})"):
                r.forms_paths.append(where)
        if ".aspxauth" in ck.lower() or "aspxformsauth" in ck.lower():
            note(r.forms_hints, ("fcookie",), f"forms authentication cookie ({where})")
        low = text.lower()
        if 'type="password"' in low and "__viewstate" in low:
            if note(r.forms_hints, ("form", where), f"ASP.NET login form ({where})"):
                r.forms_paths.append(where)
        auth = hdrs.get("www-authenticate", "")
        if st == 401 and auth:
            auth_offers[where] = auth
            if re.search(r"(^|,\s*)basic\b", auth, re.I):
                note(r.basic_auth, ("basic", where), where)

    stage("TLS handshake & certificate")
    # 1) TLS
    der = b""
    if r.scheme == "https":
        try:
            r.alpn, r.tls_version, der = tls_handshake(r.host, r.port, sni, t)
        except Exception as e:  # noqa: BLE001
            r.error = f"TLS failed: {e}"
            return r
        if not args.no_tls:
            r.cert = cert_info(der, r.host, r.port, sni, t)
            r.legacy_tls = legacy_tls(r.host, r.port, sni, t)
    else:
        r.alpn = "n/a (plain HTTP)"
        r.notes.append("Plain HTTP: IIS offers HTTP/2 only over TLS - test the HTTPS port as well.")

    stage("start page")
    # 2) Start page
    try:
        st, h, body = req("/")
        r.reachable = True
    except Exception as e:  # noqa: BLE001
        r.error = f"HTTP failed: {e}"
        return r
    r.server_header = h.get("server", "")
    if "h3" in h.get("alt-svc", "").lower():
        r.http3_advertised = True
    hsts = "strict-transport-security" in h
    scan(st, h, body, "/")

    stage("ASP.NET handler")
    # 3) Does a random .aspx reach ASP.NET? (path of the observed NemesIIS attacks)
    rnd = uuid.uuid4().hex[:12]
    baseline = 404
    baseline_len = -1
    try:
        sa, ha, ba = req(f"/{rnd}.aspx")
        sh, hh, bh = req(f"/{rnd}.html")
        scan(sa, ha, ba, "random .aspx")
        scan(sh, hh, bh, "random .html")
        baseline = sh
        baseline_len = len(bh)
        if any(m in ba for m in ASPNET_ERROR_MARKERS) or (sa, len(ba)) != (sh, len(bh)):
            r.root_aspnet = True
            r.aspnet_hints.append(f"a non-existing .aspx is handled differently than .html ({sa}/{len(ba)} B vs. "
                                  f"{sh}/{len(bh)} B) -> ASP.NET handles arbitrary .aspx paths")
    except Exception as e:  # noqa: BLE001
        r.notes.append(f".aspx/.html comparison failed: {e}")

    stage("Exchange endpoints")
    # 4) Exchange endpoints
    if not args.no_exchange:
        for label, path in EXCHANGE_PATHS:
            try:
                s, hx, bx = req(path)
            except Exception:  # noqa: BLE001
                continue
            before = r.exchange_detected
            scan(s, hx, bx, path)
            auth = hx.get("www-authenticate", "")
            owa_page = "/owa/auth" in bx.lower() and "outlook" in bx.lower()
            ex_like = (r.exchange_detected and not before) or owa_page or any(k in hx for k in EXCHANGE_HEADERS)
            if s in (200, 301, 302, 401, 403, 440, 456) and s != baseline and \
                    (ex_like or (s == 401 and auth)):
                schemes = sorted(set(re.findall(r"(?:^|,)\s*([A-Za-z][\w-]*)(?=\s|,|$)", auth)))
                info = f"{label} {path} -> {s}" + (f" (auth: {', '.join(schemes)})" if schemes else "")
                r.exchange_endpoints.append(info)
                if label in ("EWS", "ActiveSync", "MAPI", "Autodiscover") and s == 401:
                    r.exchange_detected = True

    stage("other IIS applications")
    # 5) Other IIS applications
    if not args.no_apps:
        for label, path in OTHER_APPS.items():
            try:
                s, hx, bx = req(path)
            except Exception:  # noqa: BLE001
                continue
            if s != baseline and s in (200, 301, 302, 401, 403):
                r.apps_detected.append(f"{label} ({path} -> {s})")
                scan(s, hx, bx, label)

    stage("login pages")
    # 6) Common login paths (forms authentication)
    if not args.no_login:
        blocked = 0
        for path, label in LOGIN_PATHS + list(getattr(args, "extra_login_paths", [])):
            # A front end that answers every unknown path with the same 403 filters paths (positive list):
            # after 8 identical answers the remaining login paths would only fill its logs.
            if blocked >= 8 and blocked == r.login_checked:
                r.path_filter = True
                break
            try:
                s, hx, bx = req(path)
            except Exception:  # noqa: BLE001
                continue
            r.login_checked += 1
            if baseline == 403 and s == 403 and len(bx) == baseline_len:
                blocked += 1
            if s != baseline:
                scan(s, hx, bx, f"{path} ({label})" if label else path)
            if path.lower().endswith(".aspx") and not r.root_aspnet and s in (404, 500) \
                    and any(m in bx for m in ASPNET_ERROR_MARKERS):
                r.root_aspnet = True
                r.aspnet_hints.append(f"ASP.NET error page for non-existing {path} ({s}) -> ASP.NET handles "
                                      f"arbitrary .aspx paths")

    stage("NTLM challenge")
    # 7) NTLM challenge -> internal names and Windows build
    if not args.no_ntlm:
        ntlm_paths = [p for p, a in auth_offers.items() if re.search(r"\b(NTLM|Negotiate)\b", a, re.I)]
        for path in ntlm_paths[:2]:
            scheme_name = "NTLM" if re.search(r"\bNTLM\b", auth_offers[path], re.I) else "Negotiate"
            try:
                s, hx, _ = req(path, extra={"Authorization": f"{scheme_name} {ntlm_negotiate()}"})
                m = re.search(r"(?:NTLM|Negotiate)\s+([A-Za-z0-9+/=]{40,})", hx.get("www-authenticate", ""))
                if m:
                    r.ntlm = ntlm_parse(m.group(1))
                    if r.ntlm:
                        r.ntlm["endpoint"] = path
                        break
            except Exception:  # noqa: BLE001
                continue
        if r.ntlm.get("os_build"):
            b = int(r.ntlm["os_build"])
            w = WINDOWS.get(b)
            r.windows = f"{w[0]} (build {b})" if w else f"Windows build {b}"
            if r.ntlm.get("dns_computer") and r.ntlm["dns_computer"] not in r.backend_names:
                r.backend_names.append(r.ntlm["dns_computer"])
            names = ", ".join(f"{k}={v}" for k, v in r.ntlm.items() if k.startswith(("netbios", "dns")) and v)
            if names:
                r.leaks.append(f"NTLM challenge at {r.ntlm['endpoint']}: {names}")

    stage("extra ports")
    # 8) Extra ports: Exchange back end (444) and plain HTTP
    if r.exchange_detected and not args.no_extra_ports and r.scheme == "https" and r.port == 443:
        r.extra_ports["444 (Exchange back end)"] = tcp_tls_open(r.host, 444, sni, t)
        try:
            r.requests += 1
            s80, h80, _ = http_req("http", r.host, 80, "/owa/", t, name, sni)
            loc = h80.get("location", "")
            if loc.lower().startswith("https://"):
                r.extra_ports["80 (HTTP)"] = f"{s80} -> redirect to HTTPS"
            elif s80 == 200:
                r.extra_ports["80 (HTTP)"] = "200 - serves OWA over plain HTTP"
            else:
                r.extra_ports["80 (HTTP)"] = f"{s80} - open, no content"
        except Exception:  # noqa: BLE001
            r.extra_ports["80 (HTTP)"] = "closed / filtered"

    stage("8.3 short names")
    # 9) Optional: 8.3 short names
    if args.shortname:
        r.shortname_tested = True
        try:
            hit = req("/*~1*/a.aspx")[0]
            miss = req(f"/{rnd[:6]}q*~1*/a.aspx")[0]
            hit_o = req("/*~1*/a.aspx", "OPTIONS")[0]
            miss_o = req(f"/{rnd[:6]}q*~1*/a.aspx", "OPTIONS")[0]
            r.shortname_hint = (f"difference (GET {hit}/{miss}, OPTIONS {hit_o}/{miss_o}) -> enumeration likely possible"
                                if hit != miss or hit_o != miss_o else
                                f"no difference (GET {hit}/{miss}, OPTIONS {hit_o}/{miss_o})")
        except Exception as e:  # noqa: BLE001
            r.shortname_hint = f"test failed: {e}"

    if r.aspnet_hints or r.exchange_detected:
        r.iis_detected = r.iis_detected or r.exchange_detected
    if r.exchange_build:
        r.exchange_product = classify_exchange(r.exchange_build)[0]
    r.leaks = list(dict.fromkeys(r.leaks))
    if unusual:
        r.notes.append(f"{len(unusual)} request(s) got an answer this tool does not interpret (not covered): "
                       + "; ".join(unusual[:6]) + (" ..." if len(unusual) > 6 else ""))
    try:
        assess(r, hsts)
    except Exception as e:  # noqa: BLE001
        r.findings.append(Finding("CHECK", "Assessment incomplete - a case this tool does not cover",
                                  f"{type(e).__name__}: {e}. The raw results above are valid, the rating is not. "
                                  f"Check this target manually and please report the case: {REPO_URL}/issues"))
    return r


# --------------------------------------------------------------------------------------------------
# Assessment
# --------------------------------------------------------------------------------------------------
def assess(r: Result, hsts: bool) -> None:
    iis = r.iis_detected or r.httpapi_detected
    aspnet = bool(r.aspnet_hints) or r.exchange_detected
    h2 = r.alpn == "h2"
    modern = h2 or r.http3_advertised
    front_iis = any(x in r.server_header.lower() for x in ("microsoft-iis", "microsoft-httpapi")) or not r.server_header
    F = r.findings.append
    win = WINDOWS.get(int(r.ntlm["os_build"])) if r.ntlm.get("os_build", "").isdigit() else None
    upd = (f"{win[2]} (fixed build {win[1]})" if win and win[1] != "-" else "the out-of-band update of 2026-12-10")

    # --- the three CVEs ---
    if r.root_aspnet:
        r.nemesiis = "REACHABLE: ASP.NET also answers on arbitrary .aspx paths (normal for IIS / Exchange)"
    elif aspnet:
        r.nemesiis = "REACHABLE: classic ASP.NET answers (normal for IIS / Exchange)"
    elif iis:
        r.nemesiis = "UNCLEAR: IIS found, ASP.NET not visible from outside (not excluded)"
    else:
        r.nemesiis = "NOT FOUND: no IIS / ASP.NET"

    if iis and modern and front_iis:
        proto = "/".join(p for p, on in (("HTTP/2", h2), ("HTTP/3", r.http3_advertised)) if on)
        r.iis2bleed = f"PRECONDITION: {proto} served by HTTP.sys (Windows Server default)"
    elif iis and modern:
        r.iis2bleed = "UNCLEAR: HTTP/2 negotiated, but a non-IIS component answers in front"
    elif iis and r.scheme == "https":
        r.iis2bleed = "NOT VISIBLE: only HTTP/1.1 from outside (component in front) - internal clients may still use HTTP/2"
    elif iis:
        r.iis2bleed = "UNCLEAR: plain HTTP port - test the HTTPS port"
    else:
        r.iis2bleed = "NOT FOUND: no HTTP.sys"

    if getattr(r, "_no_login", False):
        how = "start page checked, login paths skipped (--no-login)"
    elif r.path_filter:
        how = (f"start page + {r.login_checked} login paths checked; the front end blocks unknown paths, "
               f"the remaining paths were skipped")
    else:
        how = f"start page + {r.login_checked} typical login paths checked"
    if r.forms_hints:
        r.cve105519 = f"PRECONDITION: ASP.NET forms login found at {', '.join(r.forms_paths[:3])} ({how})"
    elif r.exchange_detected:
        r.cve105519 = (f"CHECK LOCALLY: no ASP.NET forms login found ({how}). OWA uses Exchange's own login - "
                       f"whether this server is affected cannot be decided from outside")
    elif aspnet or iis:
        r.cve105519 = (f"CHECK LOCALLY: no ASP.NET forms login found ({how}); applications on other paths may "
                       f"still use one")
    else:
        r.cve105519 = "NOT FOUND: no IIS"

    # --- findings ---
    sh = r.server_header.strip()
    front = sh.split("/")[0] if sh and not any(x in sh.lower() for x in ("microsoft-iis", "microsoft-httpapi")) else ""
    G = r.good.append
    if iis:
        F(Finding("CHECK", "IIS / ASP.NET reachable - normal, but verify the patch level locally",
                  "Reachable IIS / ASP.NET is the case for almost every IIS and Exchange installation and looks the "
                  "same whether the server is patched or not. Patch level and signs of attack: see NEXT STEP."
                  + (f" Server: {r.windows} - needs the .NET Framework security update and {upd}." if r.windows else ""),
                  local=True))
    if r.exchange_detected:
        prod, state, newest = classify_exchange(r.exchange_build) if r.exchange_build else ("", "unknown", "")
        if state == "eos":
            F(Finding("HIGH", f"Exchange out of support: {prod}", f"Build {r.exchange_build}. No more security updates.",
                      "Restrict access from the internet until the migration to Exchange Server SE is done."))
        elif state == "outdated":
            F(Finding("MEDIUM", f"Exchange not up to date: {r.exchange_build}", f"{prod}. Newest in this branch: {newest}.",
                      local=True))
        elif state == "current":
            G(f"Exchange {r.exchange_build} = {prod} - the newest build known to this tool (build list as of "
              f"{DATA_AS_OF}). Newer updates may have been released since: {EXCHANGE_BUILD_LIST}")
        elif state == "newer":
            G(f"Exchange {r.exchange_build} is newer than every build known to this tool (build list as of "
              f"{DATA_AS_OF}). Check for newer updates: {EXCHANGE_BUILD_LIST}")
        else:
            F(Finding("INFO", "Exchange found, build not readable", "", local=True))
        if vtuple(r.exchange_build)[:3] == (15, 2, 2562):
            F(Finding("INFO", "Exchange SE CU1 is available (December 2026)",
                      "The RTM branch still receives security updates; plan the move to CU1 (KB5086984).", local=True))
        eps = " ".join(r.exchange_endpoints).lower()
        if "powershell /powershell/" in eps:
            F(Finding("HIGH", "Exchange remote PowerShell (/PowerShell) is reachable",
                      "Administrative endpoint; it was the target of ProxyShell and similar attack chains.",
                      "Block /PowerShell on the firewall / reverse proxy (internal use only)."))
        if "ecp /ecp/" in eps:
            F(Finding("MEDIUM", "Exchange admin center (/ecp) is reachable",
                      "Admin logins and many past vulnerabilities live here.",
                      "Allow /ecp only from internal networks (reverse proxy / firewall)."))
        if r.extra_ports.get("444 (Exchange back end)", "").startswith("open"):
            F(Finding("HIGH", "Exchange back-end site (port 444) is reachable",
                      "The back end must never be reachable from clients.",
                      "Block TCP 444 on the firewall."))
        published = {ep.split(" ")[0] for ep in r.exchange_endpoints}
        hidden = [n for n in ("OWA", "ECP", "PowerShell", "MAPI", "RPC", "OAB", "Autodiscover", "EWS", "ActiveSync")
                  if n not in published]
        if hidden:
            G("Not reachable from here: " + ", ".join(hidden)
              + (" - admin interfaces are not published" if {"ECP", "PowerShell"} <= set(hidden) else ""))
        if r.extra_ports.get("444 (Exchange back end)", "").startswith("closed"):
            G("Exchange back-end port 444 is not reachable")
        p80 = r.extra_ports.get("80 (HTTP)", "")
        if p80.startswith("closed") or "redirect to HTTPS" in p80:
            G("Port 80: " + ("closed" if p80.startswith("closed") else "redirects to HTTPS"))
    if front and (r.exchange_detected or r.aspnet_hints):
        G(f"A non-IIS front end ({front}) answers first - typical reverse proxy in front of IIS / Exchange")
    if r.path_filter:
        G("The front end blocks unknown paths (positive list) - only published endpoints reach IIS")
    if iis and not r.ntlm and r.exchange_detected:
        G("No NTLM offered from outside - internal domain names and the Windows build are not disclosed this way")
    if r.basic_auth:
        F(Finding("LOW", "Basic authentication offered", "at " + ", ".join(r.basic_auth[:6])
                  + ". Common for ActiveSync / older clients, but it allows password spraying.",
                  "Throttle guessing: account lockout / smart lockout, pre-authentication or MFA on the reverse proxy, "
                  "IP or geo restrictions where possible."))
    if any(v == "accepted" for v in r.legacy_tls.values()):
        F(Finding("MEDIUM", "Legacy TLS accepted",
                  ", ".join(k for k, v in r.legacy_tls.items() if v == "accepted"),
                  local=not front))
    elif r.legacy_tls and all(v == "rejected" for v in r.legacy_tls.values()):
        G(f"Only modern TLS: TLS 1.0 and 1.1 rejected ({r.tls_version} negotiated)")
    if r.cert:
        dl = r.cert.get("days_left")
        tr = r.cert.get("trusted", "")
        if dl is not None and dl.lstrip("-").isdigit() and int(dl) < 0:
            F(Finding("MEDIUM", "Certificate expired", f"expired {-int(dl)} days ago ({r.cert.get('not_after')})", "Renew the certificate."))
        elif dl is not None and dl.isdigit() and int(dl) < 30:
            F(Finding("LOW", "Certificate expires soon", f"{dl} days left ({r.cert.get('not_after')})", "Renew the certificate."))
        elif tr == "yes" and dl and dl.isdigit():
            G(f"Certificate trusted and valid for {dl} more days")
        if tr.startswith("no"):
            if "IP address mismatch" in tr:
                F(Finding("INFO", "Certificate name does not match the IP address",
                          f"Expected when testing by IP. Certificate: {r.cert.get('subject', '')}",
                          "Re-run with --host <published name> to check the certificate name properly."))
            else:
                F(Finding("LOW", "Certificate not trusted / name mismatch", tr,
                          "Use a certificate from a trusted CA that matches the published name."))
    if any("detailed ASP.NET error page" in x for x in r.leaks):
        F(Finding("MEDIUM", "Detailed ASP.NET error pages visible from outside",
                  next(x for x in r.leaks if "detailed ASP.NET" in x),
                  local=True))
    other_leaks = [x for x in r.leaks if "detailed ASP.NET" not in x]
    names = [x for x in other_leaks if "internal" in x or "NTLM" in x]
    if names:
        if front:
            fix = (f"Your front end ({front}) passes these headers through - remove them there, e.g. Apache: "
                   f"'Header always unset X-FEServer' (also X-BEServer, X-CalculatedBETarget); nginx: "
                   f"'proxy_hide_header X-FEServer;'.")
        else:
            fix = ("Internal names in Exchange headers / NTLM can only be hidden by a reverse proxy in front "
                   "(remove the headers there) - otherwise accept the risk.")
        F(Finding("LOW", "Internal names disclosed", "; ".join(names), fix))
    if r.exchange_build and r.version_sources:
        via_header = any("X-OWA-Version" in v for v in r.version_sources)
        via_page = any("OWA page" in v for v in r.version_sources)
        fixes = []
        if via_header:
            fixes.append(f"remove the X-OWA-Version header on your front end ({front}): Apache 'Header always unset "
                         f"X-OWA-Version', nginx 'proxy_hide_header X-OWA-Version;'" if front else
                         "remove the X-OWA-Version header with an outbound rule (IIS URL Rewrite) or on a reverse proxy")
        if via_page:
            fixes.append("the build in OWA page paths can only be hidden by not publishing OWA or by a "
                         "pre-authenticating reverse proxy")
        F(Finding("LOW", f"Exchange version disclosed: {r.exchange_build}",
                  "Read from: " + "; ".join(r.version_sources) + ". Lets attackers pick matching exploits and helps "
                  "mass scanners find unpatched servers. Hiding it is no substitute for patching.",
                  "Hide the Exchange version: " + "; ".join(fixes) + "."))
    versions = [x for x in other_leaks if x not in names]
    if versions:
        F(Finding("LOW", "Version information disclosed", "; ".join(versions), local=True))
    if r.shortname_hint.startswith("difference"):
        F(Finding("MEDIUM", "8.3 short-name enumeration likely possible", r.shortname_hint,
                  local=True))
    if "plain HTTP" in r.extra_ports.get("80 (HTTP)", ""):
        F(Finding("MEDIUM", "OWA is served over plain HTTP (port 80)", "Credentials can be sent unencrypted.",
                  "Redirect HTTP to HTTPS or close port 80."))
    if r.scheme == "https" and iis:
        if hsts:
            G("HSTS header set")
        else:
            F(Finding("INFO", "No HSTS header", "Browsers may fall back to HTTP.", "Add Strict-Transport-Security."))
    for x in r.apps_detected:
        F(Finding("INFO", f"Additional IIS application: {x}", "Same patches apply to every IIS on this host.", local=True))
    r.findings.sort(key=lambda f: SEV_ORDER.get(f.severity, 9))


# --------------------------------------------------------------------------------------------------
# Output (terminal)
# --------------------------------------------------------------------------------------------------
# secuvera palette (design system 2026-10) + severity colours
PALETTE = {
    "green": "#a2c851", "turquoise": "#72bbb2", "sand": "#ccaf83", "water": "#deedea", "navy": "#131f59",
    "muted": "#8a9a9c", "HIGH": "#d64545", "MEDIUM": "#c27f27", "LOW": "#3366c4", "INFO": "#5f6b6d", "OK": "#5e9620",
    "CHECK": "#d64545", "UNCLEAR": "#13887e",
}


class UI:
    def __init__(self, color: bool, fancy: bool):
        self.color, self.fancy = color, fancy
        self.width = max(80, min(120, shutil.get_terminal_size((100, 30)).columns))
        self.h = "─" if fancy else "-"
        self.bar = "▌" if fancy else "|"
        self.dot = "●" if fancy else "*"
        self.half = "◐" if fancy else "~"
        self.empty = "○" if fancy else "o"
        self.arrow = "→" if fancy else "->"

    @staticmethod
    def _rgb(hexcol: str) -> Tuple[int, int, int]:
        h = hexcol.lstrip("#")
        return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)

    def fg(self, text: str, col: str, bold: bool = False) -> str:
        if not self.color:
            return text
        r, g, b = self._rgb(PALETTE.get(col, col))
        return f"\033[{'1;' if bold else ''}38;2;{r};{g};{b}m{text}\033[0m"

    def badge(self, sev: str) -> str:
        label = f" {sev:<6} "
        if not self.color:
            return f"[{sev:<6}]"
        r, g, b = self._rgb(PALETTE.get(sev, "#5f6b6d"))
        return f"\033[1;38;2;255;255;255;48;2;{r};{g};{b}m{label}\033[0m"

    def dim(self, text: str) -> str:
        return self.fg(text, "muted")

    def wrap(self, text: str, indent: int, first: str = "") -> str:
        w = self.width - indent
        lines = textwrap.wrap(text, w, break_on_hyphens=False, break_long_words=False) or [""]
        pad = " " * indent
        return first + lines[0] + "".join("\n" + pad + ln for ln in lines[1:])

    def section(self, title: str) -> None:
        print()
        print("  " + self.fg(title.upper(), "turquoise", bold=True) + " " + self.dim(self.h * (self.width - len(title) - 4)))

    def kv(self, key: str, value: str) -> None:
        print("  " + self.dim(f"{key:<14}") + self.wrap(value, 16))


def confirm_authorization(ui: UI, targets: List[str], flag: bool) -> Optional[str]:
    """Nothing is sent before the operator actively confirms the authorization. Returns how it was confirmed."""
    print("  " + ui.fg("AUTHORIZATION", "turquoise", bold=True))
    for tg in targets[:15]:
        print(f"  {ui.fg(ui.arrow, 'turquoise')} {tg}")
    if len(targets) > 15:
        print(ui.dim(f"    ... and {len(targets) - 15} more"))
    print()
    if flag:
        print("  " + ui.dim("Authorization confirmed with --i-am-authorized."))
        return "flag --i-am-authorized"
    if not sys.stdin.isatty():
        print("  No interactive confirmation possible. Run interactively, or confirm explicitly with "
              "--i-am-authorized (e.g. in scripts). Nothing was sent.")
        return None
    try:
        a = input("  I am authorized to test all targets listed above. Type " + ui.fg("YES", "green", bold=True)
                  + " to start: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        a = ""
    if a in ("yes", "ja"):
        return "interactive"
    print("\n  Not confirmed - nothing was sent. Exiting.")
    return None


# --- AhoIIS logo (pure ASCII, so it works in every terminal, log file and ticket) -------------------
LOGO_ANCHOR = ["    _    ", "   (_)   ", " ---|--- ", "\\_  |  _/", "  \\_|_/  "]
LOGO_AHO = ["", "   _   _        ", "  /_\\ | |_  ___ ", " / _ \\| ' \\/ _ \\", "/_/ \\_\\_||_\\___/"]
LOGO_IIS = ["", " ___ ___ ___ ", "|_ _|_ _/ __|", " | | | |\\__ \\", "|___|___|___/"]
TAGLINE = ["Exchange & IIS checks  -  remote and local",
           "NemesIIS CVE-2026-142748 · iis2bleed CVE-2026-145705 · IIS path bypass CVE-2026-105519 · plus hardening"]


def logo_lines(ui: "UI", sway: int = 0, phase: int = 0) -> List[str]:
    g = lambda t: ui.fg(t, "green", bold=True)  # noqa: E731
    w = lambda t: ui.fg(t, "water", bold=True)  # noqa: E731
    lines = []
    for i in range(5):
        anchor = (" " * (1 + sway) + LOGO_ANCHOR[i]).ljust(12)
        lines.append("  " + g(anchor) + w(LOGO_AHO[i].ljust(16)) + g(LOGO_IIS[i]))
    wave = ("~^" if phase % 2 == 0 else "^~") * 21
    lines.append("  " + ui.fg(wave, "turquoise"))
    return lines


def show_logo(ui: "UI", animate: bool) -> None:
    """Prints the logo; on an interactive terminal the anchor sways on the waves for about a second."""
    if animate:
        try:
            frames = [0, 1, 2, 2, 1, 0, 0, 1, 2, 1, 0, 0]
            for k, sway in enumerate(frames):
                block = logo_lines(ui, sway, k)
                if k:
                    sys.stdout.write(f"\033[{len(block)}A")
                sys.stdout.write("\n".join("\r\033[K" + ln for ln in block) + "\n")
                sys.stdout.flush()
                time.sleep(0.08)
            sys.stdout.write(f"\033[{len(block)}A")
        except Exception:  # noqa: BLE001 - the logo must never break the run
            pass
    print("\n".join("\r\033[K" + ln if animate else ln for ln in logo_lines(ui)))


def banner(ui: UI, n: int) -> None:
    print()
    show_logo(ui, animate=ui.color and ui.fancy and sys.stdout.isatty() and not os.environ.get("AHOIIS_NO_ANIMATION"))
    print("  " + ui.fg(TAGLINE[0], "water", bold=True))
    print("  " + ui.dim(TAGLINE[1] if ui.fancy else TAGLINE[1].replace("·", "-")))
    print()
    print(f"  {ui.fg('AhoIIS Remote', 'green', bold=True)} {VERSION}  {ui.dim('·')}  released {RELEASED}  "
          f"{ui.dim('·')}  build data as of {DATA_AS_OF}")
    print("  " + ui.dim(REPO_URL))
    print()
    print("  " + ui.fg("WHAT IT CHECKS", "turquoise", bold=True))
    rows = [("NemesIIS", "CVE-2026-142748", "ASP.NET code execution - is ASP.NET reachable, even on arbitrary paths?"),
            ("iis2bleed", "CVE-2026-145705", "HTTP.sys memory disclosure - is HTTP/2 or HTTP/3 served by HTTP.sys?"),
            ("Path bypass", "CVE-2026-105519", f"forms-authentication bypass - is a forms login reachable? "
                                                f"({len(LOGIN_PATHS)} typical login paths incl. RD Web, SharePoint, "
                                                f"Sitecore, Kentico ...)"),
            ("Exposure", "", "Exchange endpoints and version, admin interfaces, back-end port, Windows build, TLS, "
                             "certificate, information leaks")]
    for name, cve, what in rows:
        print(f"  {ui.fg(ui.dot, 'green')} {name:<12} {ui.dim(f'{cve:<17}')}" + ui.wrap(what, 34))
    print()
    print(ui.dim(ui.wrap("Disclaimer: " + DISCLAIMER, 2, "  ")))
    print()
    print(f"  Non-invasive: no exploits, no logins, no bypass attempts. Shows attack surface and preconditions, "
          f"not the patch level.")
    print("  " + ui.dim("Which paths exactly? Run: python3 ahoiis_remote.py --list-paths (sends nothing)"))
    print()


class Progress:
    """Small spinner on stderr while targets are checked (only on an interactive terminal)."""
    FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, ui: UI, total: int, enabled: bool):
        self.ui, self.total, self.enabled = ui, total, enabled
        self.state: Dict[str, Tuple[str, int]] = {}
        self.done = 0
        self.lock = threading.Lock()
        self.stop_evt = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def __enter__(self):
        if self.enabled:
            self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop_evt.set()
        if self.enabled:
            self.thread.join()
            sys.stderr.write("\r\033[K")
            sys.stderr.flush()

    def update(self, target: str, label: str, requests: int) -> None:
        with self.lock:
            self.state[target] = (label, requests)

    def finish(self, target: str) -> None:
        with self.lock:
            self.state.pop(target, None)
            self.done += 1

    def _run(self) -> None:
        i = 0
        while not self.stop_evt.wait(0.09):
            with self.lock:
                items = list(self.state.items())
                done = self.done
            if items:
                tg, (label, req) = items[i // 12 % len(items)]
                frame = self.ui.fg(self.FRAMES[i % len(self.FRAMES)], "green", bold=True)
                line = f"  {frame} {tg}  {self.ui.dim('·')}  {label}  {self.ui.dim(f'({req} requests, {done}/{self.total} targets done)')}"
                sys.stderr.write("\r\033[K" + line)
                sys.stderr.flush()
            i += 1


def verdict_code(verdict: str) -> str:
    return verdict.split(":")[0].strip().upper()


def cve_line(ui: UI, name: str, cve: str, verdict: str) -> None:
    head, _, rest = verdict.partition(":")
    code = verdict_code(verdict)
    if code in ("REACHABLE", "PRECONDITION"):
        sym, col = ui.dot, "MEDIUM"
    elif code in ("UNCLEAR", "CHECK LOCALLY"):
        sym, col = ui.half, "UNCLEAR"
    else:
        sym, col = ui.empty, "OK"
    label = f"{name:<12} {ui.dim(cve)}"
    body = ui.wrap(verdict, 34)
    body = body.replace(head, ui.fg(head, col, bold=True), 1)
    print(f"  {ui.fg(sym, col)} {label}  " + body)
    print(" " * 34 + ui.dim(CVE_URL + cve))


def actions_for(r: Result) -> List[Tuple[str, str]]:
    out, seen = [], set()
    for f in r.findings:
        if f.fix and f.fix not in seen:
            seen.add(f.fix)
            out.append((f.severity, f.fix))
    return out


def print_result(r: Result, ui: UI, verbose: bool) -> None:
    print()
    title = f"{r.target}"
    sub = f"{r.scheme}://{r.host}:{r.port}  ·  {r.requests} requests"
    print(ui.fg("━" * ui.width if ui.fancy else "=" * ui.width, "navy" if not ui.color else "green"))
    print("  " + ui.fg(title, "water", bold=True) + "   " + ui.dim(sub))
    if r.error:
        print("  " + ui.badge("HIGH") + " " + r.error)
        return

    ui.section("Overview")
    ui.kv("Server", r.server_header or "-")
    tls = f"{r.tls_version or '-'}  ·  ALPN {r.alpn}  ·  HTTP/3 {'advertised' if r.http3_advertised else 'not advertised'}"
    if r.legacy_tls:
        tls += "  ·  " + ", ".join(f"{k} {v}" for k, v in r.legacy_tls.items())
    ui.kv("TLS", tls)
    if r.cert:
        ui.kv("Certificate", f"{r.cert.get('subject', '-')}  ·  issuer {r.cert.get('issuer', '-')}  ·  valid until "
                             f"{r.cert.get('not_after', '-')}")
    if r.windows:
        ui.kv("Windows", f"{r.windows}  " + ui.dim("(NTLM challenge - patch level not visible remotely)"))
    elif r.iis_detected or r.httpapi_detected:
        ui.kv("Windows", "not visible - no NTLM offered from outside" if not r.ntlm else "not readable")
    if r.exchange_detected:
        ui.kv("Exchange", f"{r.exchange_build}  ·  {r.exchange_product}" if r.exchange_build else "found, build not readable")
    if r.apps_detected:
        ui.kv("Other apps", ", ".join(r.apps_detected))

    ui.section("Vulnerabilities")
    print("  " + ui.dim("From outside these results look the same on patched and unpatched servers - see NEXT STEP."))
    cve_line(ui, "NemesIIS", "CVE-2026-142748", r.nemesiis)
    cve_line(ui, "iis2bleed", "CVE-2026-145705", r.iis2bleed)
    cve_line(ui, "Path bypass", "CVE-2026-105519", r.cve105519)

    if r.exchange_endpoints or r.extra_ports:
        ui.section("Exposure")
        for ep in r.exchange_endpoints:
            name, _, rest = ep.partition(" ")
            print(f"  {ui.fg(ui.arrow, 'turquoise')} {name:<13}" + rest)
        for k, v in r.extra_ports.items():
            port, _, what = k.partition(" ")
            print(f"  {ui.fg(ui.arrow, 'turquoise')} {'port ' + port:<13}" + f"{v}  " + ui.dim(what.strip("()")))

    ui.section("Findings")
    for f in r.findings:
        print("  " + ui.badge(f.severity) + "  " + ui.fg(f.title, "water", bold=True)
              + (ui.dim("  · handled by the local check") if f.local else ""))
        if f.detail:
            print(ui.dim(ui.wrap(f.detail, 12, " " * 12)))

    if r.good:
        ui.section("What looks good")
        for x in r.good:
            print(f"  {ui.fg('✓' if ui.fancy else '+', 'OK', bold=True)} " + ui.wrap(x, 4))

    acts = actions_for(r)
    if acts:
        ui.section("Recommended actions - beyond the local check")
    for i, (sev, fix) in enumerate(acts, 1):
        num = ui.fg(f"{i:>2}.", "green", bold=True)
        print(f"  {num} " + ui.wrap(fix, 6) + ("  " + ui.dim(f"[{sev.lower()}]") if sev != "INFO" else ""))

    if verbose:
        ui.section("Evidence")
        for title, lst in (("IIS", r.iis_hints), ("ASP.NET", r.aspnet_hints), ("Exchange", r.exchange_hints),
                           ("Forms login", r.forms_hints), ("Leaks", r.leaks)):
            for x in lst:
                print("  " + ui.dim(f"{title:<12}") + ui.wrap(x, 14))
        if r.shortname_tested:
            print("  " + ui.dim(f"{'8.3 names':<12}") + r.shortname_hint)
    for n in r.notes:
        print("  " + ui.dim("Note: " + n))


def worst(r: Result) -> str:
    return r.findings[0].severity if r.findings else "-"


def print_summary(results: List[Result], ui: UI) -> None:
    print()
    print(ui.fg("━" * ui.width if ui.fancy else "=" * ui.width, "green"))
    print("  " + ui.fg("SUMMARY", "turquoise", bold=True) + "  " + ui.dim("patch level of Windows / .NET can only be verified on the server"))
    print()
    short = lambda v: verdict_code(v).lower().replace("check locally", "check local")  # noqa: E731
    print("  " + ui.dim(f"{'Target':<26} {'Worst':<8} {'NemesIIS':<13} {'iis2bleed':<13} {'Path bypass':<13} {'Exchange':<14} Windows"))
    for r in results:
        if r.error:
            print(f"  {r.target[:26]:<26} " + ui.badge("HIGH") + f" error: {r.error[:60]}")
            continue
        w = worst(r)
        print(f"  {r.target[:26]:<26} " + (ui.badge(w) if w != "-" else f"{'-':<8}") +
              f" {short(r.nemesiis):<13} {short(r.iis2bleed):<13} {short(r.cve105519):<13} "
              f"{(r.exchange_build or ('found' if r.exchange_detected else '-'))[:14]:<14} "
              f"{(r.windows.split(' (')[0] if r.windows else ('not visible' if r.iis_detected else '-'))[:24]}")
    print()
    next_step(ui, results)


def next_step(ui: UI, results: List[Result]) -> None:
    g = lambda t: ui.fg(t, "green", bold=True)  # noqa: E731
    hosts = [r.target for r in results if not r.error and (r.iis_detected or r.httpapi_detected)]
    backends = []
    for r in results:
        for b in r.backend_names:
            if b not in backends:
                backends.append(f"{b} (behind {r.target})" if r.server_header and "iis" not in r.server_header.lower() else b)
    print()
    print(f" {g(ui.bar)} {ui.fg('NEXT STEP', 'turquoise', bold=True)}" + (f"  {ui.dim('for ' + ', '.join(hosts[:4]) + (' ...' if len(hosts) > 4 else ''))}" if hosts else ""))
    print(f" {g(ui.bar)}")
    print(f" {g(ui.bar)} Run {g(LOCAL_TOOL)} ({LOCAL_CHECK}) on each affected server - the only way to")
    print(f" {g(ui.bar)} see whether it is patched and whether it has already been attacked.")
    if backends:
        print(f" {g(ui.bar)} Servers seen behind the tested names: {ui.fg(', '.join(backends[:6]), 'water', bold=True)}")
    print(f" {g(ui.bar)} Start PowerShell {ui.fg('as Administrator', 'water', bold=True)}:")
    print(f" {g(ui.bar)}")
    print(f" {g(ui.bar)}     {ui.fg('powershell.exe -ExecutionPolicy Bypass -File .' + chr(92) + LOCAL_CHECK, 'water')}")
    print(f" {g(ui.bar)}")
    print(f" {g(ui.bar)} It verifies the patch level of all three vulnerabilities, searches logs and files for signs")
    print(f" {g(ui.bar)} of attack, guides you through installing the updates and checks the hardening.")
    print(f" {g(ui.bar)} Download: {ui.dim(TOOLKIT_URL)}")
    print()
    print(f"  {ui.dim('secuvera GmbH · https://www.secuvera.de · ' + REPO_URL)}")
    print()


# --------------------------------------------------------------------------------------------------
# Output (files)
# --------------------------------------------------------------------------------------------------
def to_dict(r: Result) -> dict:
    return asdict(r)


AUTHORIZATION = {"confirmed": ""}


def write_json(path: str, results: List[Result]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"tool": TOOL, "version": VERSION, "vendor": VENDOR, "repository": REPO_URL,
                   "disclaimer": DISCLAIMER, "authorization_confirmed": AUTHORIZATION["confirmed"], "time": time.strftime("%Y-%m-%dT%H:%M:%S"),
                   "results": [to_dict(r) for r in results]}, f, ensure_ascii=False, indent=2)


def write_csv(path: str, results: List[Result]) -> None:
    cols = ["target", "host", "port", "error", "server_header", "tls_version", "alpn", "http3_advertised",
            "exchange_build", "exchange_product", "windows", "nemesiis", "iis2bleed", "cve105519"]
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(cols + ["worst", "findings", "actions"])
        for r in results:
            d = to_dict(r)
            w.writerow([d[k] for k in cols] + [worst(r), " | ".join(f"{x.severity}: {x.title}" for x in r.findings),
                                               " | ".join(a for _, a in actions_for(r))])


HTML_CSS = """
:root{--navy:#131f59;--green:#a2c851;--water:#deedea;--water-light:#f2f8f7;--turq:#72bbb2;--text:#3e505b;
--high:#d64545;--medium:#c27f27;--low:#3366c4;--info:#5f6b6d;--ok:#5e9620;--border:#c9d3d1}
*{box-sizing:border-box}body{margin:0;font:15px/1.55 "Segoe UI",system-ui,-apple-system,Arial,sans-serif;color:var(--text);background:var(--water-light)}
header{background:var(--navy);color:#fff;padding:28px 40px 26px;border-bottom:6px solid var(--green)}
header .brand{font-weight:700;letter-spacing:.02em;color:var(--green);font-size:15px}
header h1{margin:6px 0 4px;font-size:26px;font-weight:600}header p{margin:0;color:#ccdadb;font-size:13px}
main{max-width:1100px;margin:0 auto;padding:28px 24px 40px}
.card{background:#fff;border:1px solid var(--border);border-radius:18px;padding:22px 26px;margin:0 0 22px;
box-shadow:0 4px 14px #131f590f;animation:rise .45s ease both}
.card:nth-child(2){animation-delay:.08s}.card:nth-child(3){animation-delay:.16s}
@keyframes rise{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
h2{color:var(--navy);font-size:20px;margin:0 0 4px}h3{color:var(--navy);font-size:13px;text-transform:uppercase;
letter-spacing:.08em;margin:22px 0 10px;border-bottom:1px solid var(--border);padding-bottom:6px}
.sub{color:#6b7a7c;font-size:13px}
dl{display:grid;grid-template-columns:150px 1fr;gap:4px 16px;margin:0}dt{color:#6b7a7c}dd{margin:0}
.cve{display:flex;gap:12px;align-items:flex-start;padding:6px 0}.dot{width:12px;height:12px;border-radius:50%;margin-top:6px;flex:none}
.b{display:inline-block;min-width:74px;text-align:center;color:#fff;font-weight:700;font-size:11px;letter-spacing:.06em;
padding:3px 8px;border-radius:999px}.HIGH{background:var(--high)}.MEDIUM{background:var(--medium)}.LOW{background:var(--low)}
.INFO{background:var(--info)}.OK{background:var(--ok)}.CHECK{background:var(--high)}
.f{display:grid;grid-template-columns:90px 1fr;gap:4px 14px;padding:8px 0;border-top:1px solid #edf1f0}.f:first-of-type{border-top:0}
.f strong{color:var(--navy)}.f div div{color:#6b7a7c;font-size:13px}
ul.good{margin:0;padding-left:0;list-style:none}ul.good li{margin:5px 0;padding-left:24px;position:relative}
ul.good li::before{content:"✓";position:absolute;left:4px;color:var(--ok);font-weight:700}
ol.actions{margin:0;padding-left:22px}ol.actions li{margin:6px 0;padding-left:4px}ol.actions li::marker{color:var(--ok);font-weight:700}
.ep{font-family:ui-monospace,Consolas,monospace;font-size:13px}
.summary td,.summary th{padding:8px 10px;border-bottom:1px solid #edf1f0;text-align:left;font-size:13px}.summary{border-collapse:collapse;width:100%}
.summary th{color:#6b7a7c;font-weight:600}
footer{max-width:1100px;margin:0 auto;padding:0 24px 40px;color:#6b7a7c;font-size:12px}footer a{color:var(--navy)}
.next{border:2px solid var(--green)}.next pre{background:var(--navy);color:#fff;border-radius:10px;padding:12px 16px;
font:13px ui-monospace,Consolas,monospace;overflow-x:auto}.next a{color:var(--navy)}
@media (prefers-reduced-motion:reduce){.card{animation:none}}
"""


def write_html(path: str, results: List[Result]) -> None:
    e = html.escape
    sev_color = {"MEDIUM": "var(--medium)", "UNCLEAR": "#13887e", "OK": "var(--ok)"}

    def cve(name: str, num: str, verdict: str) -> str:
        code = verdict_code(verdict)
        col = "MEDIUM" if code in ("REACHABLE", "PRECONDITION") else "UNCLEAR" if code in ("UNCLEAR", "CHECK LOCALLY") else "OK"
        return (f"<div class='cve'><span class='dot' style='background:{sev_color[col]}'></span><div><strong>{e(name)}</strong>"
                f" <a class='sub' href='{CVE_URL}{num}'>{e(num)} &#8599;</a><br>{e(verdict)}</div></div>")

    out = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,"
           f"initial-scale=1'><title>AhoIIS Remote report - secuvera</title><style>{HTML_CSS}</style></head><body>"
           f"<header><div class='brand'><svg width='34' height='34' viewBox='0 0 160 160' style='vertical-align:middle;margin-right:8px'><rect x='8' y='8' width='144' height='144' rx='36' fill='#0e1745' stroke='#a2c851' stroke-width='3'/><g fill='none' stroke='#a2c851' stroke-width='10' stroke-linecap='round' stroke-linejoin='round'><circle cx='80' cy='40' r='11'/><line x1='80' y1='51' x2='80' y2='120'/><line x1='56' y1='68' x2='104' y2='68'/><path d='M38 94 C 44 118, 64 126, 80 126 C 96 126, 116 118, 122 94'/><path d='M30 102 L38 92 L48 100'/><path d='M130 102 L122 92 L112 100'/></g></svg>AhoIIS</div><h1>AhoIIS Remote · external check</h1>"
           f"<p>NemesIIS CVE-2026-142748 · iis2bleed CVE-2026-145705 · IIS path bypass CVE-2026-105519 · {TOOL} {VERSION} (released {RELEASED}, build data {DATA_AS_OF}) · {e(time.strftime('%Y-%m-%d %H:%M'))} · "
           f"non-invasive - the patch level of Windows / .NET must be verified on the server</p></header><main>"]
    out.append("<section class='card'><h2>Summary</h2><table class='summary'><tr><th>Target</th><th>Worst</th><th>NemesIIS</th>"
               "<th>iis2bleed</th><th>Path bypass</th><th>Exchange</th><th>Windows</th></tr>")
    for r in results:
        w = worst(r)
        wb = f"<span class='b {w}'>{w}</span>" if w != "-" else "-"
        out.append(f"<tr><td>{e(r.target)}</td><td>{wb}</td>"
                   f"<td>{e(verdict_code(r.nemesiis).lower())}</td><td>{e(verdict_code(r.iis2bleed).lower())}</td><td>{e(verdict_code(r.cve105519).lower())}</td>"
                   f"<td>{e(r.exchange_build or '-')}</td><td>{e(r.windows)}</td></tr>")
    out.append("</table></section>")
    for r in results:
        out.append(f"<section class='card'><h2>{e(r.target)}</h2><div class='sub'>{e(r.scheme)}://{e(r.host)}:{r.port} · "
                   f"{r.requests} requests</div>")
        if r.error:
            out.append(f"<p><span class='b HIGH'>ERROR</span> {e(r.error)}</p></section>")
            continue
        rows = [("Server", r.server_header), ("TLS", f"{r.tls_version} · ALPN {r.alpn} · " +
                                              ", ".join(f"{k} {v}" for k, v in r.legacy_tls.items())),
                ("Certificate", f"{r.cert.get('subject', '')} · issuer {r.cert.get('issuer', '')} · valid until "
                                f"{r.cert.get('not_after', '')}" if r.cert else ""),
                ("Windows", r.windows), ("Exchange", f"{r.exchange_build} {r.exchange_product}".strip())]
        out.append("<h3>Overview</h3><dl>" + "".join(f"<dt>{e(k)}</dt><dd>{e(v)}</dd>" for k, v in rows if v) + "</dl>")
        out.append("<h3>Vulnerabilities</h3><p class='sub'>From outside these results look the same on patched and "
                   "unpatched servers - see next step.</p>" + cve("NemesIIS", "CVE-2026-142748", r.nemesiis) +
                   cve("iis2bleed", "CVE-2026-145705", r.iis2bleed) + cve("Path bypass", "CVE-2026-105519", r.cve105519))
        if r.exchange_endpoints or r.extra_ports:
            out.append("<h3>Exposure</h3><div class='ep'>" + "<br>".join(e(x) for x in r.exchange_endpoints) +
                       "".join(f"<br>port {e(k)}: {e(v)}" for k, v in r.extra_ports.items()) + "</div>")
        out.append("<h3>Findings</h3>")
        for f in r.findings:
            tag = " <span class='sub'>· handled by the local check</span>" if f.local else ""
            det = f"<div>{e(f.detail)}</div>" if f.detail else ""
            out.append(f"<div class='f'><span><span class='b {f.severity}'>{f.severity}</span></span><div><strong>{e(f.title)}"
                       f"</strong>{tag}{det}</div></div>")
        if r.good:
            out.append("<h3>What looks good</h3><ul class='good'>" + "".join(f"<li>{e(x)}</li>" for x in r.good) + "</ul>")
        acts = actions_for(r)
        if acts:
            out.append("<h3>Recommended actions - beyond the local check</h3><ol class='actions'>" +
                       "".join(f"<li>{e(a)}</li>" for _, a in acts) + "</ol>")
        out.append("</section>")
    out.append(f"<section class='card next'><h2>Next step: {LOCAL_TOOL}</h2><p>Run <strong>{LOCAL_TOOL}</strong> ({LOCAL_CHECK}) on each affected "
               f"server - the only way to see whether it is patched and whether it has already been attacked. "
               f"Start PowerShell <strong>as Administrator</strong>:</p><pre>powershell.exe "
               f"-ExecutionPolicy Bypass -File .\\{LOCAL_CHECK}</pre><p>It verifies the patch level of all three "
               f"vulnerabilities, searches logs and files for signs of attack, guides you through installing the updates "
               f"and checks the hardening. Download: <a href='{TOOLKIT_URL}'>{TOOLKIT_URL}</a></p></section>")
    out.append(f"</main><footer><p>Authorization to test confirmed by the operator: {e(AUTHORIZATION['confirmed'])}</p>"
               f"<p><strong>Disclaimer.</strong> {e(DISCLAIMER)}</p>"
               f"<p>Developed by secuvera GmbH with AI assistance (Claude, Anthropic); reviewed and tested by secuvera. "
               f"Full notice: DISCLAIMER.md in the repository.</p><p>secuvera GmbH · "
               f"<a href='https://www.secuvera.de'>www.secuvera.de</a> · <a href='{REPO_URL}'>{REPO_URL}</a></p></footer>"
               f"</body></html>")
    with open(path, "w", encoding="utf-8") as f:
        f.write("".join(out))


def main() -> int:
    p = argparse.ArgumentParser(
        prog="ahoiis_remote.py",
        description="secuvera external check for NemesIIS (CVE-2026-142748), iis2bleed (CVE-2026-145705), "
                    "CVE-2026-105519 and typical IIS / Exchange exposure. Non-invasive: no exploits, no logins, "
                    "no patch-level verdict.",
        epilog=f"{REPO_URL}  |  Disclaimer: {DISCLAIMER}")
    p.add_argument("targets", nargs="*", help="host, host:port, https://host:port or IP")
    p.add_argument("-l", "--list", help="file with one target per line")
    p.add_argument("--host", help="host name for Host header and SNI (e.g. when testing an IP)")
    p.add_argument("--sni", help="different SNI name (default: --host or target)")
    p.add_argument("--shortname", action="store_true", help="8.3 short-name difference test (4 requests)")
    p.add_argument("--no-exchange", action="store_true", help="skip Exchange endpoints")
    p.add_argument("--no-apps", action="store_true", help="skip other IIS applications")
    p.add_argument("--no-login", action="store_true", help="skip the common login paths")
    p.add_argument("--login-paths", help="file with additional login paths to check (one per line, optional label after a space)")
    p.add_argument("--no-ntlm", action="store_true", help="do not read the NTLM challenge")
    p.add_argument("--no-tls", action="store_true", help="skip certificate and legacy TLS checks")
    p.add_argument("--no-extra-ports", action="store_true", help="do not check ports 444 and 80 on Exchange")
    p.add_argument("-t", "--timeout", type=float, default=8.0, help="timeout in seconds (default 8)")
    p.add_argument("-d", "--delay", type=float, default=0.2, help="pause between requests in seconds (default 0.2)")
    p.add_argument("-w", "--workers", type=int, default=4, help="targets checked in parallel (default 4)")
    p.add_argument("-v", "--verbose", action="store_true", help="also show the evidence behind each result")
    p.add_argument("--json", help="write results as JSON")
    p.add_argument("--csv", help="write results as CSV (semicolon separated)")
    p.add_argument("--html", help="write an HTML report")
    p.add_argument("--i-am-authorized", action="store_true",
                   help="confirm without prompt that you are authorized to test all targets (for scripted runs)")
    p.add_argument("--list-paths", action="store_true",
                   help="show every path and port that is checked, then exit (sends nothing)")
    p.add_argument("--plain", action="store_true", help="plain ASCII output: no colours, no animation")
    p.add_argument("--version", action="version", version=f"{TOOL} {VERSION} (secuvera GmbH)")
    args = p.parse_args()

    args.extra_login_paths = []
    if args.login_paths:
        with open(args.login_paths, encoding="utf-8") as f:
            for ln in f:
                ln = ln.strip()
                if ln and not ln.startswith("#"):
                    path, _, label = ln.partition(" ")
                    args.extra_login_paths.append(("/" + path.lstrip("/"), label.strip()))
    if args.list_paths:
        list_paths()
        return 0
    targets = list(args.targets)
    if args.list:
        with open(args.list, encoding="utf-8") as f:
            targets += [ln.strip() for ln in f if ln.strip() and not ln.lstrip().startswith("#")]
    if not targets:
        p.error("no targets given")

    tty = sys.stdout.isatty() and not args.plain and os.environ.get("NO_COLOR") is None
    enc_ok = (sys.stdout.encoding or "").lower().replace("-", "") in ("utf8", "utf16")
    ui = UI(color=tty, fancy=enc_ok and not args.plain)
    banner(ui, len(targets))
    how = confirm_authorization(ui, targets, args.i_am_authorized)
    if not how:
        return 3
    AUTHORIZATION["confirmed"] = f"{how}, {time.strftime('%Y-%m-%d %H:%M:%S')}"
    print()

    with Progress(ui, len(targets), enabled=tty and sys.stderr.isatty() and ui.fancy) as prog:
        args.progress = prog

        def run(tg: str) -> Result:
            # Fallback: an unexpected answer must never stop the run or hide the other targets
            try:
                res = check_target(tg, args)
            except Exception as e:  # noqa: BLE001
                res = Result(target=tg.strip())
                res.error = (f"unexpected situation, not covered by this tool ({type(e).__name__}: {e}). "
                             f"Nothing could be concluded for this target - check it manually and please report "
                             f"this case: {REPO_URL}/issues")
            prog.finish(res.target)
            return res
        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as ex:
            results = list(ex.map(run, targets))
    for r in results:
        print_result(r, ui, args.verbose)
    print_summary(results, ui)
    for fn, path in ((write_json, args.json), (write_csv, args.csv), (write_html, args.html)):
        if path:
            fn(path, results)
            print(f"  {ui.fg('✓' if ui.fancy else '+', 'green', bold=True)} written: {path}")
    sevs = {f.severity for r in results for f in r.findings}
    return 2 if "HIGH" in sevs else 1 if "MEDIUM" in sevs else 0


if __name__ == "__main__":
    sys.exit(main())
