#!/usr/bin/env python3
"""
Drixurl — agregador passivo de URLs/subdomínios (múltiplas fontes OSINT).
Saída de dados para stdout (pipes); progresso em stderr.

Fontes sem chave: Wayback, OTX, URLScan, crt.sh, Common Crawl, BufferOver,
HackerTarget, Anubis (JLDC), ThreatCrowd, RapidDNS (HTML).

Opcionais (variáveis de ambiente): VT_API_KEY, SHODAN_API_KEY, CENSYS_API_ID +
CENSYS_API_SECRET, CERTSPOTTER_API_TOKEN, CHAOS_API_KEY (ProjectDiscovery DNS).
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock
from urllib.parse import quote, urlparse

import requests
import requests.exceptions
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; Drixurl/2.1; +https://example.local)",
    "Accept": "application/json,text/plain,*/*",
}

# Chaves curtas usadas em --sources (ordem exibida na ajuda)
SOURCE_KEYS: tuple[str, ...] = (
    "wayback",
    "otx",
    "urlscan",
    "crtsh",
    "commoncrawl",
    "bufferover",
    "hackertarget",
    "anubis",
    "threatcrowd",
    "rapiddns",
    "virustotal",
    "shodan",
    "censys",
    "certspotter",
    "chaos",
)

LABELS: dict[str, str] = {
    "wayback": "Wayback Machine",
    "otx": "AlienVault OTX",
    "urlscan": "URLScan",
    "crtsh": "crt.sh",
    "commoncrawl": "Common Crawl (índice)",
    "bufferover": "BufferOver (dns.bufferover.run)",
    "hackertarget": "HackerTarget hostsearch",
    "anubis": "Anubis (JLDC)",
    "threatcrowd": "ThreatCrowd",
    "rapiddns": "RapidDNS (HTML)",
    "virustotal": "VirusTotal (API)",
    "shodan": "Shodan DNS (API)",
    "censys": "Censys certs (API)",
    "certspotter": "CertSpotter (API)",
    "chaos": "ProjectDiscovery Chaos DNS (API)",
}

DEFAULT_SOURCES = (
    "wayback,otx,urlscan,crtsh,bufferover,hackertarget,anubis,threatcrowd"
)


def eprint(*args, **kwargs) -> None:
    kwargs.setdefault("flush", True)
    print(*args, file=sys.stderr, **kwargs)


def emit(*args, **kwargs) -> None:
    """Stdout com flush (pipes no Windows não travam)."""
    kwargs.setdefault("flush", True)
    print(*args, file=sys.stdout, **kwargs)


def parse_hostname(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        raise ValueError("Domínio vazio.")
    if "://" not in s:
        s = "https://" + s
    p = urlparse(s)
    host = (p.hostname or "").strip().lower().rstrip(".")
    if not host or not re.match(r"^[a-z0-9.-]+$", host):
        raise ValueError(f"Hostname inválido: {raw!r}")
    return host


def registered_domain(host: str) -> str:
    parts = host.lower().split(".")
    if len(parts) < 2:
        return host
    return ".".join(parts[-2:])


def host_in_scope(url_host: str, scope_root: str) -> bool:
    h = (url_host or "").lower().rstrip(".")
    r = scope_root.lower().rstrip(".")
    if not h or not r:
        return False
    return h == r or h.endswith("." + r)


def safe_url_line(u: str) -> str | None:
    u = (u or "").strip()
    if not u or u.startswith("#"):
        return None
    if "://" not in u:
        u = "https://" + u
    try:
        p = urlparse(u)
        if p.scheme not in ("http", "https") or not p.netloc:
            return None
        return u.split("#", 1)[0].strip()
    except Exception:
        return None


def parse_sources_arg(raw: str | None) -> set[str]:
    allowed = frozenset(SOURCE_KEYS)
    s = (raw or "").strip().lower()
    if not s or s == "default":
        return {x.strip() for x in DEFAULT_SOURCES.split(",") if x.strip()}
    if s == "all":
        return set(allowed)
    parts = {p.strip().lower() for p in raw.split(",") if p.strip()}
    unknown = parts - set(allowed)
    if unknown:
        raise ValueError(
            f"Fontes desconhecidas: {', '.join(sorted(unknown))}. "
            f"Use: {', '.join(SOURCE_KEYS)} ou all/default"
        )
    return parts


class DrixSession:
    def __init__(
        self,
        scope_root: str,
        apex_for_sources: str,
        verify_tls: bool,
        *,
        wayback_limit: int,
        commoncrawl_pages: int,
        commoncrawl_page_size: int,
    ) -> None:
        self.scope_root = scope_root
        self.apex = apex_for_sources
        self.verify_tls = verify_tls
        self.wayback_limit = max(100, min(int(wayback_limit), 500_000))
        self.commoncrawl_pages = max(1, min(int(commoncrawl_pages), 500))
        self.commoncrawl_page_size = max(100, min(int(commoncrawl_page_size), 10_000))
        self._lock = Lock()
        self.urls: set[str] = set()
        self._session = requests.Session()
        self._session.headers.update(HEADERS)
        self._cc_index_url: str | None = None  # URL base do índice (campo cdx-api)

    def add_url(self, raw: str) -> None:
        line = safe_url_line(raw)
        if not line:
            return
        try:
            host = urlparse(line).hostname
            if not host or not host_in_scope(host, self.scope_root):
                return
        except Exception:
            return
        with self._lock:
            self.urls.add(line)

    def add_host_as_https(self, host: str) -> None:
        host = (host or "").strip().lower().rstrip(".")
        if not host or "*" in host or " " in host or "/" in host:
            return
        if host_in_scope(host, self.scope_root):
            self.add_url("https://" + host)

    def request(
        self,
        method: str,
        url: str,
        *,
        timeout: float | tuple[float, float] = 45.0,
        max_retries: int = 2,
        **kwargs,
    ) -> requests.Response | None:
        """
        timeout: segundos de leitura (connect ~20%% desse valor, teto 20s),
                 ou tupla (connect, read) em segundos.
        Erros de DNS/conexão não repetem backoff longo (evita “travamento”).
        """
        kwargs.setdefault("verify", self.verify_tls)
        if isinstance(timeout, tuple) and len(timeout) == 2:
            to: tuple[float, float] = (float(timeout[0]), float(timeout[1]))
        else:
            rt = float(timeout)
            ct = min(20.0, max(5.0, rt * 0.22))
            to = (ct, rt)
        kwargs["timeout"] = to

        max_retries = max(1, min(int(max_retries), 6))
        last_exc: BaseException | None = None
        conn_err_types = (
            requests.exceptions.ConnectionError,
            requests.exceptions.InvalidURL,
            requests.exceptions.InvalidSchema,
        )

        for attempt in range(max_retries):
            try:
                r = self._session.request(method, url, **kwargs)
                if r.status_code in (429, 500, 502, 503, 504):
                    time.sleep(min(8.0, 1.2 * (attempt + 1)))
                    continue
                return r
            except requests.exceptions.Timeout as e:
                last_exc = e
                if attempt + 1 >= max_retries:
                    break
                time.sleep(min(6.0, 1.0 * (attempt + 1)))
            except conn_err_types as e:
                last_exc = e
                break
            except OSError as e:
                last_exc = e
                break
            except requests.exceptions.RequestException as e:
                last_exc = e
                break
        if last_exc:
            eprint(f"[-] Request falhou: {url} — {last_exc}")
        return None

    # --- Fontes existentes ---

    def wayback(self) -> int:
        eprint(
            "[*] Wayback: baixando CDX (dominios grandes: varios minutos; read timeout 300s)..."
        )
        count = 0
        lim = self.wayback_limit
        templates = (
            f"https://web.archive.org/cdx/search/cdx?url=*.{self.apex}/*"
            f"&output=json&fl=original&collapse=urlkey&limit={lim}",
            f"https://web.archive.org/cdx/search/cdx?url={self.apex}/*"
            f"&output=json&fl=original&collapse=urlkey&limit={lim}",
        )
        for cdx in templates:
            r = self.request(
                "GET",
                cdx,
                timeout=(25.0, 300.0),
                max_retries=2,
            )
            if not r or r.status_code != 200:
                if r is not None:
                    eprint(f"[-] Wayback HTTP {r.status_code}")
                continue
            try:
                data = r.json()
            except json.JSONDecodeError:
                eprint("[-] Wayback: JSON inválido")
                continue
            if not isinstance(data, list) or len(data) < 2:
                continue
            for row in data[1:]:
                if isinstance(row, list) and row:
                    self.add_url(row[0])
                    count += 1
        eprint(f"[+] Wayback OK (~{count} linhas CDX)")
        return count

    def otx(self) -> int:
        total = 0
        page = 1
        while page <= 200:
            url = (
                f"https://otx.alienvault.com/api/v1/indicators/domain/"
                f"{self.apex}/url_list?page={page}"
            )
            r = self.request(
                "GET",
                url,
                timeout=(10.0, 40.0),
                max_retries=2,
            )
            if not r or r.status_code != 200:
                if r is not None:
                    eprint(f"[-] OTX HTTP {r.status_code} (page {page})")
                break
            try:
                data = r.json()
            except json.JSONDecodeError:
                eprint("[-] OTX: JSON inválido")
                break
            items = data.get("url_list") or []
            if not items:
                break
            for item in items:
                self.add_url(item.get("url") or "")
                total += 1
            page += 1
        eprint(f"[+] OTX OK ({total} URLs, {page - 1} página(s))")
        return total

    def urlscan(self) -> int:
        eprint("[*] URLScan: busca publica (pode demorar se houver muitas paginas)...")
        total = 0
        search_after: str | None = None
        stagnant_pages = 0
        for _ in range(500):
            size_before = len(self.urls)
            params: dict[str, str | int] = {
                "q": f"domain:{self.apex}",
                "size": 10000,
            }
            if search_after:
                params["search_after"] = search_after
            r = self.request(
                "GET",
                "https://urlscan.io/api/v1/search/",
                params=params,
                timeout=(12.0, 55.0),
                max_retries=2,
            )
            if not r or r.status_code != 200:
                if r is not None and r.status_code == 429:
                    eprint("[-] URLScan rate limit")
                elif r is not None:
                    eprint(f"[-] URLScan HTTP {r.status_code}")
                break
            try:
                data = r.json()
            except json.JSONDecodeError:
                eprint("[-] URLScan: JSON inválido")
                break
            results = data.get("results") or []
            if not results:
                break
            for item in results:
                page = item.get("page") or {}
                self.add_url(page.get("url") or "")
                total += 1
            if len(self.urls) == size_before:
                stagnant_pages += 1
                if stagnant_pages >= 2:
                    eprint("[-] URLScan: paginação sem novos resultados")
                    break
            else:
                stagnant_pages = 0
            if not data.get("has_more"):
                break
            last = results[-1]
            sort = last.get("sort")
            if isinstance(sort, list) and len(sort) >= 2:
                search_after = f"{sort[0]},{sort[1]}"
            else:
                break
        eprint(f"[+] URLScan OK ({total})")
        return total

    def crtsh(self) -> int:
        eprint("[*] crt.sh: aguardando JSON de certificados (read timeout 180s)...")
        q = f"https://crt.sh/?q=%25.{self.apex}&output=json"
        r = self.request(
            "GET",
            q,
            timeout=(15.0, 180.0),
            max_retries=2,
        )
        if not r or r.status_code != 200:
            if r is not None:
                eprint(f"[-] crt.sh HTTP {r.status_code}")
            return 0
        try:
            data = r.json()
        except json.JSONDecodeError:
            eprint("[-] crt.sh: JSON inválido")
            return 0
        count = 0
        if not isinstance(data, list):
            return 0
        for item in data:
            raw = (item.get("name_value") or "").replace("\x00", "")
            for sub in raw.split("\n"):
                sub = sub.strip().lower()
                if not sub:
                    continue
                sub = sub.removeprefix("*.") if sub.startswith("*.") else sub
                self.add_host_as_https(sub)
                count += 1
        eprint(f"[+] crt.sh OK ({count} nomes)")
        return count

    # --- Common Crawl ---

    def _commoncrawl_pick_index(self) -> str | None:
        if self._cc_index_url:
            return self._cc_index_url
        r = self.request(
            "GET",
            "https://index.commoncrawl.org/collinfo.json",
            timeout=(10.0, 35.0),
            max_retries=1,
        )
        if not r or r.status_code != 200:
            eprint("[-] Common Crawl: collinfo indisponível")
            return None
        try:
            rows = r.json()
        except json.JSONDecodeError:
            return None
        if not isinstance(rows, list):
            return None
        mains: list[dict] = []
        for row in rows:
            if isinstance(row, dict) and isinstance(row.get("id"), str):
                if row["id"].startswith("CC-MAIN"):
                    mains.append(row)
        if not mains:
            return None
        mains.sort(key=lambda x: str(x.get("from") or ""), reverse=True)
        chosen = mains[0]
        api = chosen.get("cdx-api")
        if isinstance(api, str) and api.startswith("http"):
            self._cc_index_url = api.rstrip("/")
        else:
            cid = chosen.get("id")
            if isinstance(cid, str):
                self._cc_index_url = f"https://index.commoncrawl.org/{cid}-index"
        if self._cc_index_url:
            eprint(f"[*] Common Crawl índice: {self._cc_index_url}")
        return self._cc_index_url

    def commoncrawl(self) -> int:
        base = self._commoncrawl_pick_index()
        if not base:
            return 0
        total_rows = 0
        lim = self.commoncrawl_page_size
        for page in range(self.commoncrawl_pages):
            params = {
                "url": self.apex,
                "matchType": "domain",
                "output": "json",
                "fl": "url",
                "collapse": "urlkey",
                "limit": lim,
                "page": page,
            }
            r = self.request(
                "GET",
                base,
                params=params,
                timeout=(18.0, 120.0),
                max_retries=2,
            )
            if r.status_code == 404:
                if page == 0:
                    try:
                        msg = r.json()
                        if isinstance(msg, dict):
                            eprint(f"[*] Common Crawl: {msg.get('message', '404')}")
                    except Exception:
                        eprint("[*] Common Crawl: 404")
                break
            if r.status_code == 400 and page > 0:
                break
            if not r or r.status_code != 200:
                if r is not None:
                    eprint(f"[-] Common Crawl HTTP {r.status_code} (page {page})")
                break
            added = 0
            text = (r.text or "").strip()
            if text.startswith("["):
                try:
                    data = json.loads(text)
                except json.JSONDecodeError:
                    break
                if isinstance(data, list) and len(data) >= 2:
                    for row in data[1:]:
                        if isinstance(row, list) and row:
                            self.add_url(str(row[0]))
                            added += 1
                        elif isinstance(row, dict) and row.get("url"):
                            self.add_url(str(row["url"]))
                            added += 1
            else:
                for line in text.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(obj, dict) and obj.get("url"):
                        self.add_url(str(obj["url"]))
                        added += 1
            total_rows += added
            if added == 0:
                break
        eprint(f"[+] Common Crawl OK (~{total_rows} URLs agregadas)")
        return total_rows

    # --- BufferOver ---

    def bufferover(self) -> int:
        q = quote(f".{self.apex}", safe="")
        r = self.request(
            "GET",
            f"https://dns.bufferover.run/dns?q={q}",
            timeout=(8.0, 28.0),
            max_retries=1,
        )
        if not r or r.status_code != 200:
            if r is not None:
                eprint(f"[-] BufferOver HTTP {r.status_code}")
            return 0
        try:
            data = r.json()
        except json.JSONDecodeError:
            eprint("[-] BufferOver: JSON inválido")
            return 0
        n = 0
        for key in ("FDNS_A", "RDNS_A"):
            arr = data.get(key) or []
            if not isinstance(arr, list):
                continue
            for line in arr:
                if not isinstance(line, str):
                    continue
                parts = line.split(",")
                host = parts[-1].strip().lower() if parts else ""
                if host and "." in host:
                    self.add_host_as_https(host)
                    n += 1
        eprint(f"[+] BufferOver OK ({n} entradas brutas)")
        return n

    # --- HackerTarget ---

    def hackertarget(self) -> int:
        r = self.request(
            "GET",
            "https://api.hackertarget.com/hostsearch/",
            params={"q": self.apex},
            timeout=(10.0, 35.0),
            max_retries=1,
        )
        if not r or r.status_code != 200:
            if r is not None:
                eprint(f"[-] HackerTarget HTTP {r.status_code}")
            return 0
        n = 0
        for line in r.text.splitlines():
            line = line.strip()
            if not line or "," not in line:
                continue
            host = line.split(",", 1)[0].strip().lower()
            if host:
                self.add_host_as_https(host)
                n += 1
        eprint(f"[+] HackerTarget OK ({n} hosts)")
        return n

    # --- Anubis JLDC ---

    def anubis(self) -> int:
        r = self.request(
            "GET",
            f"https://jldc.me/anubis/subdomains/{self.apex}",
            timeout=(10.0, 40.0),
            max_retries=1,
        )
        if not r or r.status_code != 200:
            if r is not None:
                eprint(f"[-] Anubis HTTP {r.status_code}")
            return 0
        try:
            data = r.json()
        except json.JSONDecodeError:
            eprint("[-] Anubis: JSON inválido")
            return 0
        if not isinstance(data, list):
            return 0
        n = 0
        for item in data:
            if not isinstance(item, str):
                continue
            h = item.strip().lower().rstrip(".")
            if not h:
                continue
            if h.endswith(self.apex) or h == self.apex:
                self.add_host_as_https(h)
                n += 1
            elif "." not in h and self.apex:
                self.add_host_as_https(f"{h}.{self.apex}")
                n += 1
        eprint(f"[+] Anubis OK ({n})")
        return n

    # --- ThreatCrowd ---

    def threatcrowd(self) -> int:
        r = self.request(
            "GET",
            "https://www.threatcrowd.org/searchApi/v2/domain/report/",
            params={"domain": self.apex},
            timeout=(8.0, 30.0),
            max_retries=1,
        )
        if not r or r.status_code != 200:
            if r is not None:
                eprint(f"[-] ThreatCrowd HTTP {r.status_code}")
            return 0
        try:
            data = r.json()
        except json.JSONDecodeError:
            eprint("[-] ThreatCrowd: JSON inválido")
            return 0
        n = 0
        for sub in data.get("subdomains") or []:
            if isinstance(sub, str):
                self.add_host_as_https(sub)
                n += 1
        for u in data.get("resolutions") or []:
            if isinstance(u, dict):
                hostname = u.get("hostname") or u.get("domain")
                if isinstance(hostname, str):
                    self.add_host_as_https(hostname)
                    n += 1
        eprint(f"[+] ThreatCrowd OK ({n} refs)")
        return n

    # --- RapidDNS (HTML) ---

    def rapiddns(self) -> int:
        r = self.request(
            "GET",
            f"https://rapiddns.io/subdomain/{self.apex}",
            params={"full": "1"},
            timeout=(12.0, 50.0),
            max_retries=1,
        )
        if not r or r.status_code != 200:
            if r is not None:
                eprint(f"[-] RapidDNS HTTP {r.status_code}")
            return 0
        apex_re = re.escape(self.apex)
        pat = re.compile(rf"\b([a-z0-9](?:[a-z0-9\-_]{{0,61}}[a-z0-9])?\.)+{apex_re}\b", re.I)
        seen: set[str] = set()
        n = 0
        for m in pat.finditer(r.text):
            h = m.group(0).lower().rstrip(".")
            if h not in seen:
                seen.add(h)
                self.add_host_as_https(h)
                n += 1
        eprint(f"[+] RapidDNS OK ({n} hosts via regex)")
        return n

    # --- VirusTotal (chave) ---

    def virustotal(self) -> int:
        key = (os.environ.get("VT_API_KEY") or os.environ.get("VIRUSTOTAL_API_KEY") or "").strip()
        if not key:
            eprint("[*] VirusTotal: ignorado (defina VT_API_KEY)")
            return 0
        headers = {"x-apikey": key}
        n = 0
        url: str | None = (
            f"https://www.virustotal.com/api/v3/domains/{quote(self.apex, safe='')}/subdomains?limit=40"
        )
        for _ in range(80):
            if not url:
                break
            r = self.request("GET", url, headers=headers, timeout=35)
            if not r or r.status_code != 200:
                if r is not None:
                    eprint(f"[-] VirusTotal subdomains HTTP {r.status_code}")
                break
            try:
                data = r.json()
            except json.JSONDecodeError:
                break
            for item in (data.get("data") or []):
                if isinstance(item, dict):
                    sid = item.get("id") or ""
                    if isinstance(sid, str) and sid:
                        self.add_host_as_https(sid)
                        n += 1
            links = data.get("links") or {}
            nxt = links.get("next") if isinstance(links, dict) else None
            url = nxt if isinstance(nxt, str) and nxt.startswith("http") else None

        url = f"https://www.virustotal.com/api/v3/domains/{quote(self.apex, safe='')}/urls?limit=40"
        for _ in range(80):
            if not url:
                break
            r = self.request("GET", url, headers=headers, timeout=35)
            if not r or r.status_code != 200:
                if r is not None:
                    eprint(f"[-] VirusTotal urls HTTP {r.status_code}")
                break
            try:
                data = r.json()
            except json.JSONDecodeError:
                break
            for item in (data.get("data") or []):
                if isinstance(item, dict):
                    u = (item.get("attributes") or {}).get("url")
                    if isinstance(u, str):
                        self.add_url(u)
                        n += 1
            links = data.get("links") or {}
            nxt = links.get("next") if isinstance(links, dict) else None
            url = nxt if isinstance(nxt, str) and nxt.startswith("http") else None
        eprint(f"[+] VirusTotal OK ({n} itens agregados)")
        return n

    # --- Shodan DNS ---

    def shodan(self) -> int:
        key = (os.environ.get("SHODAN_API_KEY") or "").strip()
        if not key:
            eprint("[*] Shodan: ignorado (defina SHODAN_API_KEY)")
            return 0
        r = self.request(
            "GET",
            f"https://api.shodan.io/dns/domain/{quote(self.apex, safe='')}",
            params={"key": key},
            timeout=35,
        )
        if not r or r.status_code != 200:
            if r is not None:
                eprint(f"[-] Shodan HTTP {r.status_code}")
            return 0
        try:
            data = r.json()
        except json.JSONDecodeError:
            return 0
        subs = data.get("subdomains") or []
        if not isinstance(subs, list):
            return 0
        n = 0
        for s in subs:
            if isinstance(s, str) and s.strip():
                self.add_host_as_https(f"{s.strip().lower()}.{self.apex}")
                n += 1
        eprint(f"[+] Shodan DNS OK ({n} subdomínios)")
        return n

    # --- Censys (cert search) ---

    def censys(self) -> int:
        cid = (os.environ.get("CENSYS_API_ID") or "").strip()
        csec = (os.environ.get("CENSYS_API_SECRET") or "").strip()
        if not cid or not csec:
            eprint("[*] Censys: ignorado (CENSYS_API_ID + CENSYS_API_SECRET)")
            return 0
        auth = base64.b64encode(f"{cid}:{csec}".encode()).decode()
        headers = {"Authorization": f"Basic {auth}"}
        n = 0
        cursor: str | None = None
        for _ in range(40):
            params: dict[str, str | int] = {
                "q": f"parsed.names: {self.apex}",
                "per_page": 100,
            }
            if cursor:
                params["cursor"] = cursor
            r = self.request(
                "GET",
                "https://search.censys.io/api/v2/certificates/search",
                headers=headers,
                params=params,
                timeout=40,
            )
            if not r or r.status_code != 200:
                if r is not None:
                    eprint(f"[-] Censys HTTP {r.status_code}")
                break
            try:
                data = r.json()
            except json.JSONDecodeError:
                break
            res = (data.get("result") or {}).get("hits") or []
            for hit in res:
                if not isinstance(hit, dict):
                    continue
                names = hit.get("names") or []
                if isinstance(names, list):
                    for name in names:
                        if isinstance(name, str):
                            self.add_host_as_https(name)
                            n += 1
            cursor = (data.get("result") or {}).get("links", {}).get("next")
            if not isinstance(cursor, str) or not cursor:
                break
        eprint(f"[+] Censys certs OK ({n} nomes)")
        return n

    # --- CertSpotter ---

    def certspotter(self) -> int:
        token = (
            os.environ.get("CERTSPOTTER_API_TOKEN")
            or os.environ.get("SSLMATE_API_KEY")
            or ""
        ).strip()
        if not token:
            eprint("[*] CertSpotter: ignorado (CERTSPOTTER_API_TOKEN)")
            return 0
        r = self.request(
            "GET",
            "https://api.certspotter.com/v1/issuances",
            headers={"Authorization": f"Bearer {token}"},
            params={
                "domain": self.apex,
                "include_subdomains": "true",
                "expand": "dns_names",
                "match_wildcards": "true",
            },
            timeout=40,
        )
        if not r or r.status_code != 200:
            if r is not None:
                eprint(f"[-] CertSpotter HTTP {r.status_code}")
            return 0
        try:
            rows = r.json()
        except json.JSONDecodeError:
            return 0
        if not isinstance(rows, list):
            return 0
        n = 0
        for row in rows:
            if not isinstance(row, dict):
                continue
            for name in row.get("dns_names") or []:
                if isinstance(name, str):
                    self.add_host_as_https(name)
                    n += 1
        eprint(f"[+] CertSpotter OK ({n} nomes)")
        return n

    # --- ProjectDiscovery Chaos ---

    def chaos(self) -> int:
        key = (
            os.environ.get("CHAOS_API_KEY")
            or os.environ.get("PDCP_API_KEY")
            or os.environ.get("PROJECTDISCOVERY_API_KEY")
            or ""
        ).strip()
        if not key:
            eprint("[*] Chaos DNS: ignorado (CHAOS_API_KEY ou PDCP_API_KEY)")
            return 0
        r = self.request(
            "GET",
            f"https://dns.projectdiscovery.io/dns/{quote(self.apex, safe='')}",
            headers={"Authorization": key},
            timeout=40,
        )
        if not r or r.status_code != 200:
            if r is not None:
                eprint(f"[-] Chaos HTTP {r.status_code}")
            return 0
        try:
            data = r.json()
        except json.JSONDecodeError:
            return 0
        subs = data.get("subdomains") or []
        if not isinstance(subs, list):
            return 0
        n = 0
        for s in subs:
            if not isinstance(s, str) or not s.strip():
                continue
            h = s.strip().lower().rstrip(".")
            if h.endswith(self.apex):
                self.add_host_as_https(h)
            else:
                self.add_host_as_https(f"{h}.{self.apex}")
            n += 1
        eprint(f"[+] Chaos DNS OK ({n})")
        return n


def extract_hosts(urls: set[str]) -> list[str]:
    hosts: set[str] = set()
    for u in urls:
        try:
            h = urlparse(u).hostname
            if h:
                hosts.add(h.lower())
        except Exception:
            pass
    return sorted(hosts)


def run(
    input_domain: str,
    *,
    json_mode: bool,
    hosts_only: bool,
    quiet: bool,
    verify_tls: bool,
    apex_override: str | None,
    workers: int,
    sources: set[str],
    wayback_limit: int,
    commoncrawl_pages: int,
    commoncrawl_page_size: int,
) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(line_buffering=True)
        except Exception:
            pass

    hostname = parse_hostname(input_domain)
    scope_root = registered_domain(hostname)
    apex = (apex_override or "").strip().lower().rstrip(".") or scope_root

    active_labels = [LABELS[k] for k in SOURCE_KEYS if k in sources]

    if not quiet:
        eprint(f"[*] Alvo (hostname): {hostname}")
        eprint(f"[*] Escopo eTLD+1: {scope_root}  |  Apex consultas: {apex}")
        eprint(f"[*] Fontes ativas ({len(active_labels)}): {', '.join(active_labels)}")
        if "wayback" in sources:
            eprint(f"[*] Limite CDX Wayback por consulta: {wayback_limit}")
        if "commoncrawl" in sources:
            eprint(
                f"[*] Common Crawl: até {commoncrawl_pages} páginas × {commoncrawl_page_size} URLs/página"
            )
        eprint("")

    ds = DrixSession(
        scope_root=scope_root,
        apex_for_sources=apex,
        verify_tls=verify_tls,
        wayback_limit=wayback_limit,
        commoncrawl_pages=commoncrawl_pages,
        commoncrawl_page_size=commoncrawl_page_size,
    )

    all_tasks = {
        "wayback": ds.wayback,
        "otx": ds.otx,
        "urlscan": ds.urlscan,
        "crtsh": ds.crtsh,
        "commoncrawl": ds.commoncrawl,
        "bufferover": ds.bufferover,
        "hackertarget": ds.hackertarget,
        "anubis": ds.anubis,
        "threatcrowd": ds.threatcrowd,
        "rapiddns": ds.rapiddns,
        "virustotal": ds.virustotal,
        "shodan": ds.shodan,
        "censys": ds.censys,
        "certspotter": ds.certspotter,
        "chaos": ds.chaos,
    }
    tasks = {k: all_tasks[k] for k in sources if k in all_tasks}
    if not tasks:
        eprint("[-] Nenhuma fonte selecionada.")
        return 2

    with ThreadPoolExecutor(max_workers=min(max(1, workers), len(tasks))) as ex:
        futs = {ex.submit(fn): name for name, fn in tasks.items()}
        for fut in as_completed(futs):
            name = futs[fut]
            try:
                fut.result()
            except Exception as e:
                eprint(f"[-] {name} exceção: {e}")

    urls_sorted = sorted(ds.urls)
    hosts_sorted = extract_hosts(ds.urls)

    if json_mode:
        payload = {
            "hostname": hostname,
            "scope": scope_root,
            "apex_sources": apex,
            "urls": urls_sorted,
            "subdomains": hosts_sorted,
            "counts": {"urls": len(urls_sorted), "hosts": len(hosts_sorted)},
        }
        emit(json.dumps(payload, ensure_ascii=False, indent=2))
    elif hosts_only:
        for h in hosts_sorted:
            emit(h)
    else:
        for u in urls_sorted:
            emit(u)

    if not quiet:
        eprint(f"\n[+] Concluído — URLs únicas: {len(urls_sorted)} | Hosts únicos: {len(hosts_sorted)}")
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Agregador OSINT de URLs/subdomínios. Stdout = dados; stderr = progresso.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        epilog=(
            "Fontes (--sources): "
            + ", ".join(SOURCE_KEYS)
            + ". Atalhos: default (conjunto rápido), all (todas).\n"
            "Chaves opcionais: VT_API_KEY, SHODAN_API_KEY, CENSYS_API_ID, CENSYS_API_SECRET, "
            "CERTSPOTTER_API_TOKEN, CHAOS_API_KEY (ou PDCP_API_KEY)."
        ),
    )
    p.add_argument("-d", "--domain", required=True, help="Domínio ou URL.")
    p.add_argument(
        "--apex",
        default=None,
        help="Domínio raiz explícito (ccTLD / multi-rótulo).",
    )
    p.add_argument(
        "--json",
        dest="emit_json",
        action="store_true",
        help="JSON único no stdout.",
    )
    p.add_argument("--hosts", action="store_true", help="Só hostnames no stdout.")
    p.add_argument("-q", "--quiet", action="store_true", help="Menos stderr.")
    p.add_argument("--insecure", action="store_true", help="TLS sem verificação.")
    p.add_argument("-j", "--jobs", type=int, default=8, help="Workers paralelos.")
    p.add_argument(
        "--sources",
        default="default",
        metavar="LISTA",
        help="default | all | lista separada por vírgula (ver --help).",
    )
    p.add_argument(
        "--wayback-limit",
        type=int,
        default=250_000,
        help="Máx. linhas CDX por consulta Wayback.",
    )
    p.add_argument(
        "--cc-pages",
        type=int,
        default=25,
        help="Máx. páginas Common Crawl (cada uma --cc-page-size URLs).",
    )
    p.add_argument(
        "--cc-page-size",
        type=int,
        default=5000,
        help="Tamanho de pagina Common Crawl (max 10000).",
    )
    return p


def main() -> int:
    args = build_arg_parser().parse_args()
    if args.emit_json and args.hosts:
        eprint("[-] Use apenas um entre --json e --hosts.")
        return 2
    try:
        src = parse_sources_arg(args.sources)
    except ValueError as e:
        eprint(f"[-] {e}")
        return 2
    try:
        return run(
            args.domain,
            json_mode=args.emit_json,
            hosts_only=args.hosts,
            quiet=args.quiet,
            verify_tls=not args.insecure,
            apex_override=args.apex,
            workers=args.jobs,
            sources=src,
            wayback_limit=args.wayback_limit,
            commoncrawl_pages=args.cc_pages,
            commoncrawl_page_size=args.cc_page_size,
        )
    except ValueError as e:
        eprint(f"[-] {e}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
