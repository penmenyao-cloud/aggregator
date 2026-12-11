# -*- coding: utf-8 -*-

# IP quality filter backed by ip.net.coffee (no login / API key needed),
# with an ip-api.com fallback (also free, no key) for IPs the primary
# checker could not score.
#
# For every alive proxy, resolve its `server` to an IP and query
# https://ip.net.coffee/api/iprisk/<ip>, which returns a `trust_score`
# (0-100, higher = more trusted) plus geo/ASN flags. Proxies whose IP
# scores below QUALITY_MIN_SCORE (default 60) are dropped.
#
# When the primary lookup fails (DNS, HTTP error, timeout, rate limit,
# unparsable reply), the fallback queries
# http://ip-api.com/json/<ip> for its proxy/hosting flags. Only a
# residential verdict (proxy=false, hosting=false) keeps the proxy;
# datacenter and proxy verdicts are explicit drops in strict mode.
# A datacenter IP is not dirty by itself, but the fallback cannot prove
# it clean, so strict mode does not rescue it. ip-api.com's free tier
# allows 45 requests/minute, so fallback calls are throttled to one
# per ~1.4 seconds and share the run deadline; verdicts are cached
# like scores, so coverage accumulates across runs.
#
# Fail-open by default: any lookup failure (DNS, HTTP error, timeout,
# rate limit, unparsable reply) keeps the proxy, so a checker outage
# never empties the subscription. Set QUALITY_FAIL_OPEN=0 for strict
# mode, where only proxies with a known score >= QUALITY_MIN_SCORE
# or a residential fallback verdict are kept and every unverified
# proxy is dropped. A circuit breaker plus a global deadline bound
# the total checking time when the checker is down.
#
# Results are cached on disk (QUALITY_CACHE_FILE) with a TTL so
# repeated runs do not re-query the same IP; the workflow persists
# the cache file with actions/cache. A per-run report is written to
# QUALITY_REPORT_FILE for dashboards / debugging.

import concurrent.futures
import ipaddress
import json
import os
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    from logger import logger
except Exception:  # pragma: no cover - standalone use outside the repo
    import logging

    logger = logging.getLogger(__name__)

API_BASE = "https://ip.net.coffee/api/iprisk"
FALLBACK_API_BASE = "http://ip-api.com/json"
FALLBACK_FIELDS = "status,proxy,hosting,country,countryCode,regionName,city,isp,as"
# ip-api.com free tier: 45 requests/minute, so keep one call per 1.4s.
FALLBACK_MIN_INTERVAL = 1.4
_fallback_lock = threading.Lock()
_fallback_last_call = 0.0
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/126.0.0.0 Safari/537.36"
)
REFERER = "https://ip.net.coffee/gpt/"

_REPO_ROOT = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default


def _default_cache_file() -> str:
    return os.environ.get("QUALITY_CACHE_FILE") or os.path.join(_REPO_ROOT, "data", "quality_cache.json")


def _default_report_file() -> str:
    return os.environ.get("QUALITY_REPORT_FILE") or os.path.join(_REPO_ROOT, "data", "quality_report.json")


def _resolve_ip(server: str):
    """Resolve a hostname to one public IP (prefer IPv4). Return None on failure.

    Non-public addresses (private, CGNAT, benchmarking ranges such as a
    DNS wildcard returning 198.18.x.x) are treated as unresolvable so a
    broken resolver can never get a node scored against a fake IP.
    """
    server = (server or "").strip().strip("[]")
    if not server:
        return None
    try:
        ip = ipaddress.ip_address(server)
        return str(ip) if ip.is_global else None
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(server, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except Exception:
        return None
    ipv4, ipv6 = None, None
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        if not ip.is_global:
            continue
        if ":" not in str(ip) and ipv4 is None:
            ipv4 = str(ip)
        elif ":" in str(ip) and ipv6 is None:
            ipv6 = str(ip)
    return ipv4 or ipv6


def _query_ip(ip: str, timeout: float):
    """Query ip.net.coffee for one IP. Return info dict or None on failure."""
    url = f"{API_BASE}/{urllib.parse.quote(ip, safe='')}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Referer": REFERER})
    last_error = None
    for attempt in range(2):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status != 200:
                    last_error = f"HTTP {resp.status}"
                    if resp.status in (429, 500, 502, 503, 504) and attempt == 0:
                        time.sleep(2)
                        continue
                    return None
                data = json.loads(resp.read().decode("utf8", "ignore"))
            score = data.get("trust_score")
            if score is None:
                return None
            return {
                "score": int(score),
                "country": data.get("country") or "",
                "country_code": data.get("countryCode") or "",
                "region": data.get("region") or "",
                "city": data.get("city") or "",
                "asn": data.get("asn") or "",
                "isp": data.get("asOrganization") or data.get("company_name") or "",
                "is_datacenter": bool(data.get("is_datacenter")),
                "is_residential": bool(data.get("isResidential")),
            }
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, ValueError, OSError) as e:
            last_error = str(e)
            if attempt == 0:
                time.sleep(1)
    logger.debug(f"ip quality lookup failed, ip={ip}, error={last_error}")
    return None


def _query_fallback(ip: str, timeout: float):
    """Fallback cleanliness check via ip-api.com (free, no key).

    Returns a verdict dict, or None when ip-api.com gives no usable
    verdict. Verdicts: "residential" (proxy=false, hosting=false),
    "datacenter" (proxy=false, hosting=true), "proxy" (proxy=true).
    Only "residential" is a keep signal; the others are explicit
    drops in strict mode. Calls are throttled to the free tier's
    45 requests/minute with a lock shared across threads. No retry:
    a failed fallback lookup simply leaves the IP unscored.
    """
    global _fallback_last_call
    url = f"{FALLBACK_API_BASE}/{urllib.parse.quote(ip, safe='')}?fields={urllib.parse.quote(FALLBACK_FIELDS, safe=',')}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with _fallback_lock:
        wait = FALLBACK_MIN_INTERVAL - (time.time() - _fallback_last_call)
        if wait > 0:
            time.sleep(wait)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status != 200:
                    return None
                data = json.loads(resp.read().decode("utf8", "ignore"))
        except Exception as e:
            logger.debug(f"ip-api fallback lookup failed, ip={ip}, error={e}")
            return None
        finally:
            _fallback_last_call = time.time()
    if not isinstance(data, dict) or data.get("status") != "success":
        return None
    proxy = bool(data.get("proxy"))
    hosting = bool(data.get("hosting"))
    verdict = "proxy" if proxy else ("datacenter" if hosting else "residential")
    return {
        "score": None,
        "fallback": verdict,
        "country": data.get("country") or "",
        "country_code": data.get("countryCode") or "",
        "region": data.get("regionName") or "",
        "city": data.get("city") or "",
        "asn": data.get("as") or "",
        "isp": data.get("isp") or "",
        "is_datacenter": hosting,
        "is_residential": (not proxy and not hosting),
    }


def _load_cache(path: str, ttl_seconds: float) -> dict:
    try:
        with open(path, "r", encoding="utf8") as f:
            raw = json.load(f)
    except Exception:
        return {}
    if not isinstance(raw, dict):
        return {}
    now = time.time()
    fresh = {}
    for ip, entry in raw.items():
        if not isinstance(entry, dict):
            continue
        if entry.get("score") is None and not entry.get("fallback"):
            continue
        try:
            ts = float(entry.get("ts", 0))
        except (TypeError, ValueError):
            continue
        if now - ts <= ttl_seconds:
            fresh[ip] = entry
    return fresh


def _save_cache(path: str, cache: dict) -> None:
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.tmp"
        with open(tmp, "w", encoding="utf8") as f:
            json.dump(cache, f, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception as e:
        logger.warning(f"cannot save ip quality cache, file={path}, error={e}")


def filter_proxies(proxies, group: str = ""):
    """Drop proxies whose server IP trust_score is below the threshold.

    Returns the filtered list. Lookup failures keep the proxy unless QUALITY_FAIL_OPEN=0, which drops them.
    Always writes the per-run report file when the filter is enabled.
    """
    enabled = os.environ.get("QUALITY_CHECK_ENABLED", "1").strip() not in ("0", "false", "no")
    if not enabled:
        logger.info("ip quality check disabled, skip")
        return proxies
    if not proxies:
        return proxies

    min_score = _env_int("QUALITY_MIN_SCORE", 60)
    fail_open = os.environ.get("QUALITY_FAIL_OPEN", "1").strip() not in ("0", "false", "no")
    max_workers = max(1, _env_int("QUALITY_MAX_WORKERS", 10))
    timeout = max(5.0, _env_float("QUALITY_TIMEOUT", 15.0))
    ttl = max(0.0, _env_float("QUALITY_CACHE_TTL_HOURS", 24.0)) * 3600
    deadline = time.time() + max(60.0, _env_float("QUALITY_DEADLINE_SECONDS", 240.0))
    breaker_limit = max(5, _env_int("QUALITY_BREAKER_FAILURES", 15))
    cache_file = _default_cache_file()
    report_file = _default_report_file()

    # 1. resolve each unique server to an IP (threaded, DNS may be slow)
    servers = []
    seen = set()
    for p in proxies:
        server = (p.get("server") or "") if isinstance(p, dict) else ""
        if server and server not in seen:
            seen.add(server)
            servers.append(server)

    server_ip = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        for server, ip in pool.map(lambda s: (s, _resolve_ip(s)), servers):
            server_ip[server] = ip

    # 2. score each unique IP, reusing fresh cache entries
    cache = _load_cache(cache_file, ttl)
    ips = sorted({ip for ip in server_ip.values() if ip})
    to_query = [ip for ip in ips if ip not in cache]
    results = {ip: cache[ip] for ip in ips if ip in cache}
    failures = 0
    if to_query:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            future_to_ip = {pool.submit(_query_ip, ip, timeout): ip for ip in to_query}
            for future in concurrent.futures.as_completed(future_to_ip):
                ip = future_to_ip[future]
                if time.time() > deadline or failures >= breaker_limit:
                    # checker looks down: stop querying, keep the rest unchecked
                    break
                try:
                    info = future.result()
                except Exception:
                    info = None
                if info is None:
                    failures += 1
                    continue
                failures = 0
                entry = dict(info, ts=time.time())
                results[ip] = entry
                cache[ip] = entry
        _save_cache(cache_file, cache)

    # 2b. fallback: for IPs the primary checker could not score, ask
    # ip-api.com whether the IP is residential. Only a residential
    # verdict is a keep signal. Sequential on purpose: the fallback
    # is already throttled to one call per ~1.4s, so threads add
    # nothing, and a plain loop respects the deadline exactly instead
    # of waiting for queued futures to drain.
    fallback_enabled = os.environ.get("QUALITY_FALLBACK_ENABLED", "1").strip() not in ("0", "false", "no")
    failed_ips = [ip for ip in ips if ip not in results]
    fallback_checked = 0
    if fallback_enabled and failed_ips:
        fallback_timeout = max(5.0, _env_float("QUALITY_FALLBACK_TIMEOUT", 10.0))
        for ip in failed_ips:
            if time.time() > deadline:
                break
            try:
                info = _query_fallback(ip, fallback_timeout)
            except Exception:
                info = None
            if info is None:
                continue
            fallback_checked += 1
            entry = dict(info, ts=time.time())
            results[ip] = entry
            cache[ip] = entry
        _save_cache(cache_file, cache)

    # 3. decide per proxy (fail-open) and build the report
    kept, nodes = [], []
    dropped, unknown, fallback_kept = 0, 0, 0
    for p in proxies:
        if not isinstance(p, dict):
            continue
        name = p.get("name") or ""
        server = (p.get("server") or "").strip()
        ip = server_ip.get(server)
        info = results.get(ip) if ip else None
        if not server:
            keep, reason = (True, "no_server_kept") if fail_open else (False, "no_server_dropped")
        elif not ip:
            keep, reason = (True, "unresolved_kept") if fail_open else (False, "unresolved_dropped")
        elif info is None:
            keep, reason = (True, "lookup_failed_kept") if fail_open else (False, "lookup_failed_dropped")
        elif info.get("fallback") == "residential":
            keep, reason = True, "fallback_residential"
        elif info.get("fallback") == "datacenter":
            keep, reason = (True, "fallback_datacenter_kept") if fail_open else (False, "fallback_datacenter")
        elif info.get("fallback") == "proxy":
            keep, reason = (True, "fallback_proxy_kept") if fail_open else (False, "fallback_proxy")
        elif info.get("score") is not None and info["score"] >= min_score:
            keep, reason = True, "ok"
        else:
            keep, reason = False, "below_threshold"
        if keep:
            kept.append(p)
            if reason == "fallback_residential":
                fallback_kept += 1
            elif reason != "ok":
                unknown += 1
        else:
            dropped += 1
        nodes.append(
            {
                "name": name,
                "server": server,
                "ip": ip or "",
                "country": (info or {}).get("country", ""),
                "region": (info or {}).get("region", ""),
                "city": (info or {}).get("city", ""),
                "country_code": (info or {}).get("country_code", ""),
                "asn": (info or {}).get("asn", ""),
                "isp": (info or {}).get("isp", ""),
                "is_datacenter": (info or {}).get("is_datacenter"),
                "is_residential": (info or {}).get("is_residential"),
                "score": (info or {}).get("score"),
                "fallback": (info or {}).get("fallback"),
                "kept": keep,
                "reason": reason,
            }
        )

    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime()),
        "group": group,
        "min_score": min_score,
        "total": len(proxies),
        "kept": len(kept),
        "dropped": dropped,
        "unknown_kept": unknown,
        "fallback_kept": fallback_kept,
        "fallback_checked": fallback_checked,
        "ips_checked": len(ips),
        "ips_from_cache": len(ips) - len(to_query),
        "nodes": nodes,
    }
    try:
        os.makedirs(os.path.dirname(report_file), exist_ok=True)
        with open(report_file, "w", encoding="utf8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
    except Exception as e:
        logger.warning(f"cannot write ip quality report, file={report_file}, error={e}")

    logger.info(
        f"ip quality check finished, group=[{group}], total={len(proxies)}, "
        f"kept={len(kept)}, dropped={dropped}, unknown_kept={unknown}, "
        f"fallback_kept={fallback_kept}, threshold={min_score}"
    )
    return kept
