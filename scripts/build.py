#!/usr/bin/env python3
"""Build a standalone, strict domestic/international Shadowrocket configuration.

Based on the structure of h2y/Shadowrocket-ADBlock-Rules (sr_cnip.conf),
modernized for zero-DNS-leak, strict entity-based domestic vs. foreign routing,
zero ad-blocking false positives, and iOS NetworkExtension memory efficiency.

Zero third-party Python dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import ipaddress
import json
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone, timedelta
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = REPO_ROOT / "rules"
DEFAULT_OUTPUT = REPO_ROOT / "sr_strict_cn.conf"
DEFAULT_META = REPO_ROOT / "build_meta.json"

UPDATE_URL = "https://raw.githubusercontent.com/bg4hsi/shadowrocket-rules/main/sr_strict_cn.conf"

MCX_GEOSITE = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite"
MCX_GEOIP = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip"
BM7_BASE = "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Shadowrocket"
GYF_BASE = "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists"

UPSTREAM_SOURCES: dict[str, dict[str, str]] = {
    "lan_domains": {
        "mcx_private": f"{MCX_GEOSITE}/private.list",
    },
    "foreign_entities": {
        "mcx_apple": f"{MCX_GEOSITE}/apple.list",
        "mcx_apple_cn": f"{MCX_GEOSITE}/apple@cn.list",
        "mcx_microsoft": f"{MCX_GEOSITE}/microsoft.list",
        "mcx_microsoft_cn": f"{MCX_GEOSITE}/microsoft@cn.list",
        "mcx_bing": f"{MCX_GEOSITE}/bing.list",
        "mcx_github": f"{MCX_GEOSITE}/github.list",
        "mcx_google": f"{MCX_GEOSITE}/google.list",
        "mcx_google_cn": f"{MCX_GEOSITE}/google@cn.list",
        "mcx_youtube": f"{MCX_GEOSITE}/youtube.list",
        "mcx_ai_notcn": f"{MCX_GEOSITE}/category-ai-!cn.list",
        "mcx_openai": f"{MCX_GEOSITE}/openai.list",
        "mcx_anthropic": f"{MCX_GEOSITE}/anthropic.list",
        "mcx_amazon": f"{MCX_GEOSITE}/amazon.list",
        "mcx_aws": f"{MCX_GEOSITE}/aws.list",
        "mcx_cloudflare": f"{MCX_GEOSITE}/cloudflare.list",
        "mcx_fastly": f"{MCX_GEOSITE}/fastly.list",
        "mcx_akamai": f"{MCX_GEOSITE}/akamai.list",
        "mcx_docker": f"{MCX_GEOSITE}/docker.list",
        "mcx_oracle": f"{MCX_GEOSITE}/oracle.list",
        "mcx_nvidia": f"{MCX_GEOSITE}/nvidia.list",
        "mcx_adobe": f"{MCX_GEOSITE}/adobe.list",
        "mcx_steam": f"{MCX_GEOSITE}/steam.list",
        "mcx_steam_cn": f"{MCX_GEOSITE}/steam@cn.list",
        "mcx_telegram": f"{MCX_GEOSITE}/telegram.list",
        "mcx_meta": f"{MCX_GEOSITE}/meta.list",
        "mcx_twitter": f"{MCX_GEOSITE}/twitter.list",
        "mcx_netflix": f"{MCX_GEOSITE}/netflix.list",
        "mcx_spotify": f"{MCX_GEOSITE}/spotify.list",
        "mcx_discord": f"{MCX_GEOSITE}/discord.list",
        "mcx_paypal": f"{MCX_GEOSITE}/paypal.list",
        "mcx_dropbox": f"{MCX_GEOSITE}/dropbox.list",
        "mcx_zoom": f"{MCX_GEOSITE}/zoom.list",
        "mcx_slack": f"{MCX_GEOSITE}/slack.list",
        "mcx_notion": f"{MCX_GEOSITE}/notion.list",
    },
    "foreign_gfw": {
        "mcx_gfw": f"{MCX_GEOSITE}/gfw.list",
    },
    "foreign_exclusion_filter": {
        "mcx_geolocation_notcn": f"{MCX_GEOSITE}/geolocation-!cn.list",
    },
    "foreign_ips": {
        "mcx_ip_telegram": f"{MCX_GEOIP}/telegram.list",
    },
    "china_domains": {
        "bm7_china_domain": f"{BM7_BASE}/China/China_Domain.list",
        "mcx_geolocation_cn": f"{MCX_GEOSITE}/geolocation-cn.list",
        "mcx_tld_cn": f"{MCX_GEOSITE}/tld-cn.list",
    },
    "china_ips": {
        "gyf_china4": f"{GYF_BASE}/china.txt",
        "gyf_china6": f"{GYF_BASE}/china6.txt",
    },
}

# Standard RFC1918 / RFC6598 / RFC6890 / IPv6 private & special-purpose CIDRs
LAN_IPV4_CIDRS = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
]

LAN_IPV6_CIDRS = [
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
]

# Subset used WITHOUT no-resolve after domain rules so custom intranet hostnames
# resolving to private IPs are also routed DIRECT.
LAN_FALLBACK_IPV4_CIDRS = [
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
]

LAN_FALLBACK_IPV6_CIDRS = [
    "::1/128",
    "fc00::/7",
    "fe80::/10",
]

# Strict valid DNS hostname regex (labels of a-z0-9-, optional underscore in rare CDN names disallowed?
# Shadowrocket DOMAIN/DOMAIN-SUFFIX expects standard DNS hostnames).
HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)


def is_valid_hostname(host: str) -> bool:
    return bool(host) and len(host) <= 253 and bool(HOSTNAME_RE.match(host))


def fetch_text(url: str, cache_path: Path | None, retries: int = 3) -> str:
    if cache_path and cache_path.exists():
        content = cache_path.read_text(encoding="utf-8", errors="replace")
        if content.strip() and not content.lstrip().startswith("404:"):
            return content

    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "shadowrocket-rules-builder/1.0"},
            )
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = resp.read().decode("utf-8", errors="replace")
            if not data.strip() or data.lstrip().startswith("404:"):
                raise ValueError(f"Empty or 404 response from {url}")
            if cache_path:
                cache_path.parent.mkdir(parents=True, exist_ok=True)
                cache_path.write_text(data, encoding="utf-8")
            return data
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(2 * attempt)
    raise RuntimeError(f"Failed to fetch {url} after {retries} attempts: {last_err}")


def parse_domain_lines(text: str) -> tuple[set[str], set[str]]:
    """Parse MetaCubeX ('+.foo'), Surge/BM7 ('.foo'), or Shadowrocket ('DOMAIN-SUFFIX,foo') lines."""
    suffixes: set[str] = set()
    exacts: set[str] = set()

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";") or line.startswith("//"):
            continue
        # Strip inline comment
        if "#" in line:
            line = line.split("#", 1)[0].strip()
        if not line:
            continue

        low = line.lower()

        # Skip regex / wildcard / keyword lines if any appear in upstream
        if "*" in low and not low.startswith("*."):
            continue

        if low.startswith("domain-suffix,"):
            host = low.split(",", 2)[1].strip().lstrip(".")
            if is_valid_hostname(host):
                suffixes.add(host)
        elif low.startswith("domain,"):
            host = low.split(",", 2)[1].strip().lstrip(".")
            if is_valid_hostname(host):
                exacts.add(host)
        elif low.startswith("+."):
            host = low[2:].strip().lstrip(".")
            if is_valid_hostname(host):
                suffixes.add(host)
        elif low.startswith("*."):
            host = low[2:].strip().lstrip(".")
            if is_valid_hostname(host):
                suffixes.add(host)
        elif low.startswith("."):
            host = low[1:].strip().lstrip(".")
            if is_valid_hostname(host):
                suffixes.add(host)
        elif "," not in low:
            if is_valid_hostname(low):
                exacts.add(low)

    return suffixes, exacts


def parse_cidr_lines(
    text: str,
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if "#" in line:
            line = line.split("#", 1)[0].strip()
        if line.upper().startswith(("IP-CIDR,", "IP-CIDR6,")):
            parts = line.split(",")
            if len(parts) >= 2:
                line = parts[1].strip()
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError:
            continue
        if isinstance(net, ipaddress.IPv4Network):
            v4.append(net)
        else:
            v6.append(net)
    return v4, v6


def is_covered_by_suffix(domain: str, suffix_set: set[str]) -> bool:
    if domain in suffix_set:
        return True
    parts = domain.split(".")
    for i in range(1, len(parts)):
        if ".".join(parts[i:]) in suffix_set:
            return True
    return False


def is_covered_by_parent_suffix(domain: str, suffix_set: set[str]) -> bool:
    parts = domain.split(".")
    for i in range(1, len(parts)):
        if ".".join(parts[i:]) in suffix_set:
            return True
    return False


def prune_domains(suffixes: set[str], exacts: set[str]) -> tuple[set[str], set[str]]:
    """Remove redundant subdomains already covered by a parent DOMAIN-SUFFIX."""
    kept_suffixes: set[str] = set()
    for d in sorted(suffixes, key=lambda x: (x.count("."), x)):
        if not is_covered_by_parent_suffix(d, kept_suffixes):
            kept_suffixes.add(d)
    kept_exacts = {d for d in exacts if not is_covered_by_suffix(d, kept_suffixes)}
    return kept_suffixes, kept_exacts


def format_domain_rules(
    suffixes: set[str], exacts: set[str], policy: str
) -> list[str]:
    rules: list[str] = []
    for d in sorted(exacts):
        rules.append(f"DOMAIN,{d},{policy}")
    for d in sorted(suffixes):
        rules.append(f"DOMAIN-SUFFIX,{d},{policy}")
    return rules


def collapse_and_filter_cidrs(
    v4_list: list[ipaddress.IPv4Network],
    v6_list: list[ipaddress.IPv6Network],
    exclude_private: bool = True,
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    if exclude_private:
        v4_clean = [n for n in v4_list if n.is_global]
        v6_clean = [n for n in v6_list if n.is_global]
    else:
        v4_clean = list(v4_list)
        v6_clean = list(v6_list)
    return (
        list(ipaddress.collapse_addresses(v4_clean)),
        list(ipaddress.collapse_addresses(v6_clean)),
    )


def render_config(
    *,
    build_time: str,
    lan_domain_rules: list[str],
    lan_ip_rules: list[str],
    entity_proxy_rules: list[str],
    gfw_proxy_rules: list[str],
    foreign_ip_rules: list[str],
    china_domain_rules: list[str],
    lan_fallback_ip_rules: list[str],
    china_ip4_rules: list[str],
    china_ip6_rules: list[str],
) -> tuple[str, str]:
    """Return (full_config_text, body_sha256_without_timestamp)."""
    total_rules = (
        len(lan_domain_rules)
        + len(lan_ip_rules)
        + len(entity_proxy_rules)
        + len(gfw_proxy_rules)
        + len(foreign_ip_rules)
        + len(china_domain_rules)
        + len(lan_fallback_ip_rules)
        + len(china_ip4_rules)
        + len(china_ip6_rules)
        + 2  # GEOIP,CN,DIRECT + FINAL,PROXY
    )

    body_lines: list[str] = [
        "[General]",
        f"update-url = {UPDATE_URL}",
        "bypass-system = true",
        "skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 127.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, localhost, *.local, *.lan, *.home.arpa, captive.apple.com",
        "bypass-tun = 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 255.255.255.255/32",
        "dns-server = https://dns.alidns.com/dns-query, https://doh.pub/dns-query, 223.5.5.5, 119.29.29.29",
        "dns-direct-system = false",
        "dns-fallback-system = false",
        "ipv6 = true",
        "prefer-ipv6 = false",
        "private-ip-answer = true",
        "icmp-auto-reply = true",
        "always-reject-url-rewrite = false",
        "",
        "[Rule]",
        f"# ============================================================================",
        f"# Layer 1: Local / Private / Intranet Domains & IPs ({len(lan_domain_rules) + len(lan_ip_rules)} rules) -> DIRECT",
        f"# ============================================================================",
        *lan_domain_rules,
        *lan_ip_rules,
        "",
        f"# ============================================================================",
        f"# Layer 2: Strict Foreign Entities (Apple/Microsoft/Google/AI/Cloud/Global + .cn) ({len(entity_proxy_rules)} rules) -> PROXY",
        f"# Matched by domain BEFORE any DIRECT/IP/GEOIP rule to prevent DNS leak & CN-CDN mixing.",
        f"# ============================================================================",
        *entity_proxy_rules,
        "",
        f"# ============================================================================",
        f"# Layer 3: GFW Blocked Domains ({len(gfw_proxy_rules)} rules) -> PROXY",
        f"# Matched by domain BEFORE IP/GEOIP lookup to prevent DNS poisoning & DNS leak.",
        f"# ============================================================================",
        *gfw_proxy_rules,
        "",
        f"# ============================================================================",
        f"# Layer 4: Foreign Service IP CIDRs ({len(foreign_ip_rules)} rules) -> PROXY (no-resolve)",
        f"# ============================================================================",
        *foreign_ip_rules,
        "",
        f"# ============================================================================",
        f"# Layer 5: Pure China Mainland Domains ({len(china_domain_rules)} rules) -> DIRECT",
        f"# Strictly purged of all foreign entities and geolocation-!cn domains.",
        f"# ============================================================================",
        *china_domain_rules,
        "",
        f"# ============================================================================",
        f"# Layer 6: Private IP Fallback + China Mainland BGP IPv4/IPv6 + GEOIP,CN ({len(lan_fallback_ip_rules) + len(china_ip4_rules) + len(china_ip6_rules) + 1} rules) -> DIRECT",
        f"# ============================================================================",
        *lan_fallback_ip_rules,
        *china_ip4_rules,
        *china_ip6_rules,
        "GEOIP,CN,DIRECT",
        "",
        "# ============================================================================",
        "# Layer 7: Strict Overseas Fallback -> PROXY",
        "# ============================================================================",
        "FINAL,PROXY",
        "",
        "[URL Rewrite]",
        r"^http://(www\.)?google\.cn https://www.google.com 302",
        r"^http://(www\.)?g\.cn https://www.google.com 302",
        "",
    ]

    body_text = "\n".join(body_lines)
    body_hash = hashlib.sha256(body_text.encode("utf-8")).hexdigest()

    header_lines = [
        "# Shadowrocket Strict Domestic / International Split Configuration",
        "# Repository: https://github.com/bg4hsi/shadowrocket-rules",
        "# Based on: https://raw.githubusercontent.com/h2y/Shadowrocket-ADBlock-Rules/master/sr_cnip.conf",
        "#",
        "# Design Principles:",
        "#   1. Strict Entity Attribution: Overseas companies (Apple, Microsoft, Google, Amazon,",
        "#      Cloudflare, AI providers, Steam, etc.) including their .cn/China-CDN domains ALWAYS",
        "#      route via PROXY before any DIRECT or GEOIP rule.",
        "#   2. Zero DNS Leak / Poisoning: Foreign entities and GFW domains match by hostname before",
        "#      local DNS resolution is ever triggered.",
        "#   3. Pure Routing (No AdBlock): Zero REJECT rules, preserving sr_cnip.conf's zero false positives.",
        "#   4. Standalone Single-File: Zero runtime external RULE-SET dependencies; rebuilt daily via GitHub Actions.",
        "#",
        f"# Total Rules: {total_rules}",
        f"# Body SHA256: {body_hash[:16]}",
        f"# Build Time (UTC+8): {build_time}",
        "",
    ]

    return "\n".join(header_lines) + "\n" + body_text, body_hash


def extract_existing_hash(path: Path) -> str | None:
    if not path.exists():
        return None
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines()[:25]:
        if line.startswith("# Body SHA256: "):
            return line.split(": ", 1)[1].strip()
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Build standalone sr_strict_cn.conf")
    parser.add_argument("--cache-dir", type=Path, default=None, help="Optional directory to cache upstream downloads")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Output .conf file path")
    parser.add_argument("--meta", type=Path, default=DEFAULT_META, help="Output JSON stats file path")
    parser.add_argument("--force", action="store_true", help="Always rewrite output even if body hash is unchanged")
    args = parser.parse_args()

    cache_dir: Path | None = args.cache_dir

    def fetch_all_upstream() -> dict[str, str]:
        tasks: list[tuple[str, str]] = []
        for group_sources in UPSTREAM_SOURCES.values():
            for name, url in group_sources.items():
                tasks.append((name, url))

        results: dict[str, str] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            future_map = {
                pool.submit(
                    fetch_text,
                    url,
                    (cache_dir / f"{name}.txt") if cache_dir else None,
                ): name
                for name, url in tasks
            }
            for fut in concurrent.futures.as_completed(future_map):
                name = future_map[fut]
                results[name] = fut.result()
        return results

    print("[0/6] Fetching all upstream rulesets concurrently...")
    upstream_texts = fetch_all_upstream()

    def load_group_domains(group: str) -> tuple[set[str], set[str]]:
        s_all: set[str] = set()
        e_all: set[str] = set()
        for name in UPSTREAM_SOURCES[group]:
            s, e = parse_domain_lines(upstream_texts[name])
            s_all |= s
            e_all |= e
        return s_all, e_all

    print("[1/6] Loading Layer 1: LAN / Private domains...")
    lan_s, lan_e = load_group_domains("lan_domains")
    c_lan_s, c_lan_e = parse_domain_lines((RULES_DIR / "custom_lan.txt").read_text(encoding="utf-8"))
    lan_s, lan_e = prune_domains(lan_s | c_lan_s, lan_e | c_lan_e)

    print("[2/6] Loading Layer 2: Strict Foreign Entity domains...")
    ent_s, ent_e = load_group_domains("foreign_entities")
    c_proxy_s, c_proxy_e = parse_domain_lines((RULES_DIR / "custom_proxy.txt").read_text(encoding="utf-8"))
    ent_s |= c_proxy_s
    ent_e |= c_proxy_e

    # Also extract EVERY .cn domain from geolocation-!cn so NO foreign-owned .cn domain
    # can ever fall through to DOMAIN-SUFFIX,cn,DIRECT!
    notcn_s, notcn_e = load_group_domains("foreign_exclusion_filter")
    ent_s |= {d for d in notcn_s if d.endswith(".cn")}
    ent_e |= {d for d in notcn_e if d.endswith(".cn")}

    # Remove any LAN collisions (e.g. local router domains)
    ent_s = {d for d in ent_s if not is_covered_by_suffix(d, lan_s)}
    ent_e = {d for d in ent_e if not is_covered_by_suffix(d, lan_s) and d not in lan_e}
    ent_s, ent_e = prune_domains(ent_s, ent_e)

    print("[3/6] Loading Layer 3: GFW blocked domains...")
    gfw_s, gfw_e = load_group_domains("foreign_gfw")
    # Remove any domains already covered by LAN or Layer 2 Foreign Entities
    gfw_s = {
        d for d in gfw_s
        if not is_covered_by_suffix(d, lan_s) and not is_covered_by_suffix(d, ent_s)
    }
    gfw_e = {
        d for d in gfw_e
        if not is_covered_by_suffix(d, lan_s)
        and d not in lan_e
        and not is_covered_by_suffix(d, ent_s)
        and d not in ent_e
    }
    gfw_s, gfw_e = prune_domains(gfw_s, gfw_e)

    print("[4/6] Loading Layer 4: Foreign Service IP CIDRs (Telegram)...")
    tg_v4: list[ipaddress.IPv4Network] = []
    tg_v6: list[ipaddress.IPv6Network] = []
    for name in UPSTREAM_SOURCES["foreign_ips"]:
        v4, v6 = parse_cidr_lines(upstream_texts[name])
        tg_v4.extend(v4)
        tg_v6.extend(v6)
    tg_v4, tg_v6 = collapse_and_filter_cidrs(tg_v4, tg_v6, exclude_private=True)
    foreign_ip_rules = (
        [f"IP-CIDR,{net},PROXY,no-resolve" for net in tg_v4]
        + [f"IP-CIDR6,{net},PROXY,no-resolve" for net in tg_v6]
    )

    print("[5/6] Loading & Purifying Layer 5: Pure China Mainland domains...")
    cn_s, cn_e = load_group_domains("china_domains")
    c_dir_s, c_dir_e = parse_domain_lines((RULES_DIR / "custom_direct.txt").read_text(encoding="utf-8"))
    cn_s |= c_dir_s
    cn_e |= c_dir_e

    # Complete foreign exclusion set: Layer 2 + Layer 3 + full geolocation-!cn
    foreign_excl_s = ent_s | gfw_s | notcn_s
    foreign_excl_e = ent_e | gfw_e | notcn_e

    # Check if any custom_direct non-.cn domain collided with foreign exclusion (warning)
    for d in sorted(c_dir_s):
        if d != "cn" and not d.endswith(".cn") and is_covered_by_suffix(d, foreign_excl_s):
            print(f"  [WARN] custom_direct suffix '{d}' overridden by foreign exclusion set", file=sys.stderr)

    # Strictly purge all foreign-covered domains & LAN-covered domains.
    # Also collapse all *.cn subdomains into the single 'cn' TLD rule (safe because all
    # foreign .cn domains are already explicitly matched in Layer 2 above Layer 5!).
    purged_cn_s = {
        d for d in cn_s
        if d != "cn"
        and not d.endswith(".cn")
        and not is_covered_by_suffix(d, lan_s)
        and not is_covered_by_suffix(d, foreign_excl_s)
    }
    purged_cn_e = {
        d for d in cn_e
        if not d.endswith(".cn")
        and not is_covered_by_suffix(d, lan_s)
        and d not in lan_e
        and not is_covered_by_suffix(d, foreign_excl_s)
        and d not in foreign_excl_e
    }
    purged_cn_s.add("cn")
    purged_cn_s, purged_cn_e = prune_domains(purged_cn_s, purged_cn_e)

    print("[6/6] Loading & Collapsing Layer 6: China Mainland BGP IPv4/IPv6 CIDRs...")
    cn_v4: list[ipaddress.IPv4Network] = []
    cn_v6: list[ipaddress.IPv6Network] = []
    for name in UPSTREAM_SOURCES["china_ips"]:
        v4, v6 = parse_cidr_lines(upstream_texts[name])
        cn_v4.extend(v4)
        cn_v6.extend(v6)
    cn_v4, cn_v6 = collapse_and_filter_cidrs(cn_v4, cn_v6, exclude_private=True)

    # Format all rule sections
    lan_domain_rules = format_domain_rules(lan_s, lan_e, "DIRECT")
    lan_ip_rules = (
        [f"IP-CIDR,{c},DIRECT,no-resolve" for c in LAN_IPV4_CIDRS]
        + [f"IP-CIDR6,{c},DIRECT,no-resolve" for c in LAN_IPV6_CIDRS]
    )
    entity_proxy_rules = format_domain_rules(ent_s, ent_e, "PROXY")
    gfw_proxy_rules = format_domain_rules(gfw_s, gfw_e, "PROXY")
    china_domain_rules = format_domain_rules(purged_cn_s, purged_cn_e, "DIRECT")
    lan_fallback_ip_rules = (
        [f"IP-CIDR,{c},DIRECT" for c in LAN_FALLBACK_IPV4_CIDRS]
        + [f"IP-CIDR6,{c},DIRECT" for c in LAN_FALLBACK_IPV6_CIDRS]
    )
    china_ip4_rules = [f"IP-CIDR,{net},DIRECT" for net in cn_v4]
    china_ip6_rules = [f"IP-CIDR6,{net},DIRECT" for net in cn_v6]

    tz_cn = timezone(timedelta(hours=8))
    build_time = datetime.now(tz_cn).strftime("%Y-%m-%d %H:%M:%S +0800")

    full_text, body_hash = render_config(
        build_time=build_time,
        lan_domain_rules=lan_domain_rules,
        lan_ip_rules=lan_ip_rules,
        entity_proxy_rules=entity_proxy_rules,
        gfw_proxy_rules=gfw_proxy_rules,
        foreign_ip_rules=foreign_ip_rules,
        china_domain_rules=china_domain_rules,
        lan_fallback_ip_rules=lan_fallback_ip_rules,
        china_ip4_rules=china_ip4_rules,
        china_ip6_rules=china_ip6_rules,
    )

    stats = {
        "build_time": build_time,
        "body_sha256": body_hash[:16],
        "counts": {
            "lan_domains": len(lan_domain_rules),
            "lan_ips_no_resolve": len(lan_ip_rules),
            "foreign_entity_domains": len(entity_proxy_rules),
            "gfw_domains": len(gfw_proxy_rules),
            "foreign_ips_no_resolve": len(foreign_ip_rules),
            "china_domains": len(china_domain_rules),
            "lan_ips_fallback": len(lan_fallback_ip_rules),
            "china_ipv4_cidrs": len(china_ip4_rules),
            "china_ipv6_cidrs": len(china_ip6_rules),
            "geoip_and_final": 2,
            "total_rules": (
                len(lan_domain_rules)
                + len(lan_ip_rules)
                + len(entity_proxy_rules)
                + len(gfw_proxy_rules)
                + len(foreign_ip_rules)
                + len(china_domain_rules)
                + len(lan_fallback_ip_rules)
                + len(china_ip4_rules)
                + len(china_ip6_rules)
                + 2
            ),
        },
        "size_bytes": len(full_text.encode("utf-8")),
    }

    existing_hash = extract_existing_hash(args.output)
    if not args.force and existing_hash == body_hash[:16]:
        print(f"No rule changes detected (hash={body_hash[:16]}). Skipping rewrite.")
        return 0

    args.output.write_text(full_text, encoding="utf-8")
    args.meta.write_text(json.dumps(stats, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {args.output} ({stats['counts']['total_rules']} rules, {stats['size_bytes'] / 1024:.1f} KB, hash={body_hash[:16]})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
