#!/usr/bin/env python3
"""Automated Shadowrocket rule engine simulator & verification test suite.

Validates sr_strict_cn.conf syntax, purity (zero REJECT rules), memory budget,
zero duplicates, zero DNS-leak ordering for foreign entities, and 100+ critical
domestic/international/LAN routing test cases.
"""

from __future__ import annotations

import ipaddress
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CONF_PATH = REPO_ROOT / "sr_strict_cn.conf"

VALID_RULE_TYPES = {
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "IP-CIDR6",
    "GEOIP",
    "FINAL",
}
VALID_POLICIES = {"DIRECT", "PROXY"}


class Rule:
    __slots__ = ("kind", "target", "policy", "no_resolve", "net", "lineno")

    def __init__(
        self,
        kind: str,
        target: str,
        policy: str,
        no_resolve: bool,
        lineno: int,
    ) -> None:
        self.kind = kind
        self.target = target
        self.policy = policy
        self.no_resolve = no_resolve
        self.lineno = lineno
        self.net = None
        if kind in ("IP-CIDR", "IP-CIDR6"):
            self.net = ipaddress.ip_network(target, strict=False)
            if kind == "IP-CIDR" and not isinstance(self.net, ipaddress.IPv4Network):
                raise ValueError(f"Line {lineno}: IP-CIDR has non-IPv4 network {target}")
            if kind == "IP-CIDR6" and not isinstance(self.net, ipaddress.IPv6Network):
                raise ValueError(f"Line {lineno}: IP-CIDR6 has non-IPv6 network {target}")


def parse_conf(path: Path) -> tuple[dict[str, str], list[Rule], list[str]]:
    text = path.read_text(encoding="utf-8")
    section: str | None = None
    general: dict[str, str] = {}
    rules: list[Rule] = []
    rewrites: list[str] = []

    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue

        if section == "General":
            if "=" not in line:
                raise AssertionError(f"Line {lineno}: invalid [General] directive: {line}")
            k, v = line.split("=", 1)
            general[k.strip()] = v.strip()
        elif section == "Rule":
            parts = [p.strip() for p in line.split(",")]
            kind = parts[0]
            if kind not in VALID_RULE_TYPES:
                raise AssertionError(f"Line {lineno}: unsupported rule type '{kind}': {line}")
            if kind == "FINAL":
                if len(parts) != 2 or parts[1] not in VALID_POLICIES:
                    raise AssertionError(f"Line {lineno}: invalid FINAL rule: {line}")
                rules.append(Rule(kind, "", parts[1], False, lineno))
            elif kind in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "GEOIP"):
                if len(parts) != 3 or parts[2] not in VALID_POLICIES:
                    raise AssertionError(f"Line {lineno}: invalid rule: {line}")
                rules.append(Rule(kind, parts[1].lower() if kind != "GEOIP" else parts[1].upper(), parts[2], False, lineno))
            elif kind in ("IP-CIDR", "IP-CIDR6"):
                if len(parts) not in (3, 4) or parts[2] not in VALID_POLICIES:
                    raise AssertionError(f"Line {lineno}: invalid CIDR rule: {line}")
                no_res = len(parts) == 4 and parts[3] == "no-resolve"
                if len(parts) == 4 and not no_res:
                    raise AssertionError(f"Line {lineno}: unknown option '{parts[3]}': {line}")
                rules.append(Rule(kind, parts[1], parts[2], no_res, lineno))
        elif section == "URL Rewrite":
            rewrites.append(line)
        else:
            raise AssertionError(f"Line {lineno}: content outside known section ({section}): {line}")

    return general, rules, rewrites


def simulate_route(
    rules: list[Rule],
    *,
    domain: str | None = None,
    resolved_ip: str | None = None,
    geoip: str | None = None,
) -> tuple[str, Rule, bool]:
    """Simulate Shadowrocket top-down rule evaluation.

    Returns (policy, matched_rule, triggered_dns_resolution).
    """
    dom = domain.lower().rstrip(".") if domain else None
    ip_obj = ipaddress.ip_address(resolved_ip) if resolved_ip else None
    dns_triggered = False

    for r in rules:
        if r.kind == "DOMAIN":
            if dom and dom == r.target:
                return r.policy, r, dns_triggered
        elif r.kind == "DOMAIN-SUFFIX":
            if dom and (dom == r.target or dom.endswith("." + r.target)):
                return r.policy, r, dns_triggered
        elif r.kind == "DOMAIN-KEYWORD":
            if dom and r.target in dom:
                return r.policy, r, dns_triggered
        elif r.kind in ("IP-CIDR", "IP-CIDR6"):
            if dom and r.no_resolve:
                continue
            if dom and not r.no_resolve:
                dns_triggered = True
            if ip_obj is not None and r.net is not None and ip_obj.version == r.net.version:
                if ip_obj in r.net:
                    return r.policy, r, dns_triggered
        elif r.kind == "GEOIP":
            if dom:
                dns_triggered = True
            if geoip and geoip.upper() == r.target:
                return r.policy, r, dns_triggered
        elif r.kind == "FINAL":
            return r.policy, r, dns_triggered

    raise AssertionError("No rule matched (missing FINAL rule)")


def main() -> int:
    conf_path = Path(sys.argv[1]) if len(sys.argv) > 1 else CONF_PATH
    if not conf_path.exists():
        print(f"FAIL: Config file not found: {conf_path}", file=sys.stderr)
        return 1

    general, rules, rewrites = parse_conf(conf_path)
    errors: list[str] = []

    # 1. Structural & General checks
    for required_key in ("bypass-system", "skip-proxy", "bypass-tun", "dns-server", "update-url"):
        if required_key not in general:
            errors.append(f"Missing [General] key: {required_key}")

    if "e.crashlytics.com" in general.get("skip-proxy", ""):
        errors.append("e.crashlytics.com must NOT be in skip-proxy (foreign Google entity)")

    if not rewrites:
        errors.append("Missing [URL Rewrite] section")

    # 2. Purity, size, ordering & duplicate checks
    if not (10_000 <= len(rules) <= 30_000):
        errors.append(f"Total rule count {len(rules)} outside healthy iOS budget [10000, 30000]")

    if rules[-1].kind != "FINAL" or rules[-1].policy != "PROXY":
        errors.append(f"Last rule must be FINAL,PROXY (got {rules[-1].kind},{rules[-1].policy})")

    seen_exact: set[tuple[str, str, bool]] = set()
    for r in rules:
        if r.policy not in ("DIRECT", "PROXY"):
            errors.append(f"Line {r.lineno}: unexpected policy {r.policy}")
        key = (r.kind, r.target, r.no_resolve)
        if key in seen_exact:
            errors.append(f"Line {r.lineno}: duplicate rule {r.kind},{r.target}")
        seen_exact.add(key)

    # 3. Strict Foreign Entity tests — MUST match PROXY with ZERO DNS leak!
    # Even if given a fake China IP & GEOIP=CN (simulating China CDN / GCBD / DNS poisoning),
    # strict entity rules MUST still route PROXY without triggering DNS resolution!
    strict_foreign_domains = [
        # Apple (full entity incl. CN)
        "apple.com", "www.apple.com", "www.apple.com.cn", "apple.cn",
        "icloud.com", "icloud.com.cn", "p123-caldav.icloud.com.cn",
        "mzstatic.com", "is1-ssl.mzstatic.com", "cdn-apple.com",
        "aaplimg.com", "me.com", "gspe1-ssl.ls.apple.com",
        # Microsoft & GitHub (full entity incl. CN / 21Vianet)
        "microsoft.com", "www.microsoft.com.cn", "windowsupdate.com",
        "dl.delivery.mp.microsoft.com", "office.com", "outlook.com",
        "live.com", "hotmail.com", "bing.com", "cn.bing.com",
        "azure.com", "portal.azure.cn", "xbox.com", "visualstudio.com",
        "github.com", "raw.githubusercontent.com", "api.github.com",
        # Google & YouTube (full entity incl. CN & AMP)
        "google.com", "www.google.cn", "g.cn", "googleapis.com", "fonts.googleapis.cn",
        "gstatic.com", "youtube.com", "ampproject.org", "android.com",
        "firebaseio.com", "e.crashlytics.com", "gmail.com",
        # Overseas AI
        "openai.com", "chatgpt.com", "api.openai.com", "claude.ai", "anthropic.com",
        "gemini.google.com", "perplexity.ai", "x.ai", "cursor.com", "huggingface.co",
        # Overseas Cloud / CDN / Infra / Enterprise / Gaming / Media / News
        "amazon.com", "amazon.cn", "amazonaws.com", "s3.cn-north-1.amazonaws.com.cn",
        "cloudfront.net", "cloudfront.cn", "cloudflare.com", "cloudflare-cn.com",
        "steampowered.com", "steamcontent.com", "steamchina.com",
        "adobe.com", "adobedc.cn", "nvidia.com", "cn.download.nvidia.com",
        "oracle.com", "java.com", "docker.com", "npmjs.org", "pypi.org",
        "telegram.org", "t.me", "x.com", "twitter.com", "facebook.com",
        "instagram.com", "whatsapp.com", "netflix.com", "spotify.com",
        "discord.com", "reddit.com", "wikipedia.org", "notion.so",
        "slack.com", "zoom.us", "zoom.com.cn", "dropbox.com",
        "paypal.com", "stripe.com", "vercel.app", "supabase.com",
        "nytimes.com", "bbc.com", "reuters.com", "ieee.org", "nature.com",
        "browserleaks.com", "tesla.cn", "sony.com.cn", "intel.cn",
    ]
    for dom in strict_foreign_domains:
        policy, rule, dns_used = simulate_route(
            rules, domain=dom, resolved_ip="223.5.5.5", geoip="CN"
        )
        if policy != "PROXY":
            errors.append(
                f"FOREIGN LEAK: '{dom}' routed {policy} (matched line {rule.lineno}: {rule.kind},{rule.target})"
            )
        if dns_used:
            errors.append(f"DNS LEAK: foreign domain '{dom}' triggered local DNS before matching PROXY")

    # 4. Pure Domestic Chinese Service tests — MUST match DIRECT by domain (even with non-CN IP)!
    strict_china_domains = [
        "qq.com", "weixin.qq.com", "wechat.com", "tencent.com", "qcloud.com",
        "alipay.com", "taobao.com", "tmall.com", "aliyun.com", "alibaba.com",
        "dingtalk.com", "cainiao.com", "ele.me", "baidu.com", "bilibili.com",
        "douyin.com", "bytedance.com", "toutiao.com", "feishu.cn", "jd.com",
        "meituan.com", "dianping.com", "163.com", "126.com", "weibo.com",
        "sina.com.cn", "zhihu.com", "xiaohongshu.com", "xhscdn.com",
        "pinduoduo.com", "yangkeduo.com", "ctrip.com", "huawei.com",
        "hicloud.com", "mi.com", "xiaomi.com", "12306.cn", "gov.cn",
        "www.gov.cn", "tsinghua.edu.cn", "icbc.com.cn", "cmbchina.com",
        "ccb.com", "boc.cn", "abchina.com", "bankcomm.com", "unionpay.com",
        "wps.cn", "kuaishou.com", "iqiyi.com", "youku.com", "mgtv.com",
        "amap.com", "sf-express.com", "deepseek.com", "chat.deepseek.com",
        "doubao.com", "moonshot.cn", "kimi.moonshot.cn", "volcengine.com",
        "bigmodel.cn",
    ]
    for dom in strict_china_domains:
        policy, rule, dns_used = simulate_route(
            rules, domain=dom, resolved_ip="1.1.1.1", geoip="US"
        )
        if policy != "DIRECT":
            errors.append(
                f"CHINA MISS: '{dom}' routed {policy} (matched line {rule.lineno}: {rule.kind},{rule.target})"
            )
        if dns_used:
            errors.append(f"CHINA DOMAIN MISS: '{dom}' fell through to IP/GEOIP instead of domain DIRECT")

    # 5. LAN domain & IP tests -> DIRECT
    for dom in ("localhost", "nas.local", "router.lan", "printer.home.arpa", "miwifi.com"):
        policy, rule, dns_used = simulate_route(rules, domain=dom)
        if policy != "DIRECT" or dns_used:
            errors.append(f"LAN DOMAIN FAIL: '{dom}' -> {policy} (dns={dns_used})")

    for ip in ("127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1", "::1", "fd00::1", "fe80::1"):
        policy, rule, _ = simulate_route(rules, resolved_ip=ip)
        if policy != "DIRECT":
            errors.append(f"LAN IP FAIL: {ip} -> {policy}")

    # Intranet custom hostname resolving to private IP -> DIRECT via Layer 6a fallback
    policy, rule, dns_used = simulate_route(
        rules, domain="my-nas.custom-corp-example.xyz", resolved_ip="192.168.50.10", geoip="PRIVATE"
    )
    if policy != "DIRECT":
        errors.append(f"LAN FALLBACK FAIL: custom private domain -> {policy}")

    # 6. Direct IP tests: Telegram IPs -> PROXY; China BGP IPv4/IPv6 -> DIRECT; Overseas IP -> PROXY
    for ip in ("91.108.4.1", "149.154.167.50"):
        policy, rule, _ = simulate_route(rules, resolved_ip=ip)
        if policy != "PROXY":
            errors.append(f"TELEGRAM IP FAIL: {ip} -> {policy}")

    for ip in ("223.5.5.5", "119.29.29.29", "114.114.114.114", "180.101.50.188", "2400:3200::1"):
        policy, rule, _ = simulate_route(rules, resolved_ip=ip, geoip="US")  # Even without GEOIP=CN!
        if policy != "DIRECT":
            errors.append(f"CHINA BGP IP FAIL: {ip} -> {policy}")

    for ip in ("1.1.1.1", "8.8.8.8", "9.9.9.9", "93.184.216.34", "2606:4700:4700::1111", "2001:4860:4860::8888"):
        policy, rule, _ = simulate_route(rules, resolved_ip=ip, geoip="US")
        if policy != "PROXY":
            errors.append(f"FOREIGN IP FAIL: {ip} -> {policy}")

    # 7. Unknown domain fallback tests
    p1, _, _ = simulate_route(rules, domain="obscure-german-blog-test.de", resolved_ip="93.184.216.34", geoip="DE")
    if p1 != "PROXY":
        errors.append(f"UNKNOWN FOREIGN DOMAIN FAIL: routed {p1}")

    p2, _, _ = simulate_route(rules, domain="obscure-cn-startup-test.io", resolved_ip="223.5.5.5", geoip="CN")
    if p2 != "DIRECT":
        errors.append(f"UNKNOWN CN-IP DOMAIN FAIL: routed {p2}")

    if errors:
        print(f"VERIFICATION FAILED ({len(errors)} errors):", file=sys.stderr)
        for e in errors[:40]:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(
        f"VERIFICATION PASSED: {len(rules)} rules validated, "
        f"{len(strict_foreign_domains)} foreign entity tests (0 DNS leaks), "
        f"{len(strict_china_domains)} domestic domain tests, "
        f"LAN/Telegram/China-BGP/Fallback IP tests all green!"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
