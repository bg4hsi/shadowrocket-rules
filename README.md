# shadowrocket-rules

基于 [h2y/Shadowrocket-ADBlock-Rules (`sr_cnip.conf`)](https://raw.githubusercontent.com/h2y/Shadowrocket-ADBlock-Rules/master/sr_cnip.conf) 重构的 **Shadowrocket 严谨国内/国外分流独立配置文件**，由 GitHub Actions 每日自动拉取权威开源规则源、按实体归属提纯去重并通过自动化路由仿真测试后发布。

## 导入链接（小火箭直接订阅）

在 Shadowrocket 中依次进入：**配置 → 右上角 `+` → 粘贴以下任一链接 → 下载 → 点击设为「使用配置」**：

- **GitHub Raw（直链）**：
  ```text
  https://raw.githubusercontent.com/bg4hsi/shadowrocket-rules/main/sr_strict_cn.conf
  ```
- **jsDelivr CDN（国内网络更友好）**：
  ```text
  https://cdn.jsdelivr.net/gh/bg4hsi/shadowrocket-rules@main/sr_strict_cn.conf
  ```

> 配置文件内置 `update-url`，在 Shadowrocket 的配置页即可一键拉取最新每日构建版本，无需手动重新导入。

---

## 核心设计原则（对比原版 `sr_cnip.conf`）

原版 `sr_cnip.conf` 仅包含 `ampproject.org` 一条域名规则与 `GEOIP,CN,DIRECT` + `FINAL,proxy`，存在本地 DNS 泄漏与污染、海外大厂国内 CDN 串流、缺乏局域网规则、无 IPv6 中国网段等局限。本配置在其「**纯净分流、不含广告过滤**」的定位基础上做了全面升级：

| 维度 | 原版 `sr_cnip.conf` (2021) | 本配置 `sr_strict_cn.conf` |
| --- | --- | --- |
| **海外大厂归属** | 无域名规则，Apple/微软/Amazon 等国内 CDN 命中 `GEOIP,CN` 走直连 | **严格按实体归属**：Apple、Microsoft、Google、AI、Amazon、Cloudflare、Steam 等**含 `.cn` 及国内 CDN 域名**全部在域名层直接走 `PROXY` |
| **防 DNS 泄漏与污染** | 所有域名先经明文 `114.114.114.114` / `8.8.8.8` 本地解析 | 海外实体与 GFW 域名在任何 IP/GeoIP 规则之前匹配域名，**不触发本地 DNS**，直接交由代理远端解析 |
| **直连 DNS** | 明文 UDP DNS，易遭运营商劫持 | 加密 DoH（阿里 `dns.alidns.com`、腾讯 `doh.pub`）+ 禁用系统 DNS 回退 |
| **国内域名提纯** | 无 | 合并权威国内域名并**数学差集剔除**所有海外实体与 `geolocation-!cn` 域名（清除上游列表混入的 110+ 海外域名） |
| **国内 IP 精准度** | 仅依赖客户端内置 `GEOIP,CN` | 每日同步中国运营商 BGP 路由表聚合 IPv4 + IPv6 网段 + `GEOIP,CN` 双重兜底 |
| **广告过滤** | 不包含（纯净） | **保持纯净（零 `REJECT` 规则）**，杜绝误杀 |
| **运行稳定性** | 独立单文件 | **独立单文件**（不依赖运行时访问第三方规则源），经后缀树压缩与 CIDR 聚合，控制在 ~2 万条规则以适配 iOS NetworkExtension 内存上限 |

---

## 七层严谨分流架构

```text
Layer 1: 局域网与私有域名 / 私有 IP (no-resolve)              ──▶ DIRECT
Layer 2: 严格海外实体域名 (Apple/微软/Google/AI/云/CDN 含 .cn) ──▶ PROXY  (零 DNS 泄漏)
Layer 3: GFW 封锁域名                                         ──▶ PROXY  (防 DNS 污染)
Layer 4: 海外直连 IP 服务 (Telegram IPv4/IPv6, no-resolve)    ──▶ PROXY
Layer 5: 提纯后的中国大陆域名 + .cn / 中文 IDN 顶级域           ──▶ DIRECT
Layer 6: 内网 IP 兜底 + 中国运营商 BGP IPv4/IPv6 + GEOIP,CN    ──▶ DIRECT
Layer 7: FINAL 兜底                                           ──▶ PROXY
```

### 关于 `captive.apple.com` 的说明

`[General]` 中的 `skip-proxy` 保留了 `captive.apple.com`（与原版 `sr_cnip.conf` 一致），以避免在酒店、机场等公共 Wi-Fi 环境下 iOS 无法弹出认证登录页；所有其他 Apple 业务域名（`apple.com`、`apple.com.cn`、`icloud.com`、`icloud.com.cn`、`mzstatic.com`、`cdn-apple.com` 等）均严格走 `PROXY`。

---

## 仓库结构与自定义维护

```text
.
├── sr_strict_cn.conf            # 自动生成的独立单文件 Shadowrocket 配置
├── build_meta.json              # 最近一次构建的规则统计与内容哈希
├── rules/
│   ├── custom_lan.txt           # 自定义局域网/内网直连域名
│   ├── custom_proxy.txt         # 严格海外实体守卫列表（含海外大厂 .cn 域名）
│   └── custom_direct.txt        # 补充的现代纯国内域名（如 DeepSeek、豆包、火山引擎等）
├── scripts/
│   ├── build.py                 # 零第三方依赖规则编译器（自动去重、差集提纯、CIDR 聚合）
│   └── verify.py                # Shadowrocket 规则引擎仿真器与 100+ 场景自动化测试
└── .github/workflows/build.yml  # 每日 04:00 (UTC+8) 自动构建、校验并提交更新
```

### 手动微调规则

- 如需将某个域名强制划归**国外代理**：添加到 `rules/custom_proxy.txt`（`+.example.com` 表示后缀匹配，无前缀表示精确域名）。
- 如需将某个域名强制划归**国内直连**：添加到 `rules/custom_direct.txt`。
- 提交推送至 `main` 后，GitHub Actions 会自动重新编译、运行 `scripts/verify.py` 校验并更新 `sr_strict_cn.conf`。

### 本地构建与校验

```bash
python3 scripts/build.py --force
python3 scripts/verify.py
```

---

## 上游规则致谢与许可

本项目自动聚合与提纯以下开源项目（均每日更新），遵循 **GPL-3.0** 协议发布：

- [h2y/Shadowrocket-ADBlock-Rules](https://github.com/h2y/Shadowrocket-ADBlock-Rules) — 基础配置模板灵感来源（`sr_cnip.conf`）
- [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) / [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) — 海外实体分类域名、GFW、私有域名与 Telegram IP
- [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script) — 精选国内主流服务域名列表
- [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip) — 基于中国运营商 BGP 路由表的 IPv4 / IPv6 网段列表
