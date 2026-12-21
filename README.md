# clash-verge-anti-leak

一套面向 **Clash Verge Rev / Mihomo（Clash.Meta v1.18+）** 的防泄露分流配置与全局覆写脚本。

专为解决日常使用代理时最容易踩的 5 个隐蔽问题而设计：
1. **彻底消除 FakeIP 与 Chrome / Edge 本地网络访问检查冲突**：使用 `redir-host` + `sniffer`（HTTP / TLS / QUIC 域名嗅探），不再向系统返回 `198.18.0.0/15` 保留网段，**无需关闭** `chrome://flags/#local-network-access-check`，既避免频繁弹窗与资源拦截，也不降低浏览器局域网安全性。
2. **堵死大陆 DNS 泄漏（含 `TXT` / `SRV` 及 Google `.cn` 域名）**：启用 `respect-rules: true` 与纯 IP 形式海外加密 DoH（`https://1.1.1.1/dns-query`、`https://8.8.8.8/dns-query`），避免启动解析被污染；同时将 `google.cn` / `googleapis.cn` / `gstatic.cn` / `dl.google.com` / `mtalk.google.com` 强制锁定海外 DoH 与代理出口；国内域名经 `cn-domain` 走国内 DoH 直连兼顾 CDN 速度。
3. **WebRTC / STUN 默认走代理（拒绝直连泄露真实 IP）**：UDP `3478 / 5349 / 19302–19309` 默认归入 `🛡️ WebRTC` 组并走代理（亦可一键切为 `REJECT`），不再默认 `DIRECT`。
4. **阻止 HTTPDNS 绕过与 IPv6 泄漏**：内置 `MetaCubeX` 官方 `category-httpdns-cn` 规则拦截国内 App 的 HTTPDNS；关闭 `ipv6` 与 `dns.ipv6`，防止双栈宽带环境下 IPv4 走代理、IPv6 直连暴露真实位置。
5. **不误抓地区、不乱烧高倍率流量、谷歌与 AI 统一出口**：
   - 自动剔除订阅里的“剩余流量 / 到期时间 / 官网导航”等信息节点；
   - 修复带 `TW入口` / `TW中转` 标签的其他国家节点被误抓进台湾组的问题；
   - 地区分组默认采用手动 `select`（不会因为 `url-test` 自动优先选中 `10倍率 IEPL` 而悄悄烧光流量），并单独提供排除高倍率节点的 `⚡ 低倍率自动` 组；
   - `🔍 谷歌服务`、`🤖 AI 服务`、`📹 油管视频` 默认统一走同一出口地区（默认美国节点），避免日/美/港跨区跳 IP 触发风控。

> 仅支持 **Mihomo（Clash.Meta）** 内核，不兼容已停止维护的 Clash Premium 旧内核。
>
> 💡 本项目灵感与初始分流思路来源于好友 [@LingJingMaster](https://github.com/LingJingMaster) 的 [LingJingMaster/Clash-Rules](https://github.com/LingJingMaster/Clash-Rules)，在其基础上针对 **Clash Verge Rev 桌面端防泄露与多倍率节点** 场景进行了重构。详见下方[与 LingJingMaster/Clash-Rules 的关系](#与-lingjingmasterclash-rules-的关系)。

---

## 与 LingJingMaster/Clash-Rules 的关系

本仓库与好友维护的 [LingJingMaster/Clash-Rules](https://github.com/LingJingMaster/Clash-Rules) 属于**同源衍生、定位互补**的关系：

- **[LingJingMaster/Clash-Rules](https://github.com/LingJingMaster/Clash-Rules)**（由 [Shadowrocket-Rules](https://github.com/LingJingMaster/Shadowrocket-Rules) 转换而来）  
  主打**全场景精细分流与跨端一致体验**，内置了香港银行/汇丰直连、香港券商、邮件服务、Apple 推送以及微信/游戏细节例外等实用规则，采用经典的 `fake-ip` 与地区自动测速（`url-test`）方案。
- **本仓库（`clash-verge-anti-leak`）**  
  在其防泄露与分流思路的启发下，面向 **Windows / 桌面端 Clash Verge Rev + 重度 Google / AI 用户** 做了定向重构，主要差异如下：

| 对比维度 | [LingJingMaster/Clash-Rules](https://github.com/LingJingMaster/Clash-Rules) | 本仓库 (`clash-verge-anti-leak`) |
| :--- | :--- | :--- |
| **使用方式** | 独立 `Clash.yaml`（替换订阅链接导入） | 同时提供独立 `Clash.yaml` 与 Clash Verge **全局覆写脚本** `script.js`（保留原订阅流量条与自动更新） |
| **DNS 模式** | `fake-ip` + 域名形式海外 DoH | `redir-host` + `sniffer` + 纯 IP 海外 DoH（避免与 Chrome/Edge `#local-network-access-check` 冲突） |
| **WebRTC 策略** | 独立分组，默认 `DIRECT`（可手动切换） | 独立分组，默认走代理（可切换 `REJECT`） |
| **Google / AI 出口** | Google（日本）、AI（美国）、YouTube（节点选择）分开分流 | 默认统一至同一地区出口（美国节点），降低跨区风控概率 |
| **地区组与倍率控制** | `url-test` 自动择优 | 地区组默认手动 `select` + 独立 `⚡ 低倍率自动` 组，并针对信息节点与 `TW入口` 优化正则过滤 |
| **特色规则集** | 涵盖香港银行、券商、邮件、Apple 推送、手游等丰富自定义规则 | 采用官方 [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) `.mrs` 二进制规则集，附带一键防泄露自检脚本 |

**如何选择**：
- 如果你需要**香港银行/券商、邮件、Apple 推送**或习惯与 Shadowrocket 保持一致的完整细分规则，推荐直接使用 [LingJingMaster/Clash-Rules](https://github.com/LingJingMaster/Clash-Rules)。
- 如果你主力使用 **Clash Verge Rev**，更在意 **Chrome LNA / FakeIP 零冲突、DNS/WebRTC 防泄露、Google/AI 同区出口与低倍率流量控制**，可以直接使用本仓库。

---

## 目录结构

```text
clash-verge-anti-leak/
├── Clash.yaml             # 独立完整配置（替换订阅链接后可直接导入任意 Mihomo 客户端）
├── override/
│   ├── script.js          # Clash Verge Rev / Mihomo Party 全局扩展脚本（推荐，保留原订阅流量条与自动更新）
│   └── merge.yaml         # 精简版全局 Merge（仅修复 DNS 泄漏与 FakeIP 冲突，保留原订阅分流）
├── scripts/
│   ├── check-leak.ps1     # Windows 一键自检脚本（DNS / FakeIP / WebRTC STUN / IPv6 / 分流）
│   └── check-leak.sh      # macOS / Linux 一键自检脚本
├── LICENSE                # MIT License
└── .gitignore
```

---

## 默认策略一览

| 策略组 | 默认策略 | 说明 |
| :--- | :--- | :--- |
| `🚀 节点选择` | `🇺🇸 美国节点` | 主代理出口，可切换任意地区或 `⚡ 低倍率自动` |
| `⚡ 低倍率自动` | `url-test` | 自动排除 `3x–19x` / `IEPL` / `IPLC` 高倍率节点与信息节点 |
| `🧱 DNS 防泄露` | `REJECT` | 拦截国内 HTTPDNS 绕过（`category-httpdns-cn`） |
| `🛡️ WebRTC` | `🚀 节点选择` | UDP `3478 / 5349 / 19302–19309` 默认走代理，可改为 `REJECT` |
| `🔍 谷歌服务` | `🇺🇸 美国节点` | 含 `google.cn` / `googleapis.cn` / `gstatic.cn` / `dl.google.com` / `mtalk.google.com` |
| `🤖 AI 服务` | `🇺🇸 美国节点` | OpenAI / Claude / Gemini / Perplexity / Grok 等（`category-ai-!cn`） |
| `📹 油管视频` | `🇺🇸 美国节点` | 与谷歌、AI 保持同一地区出口 |
| `🐱 开发与代码` | `🚀 节点选择` | GitHub 等开发相关服务 |
| `📲 电报消息` | `🚀 节点选择` | Telegram 域名与 IP 段 |
| `Ⓜ️ 微软服务` | `🚀 节点选择` | 可按需切为 `DIRECT` |
| `🍏 苹果服务` | `DIRECT` | 默认直连以保证 App Store / iCloud 下载速度 |
| `🔒 国内服务` | `DIRECT` | 国内域名 + 国内 IP 直连 |
| `🐟 漏网之鱼` | `🚀 节点选择` | 未命中规则的最终兜底 |

---

## 快速开始

### 方式一：Clash Verge Rev / Mihomo Party 全局覆写（推荐）

保留你原有远程订阅的**自动更新**与**剩余流量/到期时间显示**，无需把私人订阅链接写进本地文件：

1. 在 Clash Verge Rev 中打开 **订阅** 页面，点击右上角（或左侧菜单）进入 **全局扩展脚本（Script）**。
2. 将 [`override/script.js`](override/script.js) 的内容完整粘贴进去并保存。
3. 在 **设置 -> TUN 模式设置** 中，确认开启 TUN 模式，并在 `dns-hijack` 中包含 `any:53` 与 `tcp://any:53`。
4. 切换为 **规则（Rule）** 模式并刷新当前订阅即可生效。

> 如果你只想修复 DNS 泄漏与 FakeIP 冲突、继续沿用机场自带的规则分组，只需使用 [`override/merge.yaml`](override/merge.yaml) 放到全局扩展配置即可。

### 方式二：独立完整配置文件（通用 Mihomo 客户端）

适用于 Clash Verge Rev、Mihomo Party、FlClash、Clash Meta for Android 等客户端：

1. 下载 [`Clash.yaml`](https://raw.githubusercontent.com/Zgh332358/clash-verge-anti-leak/main/Clash.yaml)。
2. 用编辑器打开，将 `proxy-providers.subscription.url` 替换为你自己的订阅链接：
   ```yaml
   proxy-providers:
     subscription:
       type: http
       url: 'https://example.com/replace-with-your-subscription-url'
   ```
3. 将修改后的本地文件导入客户端，切换到 **规则（Rule）** 模式，更新规则集后即可使用。

> ⚠️ **安全提醒**：切勿将包含个人订阅链接或节点密钥的配置文件提交到公开仓库。

---

## 一键防泄露自检

配置生效后，运行自带检测脚本验证所有防泄露指标：

- **Windows（PowerShell）**：
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\scripts\check-leak.ps1
  ```
- **macOS / Linux**：
  ```bash
  bash ./scripts/check-leak.sh
  ```

### 正常通过标准
- `google.com` / `services.googleapis.cn` 解析为真实公网 IP（不是 `198.18.x.x`），`AAAA` 为空；
- `o-o.myaddr.l.google.com`、`whoami.ds.akahelp.net`（含 ECS 子网）与 `whoami.akamai.net` 均返回海外解析器 / 代理节点 IP（非国内运营商 DNS）；
- Cloudflare Trace 与 `stun.l.google.com:19302` / `stun.cloudflare.com:3478` 均返回代理节点海外 IP；
- `myip.ipip.net` 在 **规则模式** 下返回国内宽带 IP（说明国内分流直连生效）。

---

## 常见问题

1. **刚切换完 `redir-host`，Chrome 偶尔还提示本地网络访问？**  
   打开 `chrome://net-internals/#dns` 点击 **Clear host cache** 清空浏览器旧的 `198.18.x.x` 缓存即可。
2. **临时不想走代理怎么办？**  
   请直接关闭 **TUN 模式** 与 **系统代理** 开关；不要在开着 TUN 时切换到 `直连（Direct）` 模式（海外 DoH `1.1.1.1`/`8.8.8.8` 直连环境下无法访问）。
3. **规则集更新慢怎么办？**  
   所有规则集均使用 [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) 官方维护的 `.mrs` 二进制格式，体积小、加载快；首次加载时建议先开启代理再刷新规则集。

---

## 致谢与许可

- 灵感来源与参考：[LingJingMaster/Clash-Rules](https://github.com/LingJingMaster/Clash-Rules)（好友 [@LingJingMaster](https://github.com/LingJingMaster) 维护，MIT License）
- 规则集来源：[MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)
- 本项目基于 [MIT License](LICENSE) 开源。
