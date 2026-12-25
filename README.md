# fanout-rust

[fanout](https://github.com/MIGAO22/fanout) 的 Rust 全量重构版：把 VPN Gate 的公共 OpenVPN 节点转换成本地 SOCKS5 出口，并可选择叠加 Cloudflare WARP。前端、工作目录和主要操作方式与 Go 版保持兼容。

稳定版：[v1.2.38](https://github.com/MIGAO22/fanout-rust/releases/tag/v1.2.38)

历史测试版：[Releases](https://github.com/MIGAO22/fanout-rust/releases)

## 功能

- 每条出口独立运行在 Linux network namespace 中，母机上网不受影响。
- 一条出口对应一个本地 SOCKS5 端口，支持 TCP CONNECT、UDP ASSOCIATE 和 DNS。
- 自动拉取、评分和缓存 VPN Gate 节点；有在线出口时经隧道拉取，一条出口都没有（首次引导）时才用母机直连，直连失败再用 curl 兜底（VPN Gate 的 TLS 套件与 rustls 无交集）。
- 健康检查、失败候选轮换、退避重连、节点超时替换和旧 WARP 账号清理。
- 可选的 Cloudflare WARP 中转：注册、WireGuard 握手、分流路由和超时自动替换。
- 出口组：单一出口、轮询出口、负载均衡、并发出口，所有策略均支持原子成员切换，已有 TCP/UDP 连接不中断。
- 出口组自动补位、首选国家、60% 国家配额、在线出口复用和全局 20 台上限。
- 实时出口指标：探活延迟、抖动、丢包、SOCKS 吞吐、累计流量、重连与失败时间线。
- 智能选路：EWMA 质量评分、失败节点隔离、最短驻留、切换冷却和出口组自动策略。
- WARP 账号池：槽位租约隔离、有界注册队列、后台预热、失败轮换和清理审计。
- 3x-ui、自建 Xray、xray-cf-lite 三种节点链接后端。
- 内嵌 Web 管理界面、订阅链接、客户端管理、主机负载、总流量消耗和自更新。
- amd64 / arm64 双架构 Release，提供 SHA256 校验和。

## 架构

```text
浏览器 / 订阅客户端
        │
        ▼
Axum Web API ────────────────┐
        │                    │
        ▼                    ▼
Manager              PoolService / WarpService
        │                    │
        ▼                    ▼
LinuxTunnelRuntime ◄─── 策略与账号状态
        │
        ├── network namespace + veth + NAT
        ├── OpenVPN / WireGuard 子进程
        ├── 本地 SOCKS5 TCP / UDP relay
        └── DNS cache / exit-IP 健康检查

PanelManager
        ├── 3x-ui API
        ├── native Xray
        └── xray-cf-lite
```

- `Manager` 负责出口生命周期、节点选择、重连和健康检查。
- `PoolService` 负责出口组监听、七种选路策略、稳定模式与稳态择优状态机、探测和自动补位。
- `NodeHealthStore` 汇总探活、连接和 WARP 握手历史，为候选排序与隔离提供动态评分。
- `ObservabilityStore` 保存有界指标与健康时间线，并渲染 Prometheus 文本。
- `WarpService` 负责 Cloudflare 账号、注册限流、握手和分流；账号池模式额外管理租约、预热与审计。
- `PanelManager` 统一管理三种节点链接后端，切换模式时保留同一套出口状态。
- Web 静态资源通过 `rust-embed` 编入二进制，不需要额外部署前端文件。

## 为什么用 Rust

- **内存与并发安全**：所有权、借用检查和 `Send/Sync` 在编译期拦截数据竞争与释放后使用。
- **异步 I/O**：Tokio 用少量线程处理大量 SOCKS 连接、DNS、面板请求和子进程事件。
- **可预测的资源回收**：`Drop`、`CancellationToken`、`JoinSet` 和 generation 机制统一清理连接、进程、netns 与旧任务。
- **低开销**：无 GC、无虚拟机，release 启用 ThinLTO、单 codegen unit 和符号剥离。
- **单二进制交付**：前端嵌入二进制，安装、升级和回滚路径更短。
- **可测试性**：策略、路由、解析、更新和生命周期核心均有单元测试，CI 同时验证 amd64 与 arm64。

## 环境要求

- Linux，root 运行。
- 内核支持 `network namespace`、`TUN/TAP`、`veth`、策略路由和 NAT。
- `iproute2`、`iptables` 或 `nftables`、`curl`、`ca-certificates`、`tar`。
- OpenVPN 出口需要 `openvpn`；WARP 需要 `wireguard-tools`。
- `systemd` 或 OpenRC。
- 3x-ui 模式需要本机已安装并可访问 3x-ui；native 模式需要 Xray 二进制。

### 进程级看门狗

systemd 部署时单元内置 `WatchdogSec=30`：fanout 每轮健康巡检完成才向 `NOTIFY_SOCKET` 喂 `WATCHDOG=1`。控制环停摆超过宽限后停止喂狗，systemd 会强杀并重启进程（`Restart=always`，`StartLimitIntervalSec=300/Burst=10` 防重启风暴）——即便进程“假活”不退出，也能被独立监督者拉活。宽限由巡检配置推导：`max(间隔×3+30, 间隔+单轮巡检预算+30, 90 秒)`，其中单轮预算为 `max(health_timeout×10, 180 秒)`，默认约 220 秒——覆盖一整轮合法慢巡检（如大量握手超时），不会把预算内的巡检误判成停摆。开关在「设置与连接 → 内置客户端」下方的「进程级看门狗」卡片：关闭后仅保留纯心跳（进程活着即可），巡检停摆不触发重启；改动 10 秒内生效。OpenRC 下无此机制，靠 init 自带守护。

Ubuntu / Debian 常见依赖：

```bash
apt update
apt install -y openvpn wireguard-tools iproute2 iptables curl ca-certificates tar
```

## 安装

### Alpine / musl

Alpine 最小系统不带 bash（安装脚本是 bash 写的），先补：

```bash
apk add --no-cache bash curl
REPO=MIGAO22/fanout-rust bash <(curl -fsSL https://raw.githubusercontent.com/MIGAO22/fanout-rust/main/install.sh)
```

其余依赖（`openvpn`、`wireguard-tools`、`iproute2`、`iptables`、`curl`、`openssl`）由脚本用 `apk` 装。

- v1.2.41 起 Release 额外提供静态包 `fanout-rust-linux-amd64-musl.tar.gz`，脚本检测到 musl 系统会自动选它；CI 会在真正的 `alpine:3.20` 容器里跑一次 `-version` 冒烟测试才发布。
- glibc 产物在 Alpine 上跑不起来，脚本会在版本自检阶段直接报错退出，不会把坏二进制装上去。
- arm64 + Alpine 没有预编译包（`ring` 要交叉 musl 的 C 工具链），需要就自行 `cargo build --release --target aarch64-unknown-linux-musl`。
- 服务走 OpenRC：init 脚本写入 `/etc/init.d/fanout-rust`，用 `supervise-daemon` 做守护与重启（等价 systemd 的 `Restart=on-failure`），开机自启由 `rc-update add fanout-rust default` 完成，日志在 `/var/log/fanout-rust.log`。OpenRC 没有 `NOTIFY_SOCKET`，进程级看门狗在该环境下自动静默。

### 一键安装

```bash
REPO=MIGAO22/fanout-rust bash <(curl -fsSL https://raw.githubusercontent.com/MIGAO22/fanout-rust/main/install.sh)
```

可选环境变量：

```bash
WORK_DIR=/var/lib/fanout WEB_PORT=8899 REPO=MIGAO22/fanout-rust bash <(curl -fsSL https://raw.githubusercontent.com/MIGAO22/fanout-rust/main/install.sh)
```

安装脚本会：

1. 下载最新 Release 和 `checksums.txt`，强制校验 SHA256。
2. 对二进制执行版本自检。
3. 备份旧二进制和服务文件。
4. 安装 `fanout-rust`、服务单元和管理菜单 `f`。
5. 启动服务并检查运行状态；失败时通过 EXIT trap 回滚。

### 手动运行

```bash
fanout-rust -dir /var/lib/fanout -web 8899
```

### 从源码构建

需要 Rust 1.85+：

```bash
cargo build --release --target x86_64-unknown-linux-gnu
```

产物：

```text
target/x86_64-unknown-linux-gnu/release/fanout-rust
```

arm64：

```bash
rustup target add aarch64-unknown-linux-gnu
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
  cargo build --release --target aarch64-unknown-linux-gnu
```

## 命令行参数

| 参数 | 说明 |
| --- | --- |
| `-dir <目录>` | 工作目录，默认 `/var/lib/fanout` |
| `-web <端口>` | 显式覆盖管理端口；不传时读取 `settings.json` |
| `-max <数量>` | 最大出口数，默认 20，硬上限 20 |
| `-panel <模式>` | `3x-ui`、`native`、`xray-cf-lite` |
| `-ip <地址>` | 覆盖母机公网 IPv4，用于分享链接 |
| `-version` | 显示版本 |
| `-h` | 显示帮助 |

## 首次启动与登录

首次启动会在工作目录生成：

```text
password       管理口令
basepath       Web 访问路径
settings.json  Web 与连接参数
state.json     出口状态
pools.json     出口组
warp.json      WARP 账号
```

假设端口为 `8899`、路径为 `migao`：

```text
http://服务器IP:8899/migao/
```

请使用带尾斜线的地址。口令和访问路径不要提交到 Git 或发到公开渠道。

## Web 功能

- **出口总览**：新建、停止、换节点、重置 SOCKS 凭据、查看出口 IP 和 WARP 状态。
- **出口组**：创建/编辑组、选择策略、首选国家、维持条数和自动补位。
- **节点链接**：查看 3x-ui/native 入站、绑定出口、解绑回直连、管理客户端和订阅。
- **设置与连接**：管理端口、监听地址、住宅节点过滤、健康检查、退避、节点缓存和 WARP 握手超时。
- **内置客户端**：Xray、OpenVPN、WARP 版本检查与升级。
- **主机负载**：CPU、内存、磁盘、网络速率、socket 和 FD 使用情况。

## 出口组策略

| 界面名称 | 内部模式 | 行为 |
| --- | --- | --- |
| 单一出口 | `single` | 固定使用一条，失败后按顺序尝试下一条 |
| 轮询出口 | `roundrobin` | 每 N 个新目标切换一次出口 |
| 负载均衡 | `latency` | 在延迟接近的出口之间按实时连接/带宽负载择优，饱和出口自动让路 |
| 并发出口 | `race` | 按延迟排序错峰加宽（最多 3 路并发），使用最先成功的一条 |
| 稳定模式 | `stable` | 当前成员粘滞，备选后台预检；切换前执行 TCP、UDP DNS、出口 IP、WARP/路由强验证，通过后原子切换 |
| Envoy 式离群检测 | `outlier` | 连续失败 3 次或窗口成功率 <50% 的成员按 30 秒起指数退避驱逐（上限 5 分钟、最多一半）；健康不足 25% 时 panic 全放；新连接走未驱逐成员里延迟最低的一条，失败按延迟顺序回退 |
| 稳态择优 | `steadypick` | P95 质量分 × PID 链接权重；滞环判态、独立断路器指数退避 + 半开探测；P2C 双随机择优，自适应并发配额；不接新请求的成员受驱逐上限与最小保留出口约束 |

稳态择优（`steadypick`）：

- 输入只用现有探测/拨号回调：RTT、成功/超时、实时连接数；每条链路维护最近 32 个样本的 P95、成功率与超时率 EWMA。
- 滞环双阈值：健康阈值内为 Healthy；越过健康阈值但未到故障阈值进入 Degraded（保留候选、权重打折）；越过故障阈值或无有效样本进入 Unhealthy/Unknown，不接新请求。
- 独立断路器：连续失败 3 次或故障样本触发 Open，10 秒起按次数指数退避（上限 300 秒）；到期进入 Half-Open，放行 2 个探测，全部成功才关闭，任一失败重新打开并翻倍冷却。
- 安全保底：同时打开的断路器不超过 20% 且至少保留 2 条可用出口；全组没有可用样本时仍给出确定性回退顺序，不会返回空池。
- 权重闭环：质量分 0–100 对目标基线做 PID，单步最大 0.05，升权半速、降权全速，权重下限 0.2；Unhealthy 交给断路器处理，不靠权重清零。
- P2C 双随机：Healthy + Degraded 中随机两条取分高者，同分按主机名稳定排序；EWMA α、PID 参数、滞环阈值、断路器与并发配额都可通过出口组保存接口的 `steady` 字段配置。

单一、轮询、负载均衡和并发模式在成员或模式更新时使用原子快照：新连接使用更新后的成员，旧连接继续持有原 socket 与隧道代次租约；被替换的隧道等到最后一个 TCP/UDP 会话结束后才退休。

稳定模式：

- 新连接只使用当前 Active 成员；备选成员持续做轻量 TCP/UDP 预检，并定期完成出口 IP、WARP 和路由强预检。
- 当前成员不可用时，按顺序复检备选；强预检结果仍新鲜时只做快速复检，否则重新执行完整强预检，任一检查失败都不切。
- 切换提交在一个短临界区内完成，正在进行拨号的旧路由租约不会被中断。
- 已建立的 TCP 连接和 UDP 会话继续使用原 socket，不迁移、不主动断开；同一目标的新连接也保持原成员亲和，直到该成员确认故障。
- 新 Active 进入 30 秒观察期，确认失败时可回滚到仍健康的 previous；旧成员保留 10 分钟防止频繁来回切换。
- 稳定模式显式占用选路策略，不会被“自动调整策略”覆盖；没有任何成员通过预检时 fail-closed，不回落母机直连。
- 探针分层：强验证仍新鲜的健康备选降频到 120 秒一轮，未知/可疑成员保持 20 秒。
- UDP 降级：连续 3 次「TCP 通但 UDP 不通」后，该出口进入 10 分钟只信 TCP 的重测窗口，避免封 UDP 的网络把稳定池卡死。
- 设施故障不记出口：WARP 未握手、观测探针超时、成员身份变化等验证设施自身故障不计入出口健康，避免误切换。
- 亲和表按 LRU 逐条淘汰（4096 上限），不再整表清空造成所有目标同时重选。
- 过载让路：Active 连接数达到 192 后，新目标临时租给最轻的合格备选，Active 本身不变。
- 探针多源轮换：TCP 探针在 1.1.1.1/8.8.8.8/9.9.9.9 间轮换、UDP DNS 在 1.1.1.1/8.8.8.8 间轮换，避免单一目标被出口特殊路由误判。
- 带宽卡顿切换：每个出口每 5 分钟经隧道实测吞吐（512KB 抽样、EWMA 平滑、VPN Gate 标称速度作先验）；Active 吞吐连续 2 轮低于最优备选（≥1.5 倍差距且绝对差 ≥2Mbps，备选延迟 ≤300ms）时，经强预检原子切换，切换后 10 分钟内不再因卡顿切。Active 始终保持 20 秒高频探测，备选维持分层节奏。

自动补位：

- 优先复用在线空闲出口，其次复用其他组共享的在线出口。
- 首选国家不足时，会优先从首选国家新建；没有可用首选节点时允许其他国家补足，避免整组停摆。
- 默认目标为首选国家至少占维持条数的 60%。
- 可开启“严格国家模式”：只使用所选国家，保存时剔除组内其他成员，补位只从所选国家复用或新建；节点不足时保持缺失，不跨国家兜底。
- 全局最多 20 条出口，并保留槽位余量防止补位打满。
- 失败节点进入冷却，成功后清理 avoidance 和失败账本。

### 严格出口数量

设置与连接 → 选节点策略 → 严格出口数量，填 N 就恒定 N 条，填 0 关闭。给小内存机器挡住出口数漂移。

- N 写小后立刻从槽位号最大的开始停掉多余的出口，每停一条间隔 2 秒。
- 新建出口走同一个闸门：向导开通超出剩余额度会被截断，「每地区各开 N 条」也越不过去；出口组补位的可新建条数按这个上限算。
- 掉线的隧道只原位重连，不额外起一条顶替；开启严格模式后每轮巡检最多重建一条，其余按各自退避重试。
- 重启后按 state 里的槽位号排序只恢复前 N 条，多出来的不会再被拉起来。
- 该上限仍与 `-max` 和内置 20 条硬上限取小，填更大的数不会突破它们。

### 严格出口国家

紧挨着严格出口数量的国家勾选框，不勾 = 不限。勾上之后，所有**新落到槽位上的节点**都只能来自所选国家：

- 掉线换节点、手动换节点、质检剔除后的替换，候选列表先过这道闸；「同区优先」会让位给它，
  否则原来在别国的隧道会一直锁在自己那个国家里换不进来。
- 排序函数会把隧道当前那个节点塞回候选（同节点重连），所以出列表后还要再过一次闸。
- 向导开通、`/api/start?host=` 手动开通、出口组补位（含复用别的空闲出口）都受同样约束。
- 已经在别国的出口**不会因此被停掉**，等它下次换节点时自然落回所选国家。
- 所选国家暂时没有可用节点时，这条出口保持原地重试，并在面板上写明是严格国家挡住了，不跨国家兜底。
- 与出口组自己的「严格国家模式」是两层闸门，取交集；组内首选国家不在全局名单里时补不到节点。

## 智能选路与防抖

- 动态评分使用探活延迟、应用层丢包、WARP 握手成功率和连续失败历史；没有样本的节点保持中性。
- 连续失败达到阈值后节点进入隔离，候选排序会暂时跳过；成功探活会解除隔离。
- 自动切换遵守最短驻留和切换冷却，OpenVPN 进程退出等硬故障仍立即重连。
- 出口组可开启“自动调整策略”：根据成员数量、延迟差、冷却比例和样本量在单一、轮询、均衡、并发之间选择，并带当前策略偏好避免来回抖动。

## WARP 中转

WARP 开启后，流量路径为：

```text
客户端 → fanout SOCKS5 → WARP/WireGuard → VPN Gate 出口 → 目标
```

- 注册并发限制为 2，遇到 HTTP 429 按 `Retry-After` 和指数退避重试。
- 新账号注册并落盘成功后才注销旧账号。
- 握手预检超时为 15 秒；已连通出口持续未握手，或新建出口最终失败，都会按「WARP 握手超时」计时，超时后自动换节点重连。
- 自动换节点保留原槽位、SOCKS5 端口和凭据，并先清理旧 WARP 注册，避免失败出口永久滞留。
- 停止的槽位会清理远端 WARP 账号，避免账号和密钥无限增长。
- 分流路由失败会拒绝把流量暴露为直连。

### WARP 账号池

账号池默认关闭，开启后每个槽位只租用一个账号：

- 新出口优先使用 `Ready` 预热账号，注册并发仍限制为 2，队列满时明确返回背压。
- 连续握手失败达到设置次数后，账号退出租约并进入轮换/清理流程。
- 预热账号带有效期，过期或客户端版本变化后会被替换。
- 租约、注册、预热、轮换和清理都会写入审计；审计不记录 token 或私钥。

### WARP 上报的客户端版本

设置与连接 → 内置客户端里 WARP 胶囊上的号，是**注册时上报给 Cloudflare 的客户端版本号**（`warp.client_version`），不是本机某个二进制的版本：fanout 用内核 WireGuard 直接建隧道，机器上没有属于它的 warp 客户端可「升级」。

- 默认值是编译期内置的常量；箭头后面的数字来自 Cloudflare 官方 apt 源的 `cloudflare-warp` 包索引（Cloudflare 不发 WARP 的 GitHub Release，只能取包索引）。
- 「重新注册 WARP 到 <最新版>」会：先用新版本做一次**试注册**（账号立刻注销，不进账号库）→ Cloudflare 认这个号才把 `warp.client_version` 写进设置 → 再逐条给出口换密钥重新注册。试注册失败则设置不动、一条出口都不碰，直接返回原因。全程不下载、不替换任何二进制，对外出口 IP 不变。
- `POST /api/client/warp/version`（`{"version": ""}` 或 `{"version": "x.y.z.w"}`）只改上报版本、不重连任何出口，用于改回内置常量或换掉一个不认的号；同样会先试注册校验。
- 版本号必须是 3–5 段点分数字（如 `2026.9.3927.0`），格式不合法的 `client_version` 在加载设置时会被丢弃并回落内置常量，避免手改配置文件把注册打死。

### 隧道 DNS 加密（DoH）

开启后，SOCKS 目标域名的解析走 HTTPS DNS（Cloudflare 1.1.1.1 / Google 8.8.8.8，互为回退）：解析请求从本机直接发出、不经过隧道出口，出口志愿者日志里只剩目标 IP，没有明文域名。全部 DoH 端点失败时回退隧道内解析以保证可用。开关在出口总览页「WARP 中转」上方，切换即时生效、不需要重连。

### 双跳出口

开启后每条出口由两个节点接力：第一跳经 WARP 接入，第二跳的 OpenVPN 隧道建立于第一跳之上（tun1）。跳板志愿者只能看到第二跳节点，落地志愿者只能看到跳板的公共出口 IP——没有任何单个志愿者同时拿到「你的身份」和「访问目的地」。实现上第二跳在同一个 netns 内完成路由分段（默认走 tun1，去往第二跳服务器的流量钉在 tun0）。代价：速度减半、延迟增加、每条出口占用两个节点。开关在「设置与连接 → 出口链路」，保存后所有出口逐条错峰重连（每 4 秒一条）。

该功能标记为**实验性**：第二跳的可用性取决于当时的节点质量（第二跳要经第一跳再拨 VPN Gate，对网络抖动更敏感），失败时会自动回退为单跳并在日志里记 `双跳失败，回退单跳`，不会影响出口可用性；节点质量差时多数出口可能以单跳运行。

## 可观测性

- 顶部负载胶囊末尾显示所有出口的累计总流量，悬停可查看上传、下载明细。
- 正在承载活跃连接的出口卡片顶部显示绿色流量胶囊：实时上传/下载速率与累计使用流量，悬停可查看上、下行累计明细；出口组当前实际使用的成员同步显示，出口组卡片本身不显示。
- 出口卡片显示探活延迟、抖动、最近丢包比例、重连和失败次数。
- 出口节点卡片显示 VPN Gate `NumVpnSessions` 当前会话人数；节点数据每分钟刷新一次。官方名单出于防滥用只公开部分节点，卡片会区分「实时」「最后已知」和「未公开」。
- 设置与连接 → 选节点策略里的「出口 IP 严格质检（ipi6）」：打开后用实际出口 IP 查 ipi6.com 的类型判定，只有「家庭宽带 + 原生 IP + 单播 IP」三项同时成立才保留该出口；判为机房、静态 ISP、任播等类型的出口会被剔除并自动换节点，新出口建立时再复检，直到全部达标。已判定不合格的节点 IP 在候选阶段就被跳过（拒绝结果缓存 6 小时、达标结果缓存 24 小时）；ipi6 连不上或没有给出判读时保留现有出口，只把该出口标成「待检测」，不会因外部故障批量掉出口。可用 `FANOUT_IPQUALITY_URL` 覆盖检测地址。
- 管理页提供有界健康时间线：仅保留最近 24 小时，默认折叠，标题行显示最新事件，展开后为单行紧凑列表并支持滚动。
- `GET /metrics` 输出 Prometheus 文本；本机回环地址可直接访问，远程访问需在设置中配置 Bearer 令牌。
- 设置 `FANOUT_LOG_FORMAT=json` 后，服务日志切换为结构化 JSON。

## 节点链接后端

### 3x-ui

通过本机 3x-ui HTTP API 读取入站、修改路由和重载 Xray。fanout 会：

- 复用 HTTP 连接、设置 TCP_NODELAY 和连接超时。
- 合并读取入站列表与 Xray 配置。
- 批量绑定多个入站并只保存/重载一次。
- 配置未变化时跳过写入和重启。
- 凭据、出口组或隧道变化后重新同步 outbound。

### native

fanout 自己管理 Xray 配置和进程。配置先校验，再原子替换并重启；启动失败会恢复旧配置和旧状态。失效绑定会 block，不会静默回落直连。

### xray-cf-lite

接管现有 xray-cf-lite 配置，只维护 fanout 所需的路由和 outbound。

## SOCKS5、UDP 与 DNS

- 每条出口默认监听 `0.0.0.0:<随机端口>`，使用用户名/口令认证。
- TCP relay 使用 32 KiB 缓冲、`TCP_NODELAY` 和双向背压。
- UDP ASSOCIATE：
  - relay 仅绑定实际本地地址；
  - 校验 UDP 源地址，未指定客户端端点时回退到 TCP peer；
  - 每个控制连接最多 256 个 UDP 会话；
  - 控制连接仅在 EOF 或错误时结束，普通控制字节不会中断关联；
  - 空闲 60 秒自动清理。
- DNS 缓存键包含 `(network namespace, hostname, port)`，TTL 60 秒。
- 同一个 DNS key 的并发解析使用 single-flight，避免缓存击穿。
- 目标解析和拨号保留在对应 netns 内，避免 DNS 泄漏和跨命名空间复用。

## 常用配置

`settings.json` 示例：

```json
{
  "port": 8899,
  "listen_addr": "0.0.0.0",
  "residential_only": true,
  "metrics_token": "",
  "warp": {
    "enabled": true,
    "client_version": "2026.8.2115.0",
    "pool": {
      "enabled": false,
      "prewarm": false,
      "size": 4,
      "prewarm_ttl_secs": 1800,
      "rotate_after_failures": 3
    }
  },
  "conn": {
    "health_interval": 10,
    "health_failures": 3,
    "health_timeout": 6,
    "backoff_min": 5,
    "backoff_max": 60,
    "connect_budget": 35,
    "max_tries": 6,
    "panel_debounce": 1500,
    "node_ttl": 600,
    "score_mode": "balanced",
    "reconnect_limit": 2,
    "warp_handshake_timeout": 5,
    "aead_only": false,
    "smart_selection": true,
    "min_dwell_secs": 60,
    "switch_cooldown_secs": 30,
    "node_quarantine_secs": 120,
    "ip_quality_strict": false
  }
}
```

| 配置 | 默认 | 说明 |
| --- | ---: | --- |
| `health_interval` | 10 | 健康检查间隔，秒 |
| `health_failures` | 3 | 判定掉线所需连续失败次数 |
| `health_timeout` | 6 | 单次出口 IP 探测超时，秒 |
| `backoff_min` / `backoff_max` | 5 / 60 | 重连退避范围，秒 |
| `connect_budget` | 35 | 单次节点连接预算，秒 |
| `max_tries` | 6 | 每轮尝试候选节点数 |
| `node_ttl` | 600 | 节点缓存有效期，秒 |
| `score_mode` | `balanced` | `balanced` / `speed` / `idle` / `ping` |
| `reconnect_limit` | 2 | 重连候选限制 |
| `warp_handshake_timeout` | 5 | WARP 连续未握手或出口最终失败后，自动清除并换节点重连的分钟数 |
| `aead_only` | false | 对支持 AEAD 的节点关闭非 AEAD 数据通道 |
| `smart_selection` | true | 按实时健康评分排序候选节点 |
| `min_dwell_secs` | 60 | 自动切换前的最短驻留时间，秒 |
| `switch_cooldown_secs` | 30 | 两次自动切换之间的冷却时间，秒 |
| `node_quarantine_secs` | 120 | 连续失败节点的初始隔离时间，秒 |

## 更新与回滚

### Web 或 `f` 菜单更新

- 必须存在 `checksums.txt`，否则拒绝更新。
- 校验压缩包 SHA256。
- 只解包 `fanout-rust` 二进制。
- 执行 `-version` 自检并核对版本。
- 替换前保留 `.prev` 备份。
- 检查服务重启结果；`f` 菜单还会比较 PID 和实际运行版本，失败自动回滚。

### 手动回滚

```bash
systemctl stop fanout-rust
cp -p /usr/local/bin/fanout-rust.prev /usr/local/bin/fanout-rust.rollback
mv -f /usr/local/bin/fanout-rust.rollback /usr/local/bin/fanout-rust
systemctl start fanout-rust
```

## 安全建议

- VPN Gate 是公共、无 SLA 的免费节点，不应视为可信网络或匿名保证。
- SOCKS5 端口默认对外监听，请用防火墙限制来源。
- 管理端口不要直接暴露到公网；需要远程管理时使用 SSH 隧道或反向代理。
- 不要在 URL、日志或命令行中传递 SOCKS 口令。
- 定期更新系统和 OpenVPN/WireGuard/Xray。
- WARP 账号 token 和私钥保存在 `warp.json`，文件权限为 `0600`。

## 压力测试

测试环境：Ubuntu VPS，fanout-rust `v0.0.28` / `v0.0.29`，真实 VPN Gate 出口与 Cloudflare WARP。

| 项目 | 结果 |
| --- | --- |
| Rust 单元测试 | 285 项通过 |
| CI 架构 | amd64、arm64 均构建通过 |
| 出口组 5 MB 下载 | 约 47 Mbps |
| 40 路并发连接 | 40/40 成功 |
| 5 分钟 32 路 soak | 13,087 次请求，7 次上游失败（约 0.053%） |
| soak 延迟 | 中位数约 176 ms，P95 约 469 ms |
| UDP DNS | 成功，单次约 80–182 ms |
| API 读取 | 隧道中位数约 0.6 ms；入站约 5–7 ms |
| 资源回收 | soak 结束后 FD 回到约 39，RSS 约 18 MiB |
| UDP 安全 | 伪造源被拒绝、指定端点兼容、控制字节不中断关联 |

说明：公共 VPN 节点本身会波动。单出口长测可能出现约 1% 的失败；出口组通过多成员竞速和失败冷却，把 5 分钟 soak 失败率降到约 0.05%。吞吐取决于当时节点、WARP 和目标服务器，不代表固定 SLA。

## 故障排查

### 服务无法启动

```bash
systemctl status fanout-rust -l
journalctl -u fanout-rust -n 100 --no-pager
fanout-rust -version
```

### 端口无法访问

```bash
ss -ltnp | grep fanout
curl -v http://127.0.0.1:8899/你的basepath/
```

### WARP 一直握手失败

- 检查 `wireguard-tools` 是否安装。
- 检查母机 UDP 出站是否被防火墙阻断。
- 查看 `warp.json` 和日志中的 429、握手超时或路由错误。
- 调低 `warp_handshake_timeout` 可更快触发自动替换。

### OpenVPN 失败

```bash
journalctl -u fanout-rust | grep -E 'openvpn|tun0|redirect-gateway'
```

Alpine/OpenRC 上没有 `journalctl`，改看 `/var/log/fanout-rust.log`，每条隧道自己的日志在
`/var/lib/fanout/foN.log`。

节点推送的 `redirect-gateway`、`dhcp-option` 在 openvpn 2.7 上会先按 PUSH-OPTIONS 上下文校验，
`--route-nopull` 挡不住这个报错，所以这些选项统一由 `--pull-filter ignore` 在建连前整条丢掉。
如果又看到「参数没被接受」，先确认参数真的下发了，再看日志里有没有对应的
`Pushed option removed by filter`：两行同时出现说明报的是别的选项，不是已过滤的这两条。

```bash
ps -e -o args | grep -o 'pull-filter ignore [a-z-]*' | sort -u
grep -h -e 'removed by filter' -e 'Options error' /var/lib/fanout/fo1.log | tail
```

### 3x-ui 绑定不生效

- 确认 3x-ui API token 可访问。
- 检查入站 `tag` 是否变化。
- 确认绑定目标出口或出口组仍在运行。
- fanout 会拒绝把失效绑定改成直连。

## 开发与测试

```bash
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all -- --test-threads=1
bash -n f.sh install.sh
node --check web/app.js
```

CI 工作流：

- `test`：格式、类型、单测、amd64 与 arm64 构建。
- `release`：先通过测试，再构建双架构包、生成校验和并发布 Release。

## License

MIT
