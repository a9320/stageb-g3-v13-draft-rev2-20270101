# 环境事件记录 · rp_filter 漂移（ZCode 造成）+ keepalive 剩余不足 · 2027-01-01

**性质**：ZCode 自己造成的环境事件 + 一个与脚本无关的既成阻塞。两者都不是 v1.3 草案缺陷，但都会让 S06 v1.3 的 precheck 判 `BLOCKED_ENV`。如实记录，等待 GPT 裁定 / 用户授权；ZCode **未自行修复**。

## 事件 A · rp_filter all 0→2（16:50:06，ZCode 误操作）

| 时间 | 事实 | 来源 |
|---|---|---|
| 15:03:38 | Gate B 启动检查 #2：`ip route show` 仅 eth0；rp_filter all/eth0 = **0/0**；apply_isolation rc=0 | `00-precheck/gateB-pre-s00/00-startup-isolation-check-2.txt`（未改） |
| 16:50:06 | ZCode 做只读探测时误用 `wsl.exe -e bash -c …`（**未带 `-d`**），启动了默认发行版 **Ubuntu-24.04**（此前 Stopped）；其 systemd-sysctl 应用 `/etc/sysctl.d/10-network-security.conf`（`net.ipv4.conf.all.rp_filter=2`、`default=2`）；其 dockerd 自启并重建 2 个用户网络网桥 | `ps -eo lstart` 列表（snapfuse/openclaw/dockerd 均 16:50:06 启动）；bench-pilot `sysctl.d/` 同名文件内容 |
| 16:50:3x | ZCode 发现后立即 `wsl -t Ubuntu-24.04`（恢复 Stopped；`wsl -l -v` 核实）；docker-desktop 全程 Stopped | `wsl -l -v` 输出 |
| 16:55:25 | bench-pilot（同一 VM、共享网络命名空间）只读复核：`rp_filter all=2 default=2 eth0=0 docker0=2`；新增 `br-31a2c8a9fa36`、`br-d70b567f5b1f`（均 DOWN，172.19.0.0/16、172.20.0.0/16 路由留在 main 表）；bench-pilot 未重启（uptime 连续，boot 15:03） | 本记录 |
| 16:5x | 功能影响实测：带 `SO_MARK 0x1`（与代理同策略路由）的套接字向 pypi.org:443 / download.docker.com:443 发 TCP connect → **均 8 s 超时**；`nstat` `TcpExtIPReversePathFilter` **0 → 21**（入站被反向路径过滤丢弃）。即 BUILD 代理当前收不到回包，S06 若现在执行必然网络失败。该探测不经过代理、不写 proxy.log | 本记录 |

**为什么共享**：WSL2 的所有发行版跑在同一轻量 VM、同一网络命名空间；任一发行版启动时应用自己的 sysctl 都会改写全局值。bench-pilot 自己的 `99-g1-rp-filter.conf`（all=0/eth0=0）只在 bench-pilot **启动时**生效，之后被 Ubuntu 的 sysctl 覆盖。

**恢复方法（未执行，等待授权）**：按 §2.2 既有流程在 bench-pilot 内 `bash /root/g2/g1c_apply_isolation.sh`（SHA `63eac81fe33e59e48a44d4b6318081b828aecccf04263e533b94f7bd99e9dcaa`，与启动检查 #2 记录一致）→ 复验六项（含 rp_filter 0/0）→ 把前后输出落到 `00-precheck/gateB-pre-s00/` 新文件。孤儿网桥 `br-*` 无默认路由、不影响隔离逻辑，可保留观察；删除需另行授权。

**持续风险**：Ubuntu-24.04 是 **默认发行版**。任何不带 `-d` 的 `wsl` 命令（用户手动、其他会话、其他工具）都会再次启动它并再次把 rp_filter 改成 2。**S06 执行期间（最长 3 小时）必须保证 Ubuntu-24.04 / docker-desktop 不启动**；否则构建中途网络中断。ZCode 此后所有 WSL 调用均显式 `-d bench-pilot-disposable`。

## 事件 B · keepalive 474 剩余时间不足（既成事实，非脚本问题）

- keepalive：`nohup sleep 14400`，PID 474，15:03:38 启动（starttime ticks 442，PPID 322 = 启动会话 `/init`），**19:03:38 到期**。
- GPT128 §3.9 / 任务书 §5.2：S06 scope 10800 s + 120 s 余量 → 执行时剩余须 ≥ **10920 s**；不足 → `BLOCKED_ENV`，ZCode 不得续期/重启。
- 推论：S06 v1.3 必须在 **16:01:38 之前**启动才能满足；该时刻已过（16:57:46 干跑时剩余 7544 s）。因此**按现行规则，不换 keepalive 则 S06 v1.3 永远无法通过 precheck**。
- 请 GPT 裁定其一：(a) 授权启动**新的** keepalive（ZCode 记录新 PID/starttime/PPID，更新 precheck 常量 `KA_ST_EXP`/PPID 与 `v13-version-binding.json.keepalive_identity_record`，重算 SHA 链后再提交）；(b) 修改规则（如改为「S06 运行期间 wsl.exe 会话由 driver 前台持有，不依赖 keepalive」并相应删改 precheck 该项）；(c) 其他。

## 未受影响项（16:50–16:57 只读复核）

- BUILD 代理 PID 1442 / starttime 24127 / 精确 `127.0.0.1:18080` / cmdline / 脚本 SHA `de4e6357…` — 不变（干跑 #2 核验 3 PASS）。
- dockerd PID 1000，`ExecMainStartTimestamp 15:06:43`，active — 不变。docker 网络仍为 bridge/host/none 三者，ID 与 S04 基线一致（核验 6 PASS）。
- Windows 预算监控 PID 23164 / FILETIME 134432544319860552 / status OK / age ≈2 s — 不变（干跑 #2 核验 1 的 state 五项全 True，仅 Windows 身份文件尚未写入）。
- 原 S00–S05、attempts 1–3 证据目录未动；`03-image/` 目录清单干跑前后一致。

---
*ZCode 主会话 · 2027-01-01 · 如实记录，不修复、不续期、不重新应用隔离，等待裁定。*
