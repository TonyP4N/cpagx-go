<div align="center">

<img src="docs/images/readme/logo.svg" alt="" width="72" height="72">

# CPAGx-Go

**证据优先的工控网络 / 过程双源分析工作台**

把 PLC 网络流量里的每一次写操作，与过程历史数据中的每一次变化放在同一条时间线上；<br>
每个结论都能追溯到原始抓包的帧号或 CSV 的逻辑行号。

[![M1 synthetic contracts and builds](https://github.com/TonyP4N/cpagx-go/actions/workflows/m1-core.yml/badge.svg)](https://github.com/TonyP4N/cpagx-go/actions/workflows/m1-core.yml)
[![CI](https://github.com/TonyP4N/cpagx-go/actions/workflows/ci.yml/badge.svg)](https://github.com/TonyP4N/cpagx-go/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
<br>
![Go](https://img.shields.io/badge/Go-1.25-00ADD8?logo=go&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Next.js](https://img.shields.io/badge/Next.js-16-000000?logo=nextdotjs&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?logo=postgresql&logoColor=white)
![k3s](https://img.shields.io/badge/k3s-GitOps-FFC61C?logo=k3s&logoColor=black)

[功能](#功能一览) · [架构](#系统架构) · [快速开始](#快速开始) · [真实数据](#在真实-swat-数据上运行) · [部署](#部署) · [仓库结构](#仓库结构) · [English](#english-summary)

</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme/analysis-dark.png">
  <img alt="分析结果视图：复核线索面板与双源桥接时间线" src="docs/images/readme/analysis-light.png">
</picture>

<p align="center"><sub>分析结果 · 复核线索面板列出“写入后未见预期变化”和“无对应写入的过程变化”，下方是网络与过程的双源桥接时间线（界面示例数据）。</sub></p>

---

## 为什么做这个

工控安全分析常见两类数据：交换机镜像出的 **网络抓包**（谁向哪台 PLC 写了什么）和 SCADA 的 **过程历史数据**（传感器、阀门实际怎么变）。两者时钟不同、采样不同，单看哪一边都不足以回答“这次写入之后，过程有没有按预期变化”。

CPAGx-Go 把两路数据对齐到同一时间基准，用显式配置的标签映射把 **写操作** 与 **过程变化** 配成候选关联，并把支持、反证与未知原因原样保留下来。它刻意 **不做** 攻击或因果判定：协议响应成功不等于物理执行，候选关联不等于因果。这些边界写在 [数据契约](schemas/)、分析输出的 `limitations` 字段和界面文案里（见 [ADR 0001](docs/adr/0001-evidence-first-m1.md)）。

## 功能一览

| | 能力 | 说明 |
|---|---|---|
| 🔌 | **真实 EtherNet/IP 解码** | 解析 Logix 风格的 ENIP（0x6f / 0x70 连接消息）、按标签名寻址的 Read_Tag / Write_Tag（含成员与数组元素，如 `HMI_FIT101.Sim_PV`）、BOOL / INT / DINT / REAL 等类型值、Unconnected_Send 拆包。支持 802.1Q VLAN 镜像去重、TCP 重组和按序列号配对请求与响应。 |
| ⏱️ | **双源时间对齐** | 网络与过程各自声明时钟依据和偏移，时间以区间表示。区间无法排序时标记 `temporal_order_or_window_uncertain`，不会强行排先后。 |
| 🔗 | **候选关联与判断状态** | 每条候选取 `supported_candidate` / `counterevidence_present` / `ambiguous` / `unknown` 之一；写操作给出 `expected_change_observed` 或 `no_expected_change_observed`。界面用线型区分：支持为实线，反证为虚线，存疑为双线，未知为点线。 |
| 🧭 | **复核线索 Review leads** | 在全部记录中选出两类值得先看的：写入后过程采样完整但未出现预期值；过程发生了变化但没有任何已映射写入与之配对。点击即可打开原始证据。 |
| 🧾 | **可追溯证据** | 每个事件都带来源文件 SHA-256 加帧号，或 CSV 逻辑记录号加列名。运行清单记录所有产物的校验值、输入与配置指纹，运行目录不可覆盖。 |
| ⏪ | **顺序回放** | 按到达顺序逐快照重放，后到的记录不参与早先的判断。修订历史不可变，可跳到任一修订查看当时的事实。 |
| 📏 | **独立评估** | 用与分析输入隔离的独立标注计算 TP / FP / FN、精确率、召回率和每正常小时误报数，并展示分母、划分和排除原因。 |
| 🛡️ | **系统管理** | 仅管理员可见：运行状况（队列、Worker 心跳、存储）、用户（角色、停用、重置密码、注销会话）、数据集授权和审计日志。每次变更与审计记录在同一事务中提交。 |
| 🏭 | **可核验的任务执行** | 常驻 Worker 通过租约领取任务，在无网络的沙箱子进程中运行分析；Go 核对执行记录与全部产物校验值之后才发布结果。至少执行一次，发布幂等。 |

## 系统架构

```mermaid
flowchart LR
    U(["🧑‍💻 浏览器<br/>/workbench/"]) -->|HTTPS| R["relay · nginx"]
    R --> A["Go API · cpagx-v3<br/>会话 · 权限 · 审计 · 任务事实"]
    A <--> P[("PostgreSQL<br/>数据集 · 运行 · 授权 · 审计")]
    A <-->|Unix socket| V["source-verifier<br/>来源核验 · 无网络"]
    W["常驻 Worker<br/>resident_service.py"] -->|"租约 · 心跳 · 提交<br/>（私有认证中继）"| A
    W -->|启动| C["Python 分析核心<br/>cpag_core · 沙箱子进程 · 无网络"]
    C -->|attempt 产物 + 清单| S[("共享存储<br/>不可变运行目录")]
    A -->|校验执行记录与 SHA-256 → 发布| S

    classDef go fill:#00ADD8,stroke:#007d9c,color:#fff
    classDef py fill:#3776AB,stroke:#25507a,color:#fff
    classDef store fill:#4169E1,stroke:#2a4aa8,color:#fff
    class A go
    class W,C,V py
    class P,S store
```

- **Go**（`internal/catalog`、`internal/jobapi`、`internal/jobs`）负责 API、权限、任务状态和发布，是唯一持有业务库凭据的组件。
- **Python**（`services/analysis/src/cpag_core`）是纯标准库实现的分析核心，可以脱离数据库和网络服务单独运行。
- **TypeScript**（`webui/`，Next.js 静态导出）只负责展示服务返回的结果，不自行推断。
- `schemas/` 下的 38 个版本化 JSON Schema 由 Go 与 Python 两端分别校验。

### 一个任务的生命周期

```mermaid
stateDiagram-v2
    direction LR
    [*] --> queued: 预检通过并提交
    queued --> running: Worker 领取租约
    state running {
        direction LR
        claimed --> compute_registered: 登记计算
        compute_registered --> awaiting_publication: 子进程退出
        awaiting_publication --> source_verification: 核验执行记录与产物
    }
    running --> succeeded: 校验通过并发布
    running --> failed
    queued --> cancelled: 取消（尚未执行）
    running --> cancelling: 取消
    cancelling --> cancelled: 执行确认退出
    failed --> queued: 重试（领取时分配下一 attempt）
    succeeded --> [*]
```

### 分析流水线

```mermaid
flowchart TB
    subgraph NET["网络抓包 pcap / pcapng"]
        N1["以太网 · 802.1Q VLAN"] --> N2["TCP 重组<br/>镜像副本去重"] --> N3["ENIP / CIP 解码<br/>严格合成解码器 → Logix 解码器"]
        N3 --> N4["写操作<br/>tag_path = value · 请求↔响应配对"]
    end
    subgraph PROC["过程历史数据 CSV"]
        P1["显式列配置 · 时区依据"] --> P2["采样值<br/>不插值 · 不补零"] --> P3["过程变化"]
    end
    CFG[/"分析配置<br/>时钟偏移 · 标签映射 · 窗口"/] --> J
    N4 --> J{"候选关联<br/>窗口 + 映射 + 预期值"}
    P3 --> J
    J --> O1["候选状态<br/>支持 / 反证 / 存疑 / 未知"]
    J --> O2["写操作判断<br/>已见 / 未见预期变化"]
    J --> O3["未关联的过程变化"]
    O2 --> L["🧭 复核线索"]
    O3 --> L
```

## 界面

工作台为中文界面，配英文等宽小标签；ISA-101 灰阶风格，只用颜色表示状态，安全橙为强调色，支持深色与浅色主题、⌘K 命令面板和窄屏布局。截图会跟随你的 GitHub 主题切换。

<table>
<tr>
<td width="50%">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme/intake-dark.png">
  <img alt="数据与配置：来源槽位、接收预检与提交联锁" src="docs/images/readme/intake-light.png">
</picture>
<p align="center"><b>数据与配置</b><br><sub>固定来源槽位（大小、SHA-256、帧数 / 行数）、配置版本对比、接收预检和提交联锁。</sub></p>
</td>
<td width="50%">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme/tasks-dark.png">
  <img alt="任务中心：六阶段执行链路与发布前核验" src="docs/images/readme/tasks-light.png">
</picture>
<p align="center"><b>任务中心</b><br><sub>排队 → 领取 → 计算 → 退出 → 核验 → 发布六个阶段、尝试槽位、发布前核验清单和长按取消。</sub></p>
</td>
</tr>
<tr>
<td width="50%">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme/replay-dark.png">
  <img alt="顺序回放：到达顺序滑块与不可变修订" src="docs/images/readme/replay-light.png">
</picture>
<p align="center"><b>顺序回放</b><br><sub>按到达顺序的快照滑块、修订落点和不可变修订历史，以及各快照下的双源桥接视图。</sub></p>
</td>
<td width="50%">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme/admin-dark.png">
  <img alt="系统管理：运行状况、Worker 心跳与存储" src="docs/images/readme/admin-light.png">
</picture>
<p align="center"><b>系统管理</b><br><sub>告警、队列与等待时长、Worker 心跳、存储余量，另有用户、授权与审计三个标签页。</sub></p>
</td>
</tr>
</table>

<sub>截图使用界面测试夹具数据，部分截于导航项“用户与授权”更名为“系统管理”之前。</sub>

## 快速开始

### 方式一：Docker Compose 启动完整工作台

需要 Docker Compose v2.20 或以上（Linux 容器）。在仓库根目录运行：

```sh
docker compose -f deployments/docker-compose.yml up -d --build
docker compose -f deployments/docker-compose.yml ps -a
curl -fsS http://127.0.0.1:3000/health/ready
```

读取首次登录的管理员凭据：

```sh
docker compose -f deployments/docker-compose.yml exec api python3 -c \
  'import json; c=json.load(open("/etc/cpag/app.json")); print(c["bootstrap_admin_username"]); print(c["bootstrap_admin_password"])'
```

然后打开 <http://127.0.0.1:3000/workbench/>。浏览器地址需与命令中的 `127.0.0.1` 和端口一致，以通过来源校验；改端口请设置 `CPAG_HTTP_PORT`，经 HTTPS 反向代理访问时请设置 `CPAG_EXTERNAL_ORIGIN`。从旧版 Compose 升级请先阅读 [升级与回滚说明](docs/deployment/compose-upgrade.md)。

Compose 栈包括：`bootstrap`（生成私有配置与凭据）、`postgres`、`migrate`、`source-verifier`、`api`、`private-relay`、`resident-worker` 和 `relay`。容器以只读根文件系统运行，并默认移除全部 capability。

### 方式二：只运行 Python 分析核心

不需要数据库、Web 服务或任何第三方包，Python 3.10+ 即可。下面用仓库自带的跨文件合成样例跑一次双源分析：

```sh
PYTHONPATH=services/analysis/src python3 -m cpag_core.dual_source analyze \
  --network examples/round17-cross-file/capture-1.pcap \
  --network examples/round17-cross-file/capture-2.pcap \
  --process examples/round17-cross-file/process.csv \
  --profile examples/round17-cross-file/profile.json \
  --output /tmp/cpag-r17-example
```

输出目录必须不存在。预期得到 1 条写操作、1 次过程变化、1 条候选关联，以及 `no_attack_or_causality_decision` 等限制声明。更多样例见 [`examples/`](examples/)，核心的输入输出约定见 [分析核心说明](services/analysis/README.md)。

### 本地开发与测试

```sh
# Python 分析核心与契约
pip install -r services/analysis/requirements-test.txt
PYTHONPATH=services/analysis/src python3 -m unittest discover -s tests/core -v
PYTHONPATH=services/analysis/src python3 -m unittest discover -s tests/packets -v
PYTHONPATH=services/analysis/src python3 -m unittest discover -s tests/dual_source -v

# Go API 与任务层
go test ./internal/...

# Web 工作台
cd webui && npm ci && npm run dev
```

CI（[`m1-core.yml`](.github/workflows/m1-core.yml)）还会运行 PostgreSQL 集成、Worker 隔离、备份恢复、回放、评估和离线浏览器夹具等任务。

## 在真实 SWaT 数据上运行

项目在 iTrust SWaT A6（2019 年 12 月）数据上做过验证。按 iTrust 许可，**仓库不包含任何 SWaT 数据**，请自行申请后在本地使用。

```sh
# 1. 按配置中的标签映射，从约 22M 帧的整段抓包里流式筛出相关 TCP 连接（常量内存，逐字节保留并输出来源清单）
PYTHONPATH=services/analysis/src python3 -m cpag_core.capture_filter Dec2019_00010_20191206123000 \
  --profile profiles/swat-a6-attack2.example.json \
  --output attack2.pcap --manifest attack2.manifest.json

# 2. 把历史数据工作簿转换为带 UTC 时间列的过程 CSV（需要 openpyxl）
python3 scripts/swat/historian_to_csv.py Dec2019.xlsx --output historian.csv \
  --columns FIT101.Pv,MV101.Status --utc-offset 8

# 3. 在工作台创建数据集，上传两份文件和配置，预检后提交
```

在攻击 2 的那段抓包上（PR #62 记录）：

- 筛选：22,035,359 帧在 61 秒内筛到 10 条连接上的 460 帧。
- 解码：恰好得到 10 次来自 `192.168.1.201`、发往 PLC1 的 Write_Tag，请求与响应全部配对、状态为 0。
- 双源分析：两次 `HMI_FIT101.Sim_PV = 2.5` 写入都是 `expected_change_observed`。历史数据为 1 Hz 采样，先后无法确定，所以相应候选保持 `unknown`，这是预期结果。

完整配置示例见 [`profiles/swat-a6-attack2.example.json`](profiles/swat-a6-attack2.example.json)。

## 部署

| 环境 | 方式 | 入口 |
|---|---|---|
| 单机 / 试运行 | Docker Compose，镜像由 [`deployments/v3/Dockerfile`](deployments/v3/Dockerfile) 构建（Go 1.26、Node 22、Python） | [`deployments/docker-compose.yml`](deployments/docker-compose.yml) |
| EU 生产 | k3s，镜像摘要固定在 GitOps 清单中 | [pplulee/infra · gitops/environments/eu/apps/cpag](https://github.com/pplulee/infra/tree/main/gitops/environments/eu/apps/cpag) |
| 常驻 Worker 镜像 | 在 `main` 上手动触发 [`resident-native.yml`](.github/workflows/resident-native.yml) 构建与验收 | [`deployments/resident/`](deployments/resident/) |

数据库迁移位于 [`internal/jobs/migrations/`](internal/jobs/migrations/)，由 `migrate` 服务在 API 启动前执行。

## 仓库结构

```text
webui/                     Next.js 工作台（src/components/r20 为当前界面）
internal/
  catalog/                 数据集、运行、授权、审计、健康检查 API
  jobapi/                  分析版本、产物核验、回放与共享查询
  jobs/                    任务状态机、常驻执行、迁移、集成测试与 cpagx-v3 入口
  contracts/               Go 侧 JSON Schema 校验
services/
  analysis/src/cpag_core/  Python 分析核心：解析器、双源规则、回放、评估、复核线索
  worker/cpag_worker/      常驻 Worker、沙箱与隔离执行器
schemas/                   版本化数据契约（JSON Schema）
profiles/                  解析与分析配置示例（合成样例、SWaT A6）
examples/  fixtures/  tests/   样例数据、夹具与测试
deployments/               Compose、v3 镜像、常驻部署与 k3s 辅助脚本
scripts/                   验证、备份、发布与 SWaT 转换脚本
docs/                      架构决策、部署说明与开发记录（docs/refactor）
```

`cmd/cpagx`、`api/`、`services/python-cpag-generator` 和 `/workspace` 页面属于早期版本，保留供参考；当前服务入口是 `internal/jobs/integration/cmd/cpagx-v3`。

## 已知边界

- 只解码 ENIP/CIP 的一个受限子集。不认识的记录只会把发往同一台 PLC 的操作标为未知，并在质量记录中说明原因。
- 时钟偏移由配置声明，不会自动估计。
- 协议响应成功只代表服务层成功；“未见预期变化”只说明在已覆盖的采样里没有出现预期值。两者都不能证明物理效果、因果关系或攻击。
- 合成样例只能验证软件行为，不能说明真实工业环境中的准确性。

## 开发记录

每一轮重构的计划、验收和运维记录都在 [`docs/refactor/`](docs/refactor/)，Worker 内部 API 见 [`docs/m4-worker-api.md`](docs/m4-worker-api.md)。

---

## English summary

**CPAGx-Go** is an evidence-first workbench for cyber-physical systems. It puts PLC write operations decoded from industrial network captures and changes in process historian data on one timeline, and keeps every result traceable to a pcap frame number or a CSV logical record.

- **Real EtherNet/IP decoding:** Logix-style ENIP (0x6f/0x70), symbolic Read/Write_Tag with typed values, VLAN mirror de-duplication, TCP reassembly and request/response pairing. Validated on iTrust SWaT A6 (Dec 2019): all 10 attack-2 Write_Tag commands were recovered and matched against the historian.
- **Dual-source association:** configured clock offsets, tag mappings and windows produce candidate links with explicit support, counterevidence and unknown reasons. Analyst *review leads* point to writes whose expected change never appeared and to process changes that no mapped write explains.
- **Verifiable execution:** a Go API with PostgreSQL holds the job facts. A resident Python worker leases jobs and runs the analysis in a network-denied sandbox, and Go verifies the execution record and every artifact checksum before publishing.
- **Workbench:** intake with preflight and a submit interlock, run centre, analysis, arrival-order replay, independent evaluation, and an admin console (health, users, access, audit).
- **By design, no attack or causality verdicts.** Protocol success is not physical effect, and a candidate is not a cause.

Quick start: `docker compose -f deployments/docker-compose.yml up -d --build`, then open <http://127.0.0.1:3000/workbench/>. To try the analysis core on its own, run the Python command in [方式二](#方式二只运行-python-分析核心).

## License

[MIT](LICENSE)
