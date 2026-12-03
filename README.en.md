<div align="center">

<p>
<a href="README.md"><img alt="简体中文" src="https://img.shields.io/badge/%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-5A626C?style=for-the-badge"></a>
<a href="README.en.md"><img alt="English" src="https://img.shields.io/badge/English-FF5A1F?style=for-the-badge"></a>
</p>

<img src="docs/images/readme/logo.svg" alt="" width="72" height="72">

# CPAGx-Go

**An evidence-first workbench for industrial network and process data**

It puts every PLC write seen in network traffic and every change in the process historian on one timeline,<br>
and every result can be traced back to a pcap frame number or a CSV record.

[![M1 synthetic contracts and builds](https://github.com/TonyP4N/cpagx-go/actions/workflows/m1-core.yml/badge.svg)](https://github.com/TonyP4N/cpagx-go/actions/workflows/m1-core.yml)
[![CI](https://github.com/TonyP4N/cpagx-go/actions/workflows/ci.yml/badge.svg)](https://github.com/TonyP4N/cpagx-go/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
<br>
![Go](https://img.shields.io/badge/Go-1.25-00ADD8?logo=go&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Next.js](https://img.shields.io/badge/Next.js-16-000000?logo=nextdotjs&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?logo=postgresql&logoColor=white)
![k3s](https://img.shields.io/badge/k3s-GitOps-FFC61C?logo=k3s&logoColor=black)

[Features](#features) · [Architecture](#architecture) · [Quick start](#quick-start) · [Real data](#running-on-real-swat-data) · [Deployment](#deployment) · [Repository layout](#repository-layout)

</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme/analysis-dark.png">
  <img alt="Analysis view: the review leads panel and the dual-source timeline" src="docs/images/readme/analysis-light.png">
</picture>

<p align="center"><sub>Analysis view (分析结果). The review leads panel (复核线索) lists writes whose expected change never appeared and process changes with no matching write. Below it is the network/process timeline. Screenshot uses UI fixture data.</sub></p>

---

## Why

Industrial security analysis usually has two kinds of data. **Network captures** mirrored from a switch show who wrote what to which PLC. **Process historian data** from SCADA shows what the sensors and valves actually did. The two have different clocks and different sampling rates, and neither one alone can answer "after this write, did the process change the way it should have?"

CPAGx-Go aligns both sources to one time base. It pairs **write operations** with **process changes** through explicitly configured tag mappings, and it keeps the supporting evidence, counterevidence and reasons for uncertainty with every candidate link. It deliberately does **not** decide whether something was an attack or what caused it: a successful protocol reply is not proof of a physical effect, and a candidate link is not a cause. These limits are written into the [data contracts](schemas/), the `limitations` field of every analysis result and the UI text (see [ADR 0001](docs/adr/0001-evidence-first-m1.md)).

## Features

| | Feature | What it does |
|---|---|---|
| 🔌 | **Real EtherNet/IP decoding** | Decodes Logix-style ENIP (0x6f and 0x70 connected messaging), symbolic Read_Tag / Write_Tag including members and array elements (for example `HMI_FIT101.Sim_PV`), typed values (BOOL, INT, DINT, REAL and more) and Unconnected_Send. Handles 802.1Q VLAN mirror copies, TCP reassembly and request/response pairing by sequence count. |
| ⏱️ | **Dual-source time alignment** | Each source declares its clock basis and offset, and times are kept as intervals. When two intervals can't be ordered, the result says `temporal_order_or_window_uncertain` instead of guessing. |
| 🔗 | **Candidate links with explicit states** | Each candidate is `supported_candidate`, `counterevidence_present`, `ambiguous` or `unknown`. Each write is marked `expected_change_observed` or `no_expected_change_observed`. The UI draws supported links as solid lines, counterevidence as dashed, ambiguous as double and unknown as dotted. |
| 🧭 | **Review leads** | Picks out, across all records, the two kinds worth checking first: a write after which the process was fully sampled but the expected value never appeared, and a process change that no mapped write pairs with. One click opens the raw evidence. |
| 🧾 | **Traceable evidence** | Every event carries the source file's SHA-256 plus a frame number, or a CSV logical record number plus column name. A run manifest records checksums for every artifact and fingerprints for inputs and configuration. Run directories can't be overwritten. |
| ⏪ | **Arrival-order replay** | Replays results snapshot by snapshot in the order records arrived, so later records never influence an earlier decision. The revision history is immutable, and you can jump to any revision to see what was known then. |
| 📏 | **Independent evaluation** | Computes TP / FP / FN, precision, recall and false alarms per normal hour against independent labels kept apart from the analysis input, and shows the denominators, the data split and the exclusion reasons. |
| 🛡️ | **Admin console** | Admin only: system health (queue, worker heartbeats, storage), users (role, disable, password reset, sign out sessions), dataset access and the audit log. Every change commits in the same transaction as its audit record. |
| 🏭 | **Verified job execution** | A resident worker leases jobs and runs the analysis in a sandboxed subprocess with no network. The Go API checks the execution record and every artifact checksum before it publishes a result. Jobs run at least once, and publishing is idempotent. |

## Architecture

```mermaid
flowchart LR
    U(["🧑‍💻 Browser<br/>/workbench/"]) -->|"HTTP<br/>(HTTPS via your own<br/>TLS proxy)"| R["relay · nginx"]
    R --> A["Go API · cpagx-v3<br/>sessions · access · audit · job state"]
    A <--> P[("PostgreSQL<br/>datasets · runs · grants · audit")]
    A <-->|Unix socket| V["source-verifier<br/>source checks · no network"]
    W["Resident worker<br/>resident_service.py"] -->|"lease · heartbeat · commit<br/>(private authenticated relay)"| A
    W -->|starts| C["Python analysis core<br/>cpag_core · sandboxed · no network"]
    C -->|attempt artifacts + manifest| S[("Shared storage<br/>immutable run directories")]
    A -->|"verify execution record<br/>and SHA-256 → publish"| S

    classDef go fill:#00ADD8,stroke:#007d9c,color:#fff
    classDef py fill:#3776AB,stroke:#25507a,color:#fff
    classDef store fill:#4169E1,stroke:#2a4aa8,color:#fff
    class A go
    class W,C,V py
    class P,S store
```

- **Go** (`internal/catalog`, `internal/jobapi`, `internal/jobs`) owns the API, access control, job state and publishing. It is the only component that holds the business database credentials.
- **Python** (`services/analysis/src/cpag_core`) is the analysis core. It uses only the standard library and can run on its own, without a database or any web service.
- **TypeScript** (`webui/`, a static Next.js export) only presents what the services return. It draws no conclusions of its own.
- The 38 versioned JSON Schemas in `schemas/` are validated independently by both Go and Python.

The Compose relay serves plain HTTP on `127.0.0.1`. For HTTPS, put your own TLS-terminating proxy in front of it and set `CPAG_EXTERNAL_ORIGIN`.

### Job lifecycle

```mermaid
stateDiagram-v2
    direction LR
    [*] --> queued: preflight passed, submitted
    queued --> running: worker takes a lease
    state running {
        direction LR
        claimed --> compute_registered: compute registered
        compute_registered --> awaiting_publication: subprocess exited
        awaiting_publication --> source_verification: check execution record and artifacts
    }
    running --> succeeded: checks pass, published
    running --> failed
    queued --> cancelled: cancel (not started)
    running --> cancelling: cancel
    cancelling --> cancelled: execution confirmed stopped
    failed --> queued: retry (next attempt on claim)
    succeeded --> [*]
```

### Analysis pipeline

```mermaid
flowchart TB
    subgraph NET["Network capture · pcap / pcapng"]
        N1["Ethernet · 802.1Q VLAN"] --> N2["TCP reassembly<br/>mirror copies collapsed"] --> N3["ENIP / CIP decoding<br/>strict synthetic decoder → Logix decoder"]
        N3 --> N4["Write operations<br/>tag_path = value · request ↔ reply"]
    end
    subgraph PROC["Process historian · CSV"]
        P1["Explicit column config · time zone evidence"] --> P2["Samples<br/>no interpolation · no zero-fill"] --> P3["Process changes"]
    end
    CFG[/"Analysis profile<br/>clock offsets · tag mappings · windows"/] --> J
    N4 --> J{"Candidate links<br/>window + mapping + expected value"}
    P3 --> J
    J --> O1["Candidate state<br/>supported / counterevidence / ambiguous / unknown"]
    J --> O2["Write assessment<br/>expected change seen / not seen"]
    J --> O3["Unlinked process changes"]
    O2 --> L["🧭 Review leads"]
    O3 --> L
```

## The workbench

The UI is in Chinese with small English monospace labels. It follows an ISA-101 style grey palette where colour only signals state, with safety orange as the accent. It has dark and light themes, a ⌘K command palette and a narrow-screen layout. The screenshots below follow your GitHub theme.

<table>
<tr>
<td width="50%">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme/intake-dark.png">
  <img alt="Data and configuration: source slots, intake preflight and submit interlock" src="docs/images/readme/intake-light.png">
</picture>
<p align="center"><b>Data and configuration</b> (数据与配置)<br><sub>Fixed source slots (size, SHA-256, frame and row counts), config version diff, intake preflight and a submit interlock.</sub></p>
</td>
<td width="50%">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme/tasks-dark.png">
  <img alt="Task centre: six-stage pipeline and pre-publication checks" src="docs/images/readme/tasks-light.png">
</picture>
<p align="center"><b>Task centre</b> (任务中心)<br><sub>Six stages (queue, claim, compute, exit, verify, publish), attempt slots, the pre-publication checklist and hold-to-cancel.</sub></p>
</td>
</tr>
<tr>
<td width="50%">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme/replay-dark.png">
  <img alt="Arrival-order replay: snapshot scrubber and immutable revisions" src="docs/images/readme/replay-light.png">
</picture>
<p align="center"><b>Arrival-order replay</b> (顺序回放)<br><sub>A snapshot scrubber in arrival order, revision markers, the immutable revision history and a timeline for each snapshot.</sub></p>
</td>
<td width="50%">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme/admin-dark.png">
  <img alt="Admin console: health, worker heartbeats and storage" src="docs/images/readme/admin-light.png">
</picture>
<p align="center"><b>Admin console</b> (系统管理)<br><sub>Alerts, queue and wait time, worker heartbeats and free storage, plus tabs for users, access and audit.</sub></p>
</td>
</tr>
</table>

<sub>Screenshots use UI fixture data. Some were taken before the nav item 用户与授权 (users and access) was renamed to 系统管理 (admin console).</sub>

## Quick start

### Option 1: run the full workbench with Docker Compose

You need Docker Compose v2.20 or later (Linux containers). From the repository root:

```sh
docker compose -f deployments/docker-compose.yml up -d --build
docker compose -f deployments/docker-compose.yml ps -a
curl -fsS http://127.0.0.1:3000/health/ready
```

Read the first admin login:

```sh
docker compose -f deployments/docker-compose.yml exec api python3 -c \
  'import json; c=json.load(open("/etc/cpag/app.json")); print(c["bootstrap_admin_username"]); print(c["bootstrap_admin_password"])'
```

Then open <http://127.0.0.1:3000/workbench/>. Use the same `127.0.0.1` address and port in the browser so the origin check passes. Set `CPAG_HTTP_PORT` to change the port, and `CPAG_EXTERNAL_ORIGIN` if you serve it through an HTTPS reverse proxy. If you are upgrading from the old Compose setup, read the [upgrade and rollback guide](docs/deployment/compose-upgrade.md) first (in Chinese).

The Compose stack runs `bootstrap` (generates private config and credentials), `postgres`, `migrate`, `source-verifier`, `api`, `private-relay`, `resident-worker` and `relay`. Containers run with read-only root filesystems and drop all capabilities by default.

### Option 2: run only the Python analysis core

No database, web service or third-party packages are needed, only Python 3.11+. This runs a dual-source analysis on the bundled cross-file synthetic example:

```sh
PYTHONPATH=services/analysis/src python3 -m cpag_core.dual_source analyze \
  --network examples/round17-cross-file/capture-1.pcap \
  --network examples/round17-cross-file/capture-2.pcap \
  --process examples/round17-cross-file/process.csv \
  --profile examples/round17-cross-file/profile.json \
  --output /tmp/cpag-r17-example
```

The output directory must not exist yet. You should get 1 write operation, 1 process change and 1 candidate link, plus limitations such as `no_attack_or_causality_decision`. More examples are in [`examples/`](examples/), and the core's inputs and outputs are described in the [analysis core README](services/analysis/README.md).

### Local development and tests

```sh
# Python analysis core and contracts (Python 3.11+)
python3 -m venv .venv && . .venv/bin/activate
pip install -r services/analysis/requirements-test.txt
PYTHONPATH=services/analysis/src python3 -m unittest discover -s tests/core -v
PYTHONPATH=services/analysis/src python3 -m unittest discover -s tests/packets -v
PYTHONPATH=services/analysis/src python3 -m unittest discover -s tests/dual_source -v

# Go API and job layer
go test ./internal/...

# Web workbench (screen preview only, see below)
cd webui && npm ci && npm run dev
```

`npm run dev` only previews the screens. It cannot sign in, because the dev server does not forward the workbench API (`/api/v3`). For a working workbench, use Option 1. The dev server also wants port 3000, so if the Compose stack is running it moves to the next free port.

CI ([`m1-core.yml`](.github/workflows/m1-core.yml)) also runs PostgreSQL integration, worker isolation, backup and restore, replay, evaluation and offline browser fixture jobs.

## Running on real SWaT data

The project has been checked against the iTrust SWaT A6 dataset (December 2019). Under the iTrust licence, **this repository contains no SWaT data**. Request it from iTrust and keep it local.

```sh
# 1. Stream the full capture (about 22M frames) and keep only the TCP connections that
#    carry the tags mapped in the profile. Constant memory, frames copied byte for byte,
#    plus a provenance manifest.
PYTHONPATH=services/analysis/src python3 -m cpag_core.capture_filter Dec2019_00010_20191206123000 \
  --profile profiles/swat-a6-attack2.example.json \
  --output attack2.pcap --manifest attack2.manifest.json

# 2. Convert the historian workbook to a process CSV with a UTC time column (needs openpyxl)
python3 scripts/swat/historian_to_csv.py Dec2019.xlsx --output historian.csv \
  --columns FIT101.Pv,MV101.Status --utc-offset 8

# 3. Create a dataset in the workbench, upload both files and the profile, run preflight and submit
```

Results on the attack 2 capture (recorded in PR #62):

- **Filter:** 22,035,359 frames reduced to 460 frames on 10 connections in 61 seconds.
- **Decoder:** exactly the 10 Write_Tag commands from `192.168.1.201` to PLC1, every request paired with its reply, all with status 0.
- **Dual-source analysis:** both `HMI_FIT101.Sim_PV = 2.5` writes come out `expected_change_observed`. The historian samples at 1 Hz, so the order of write and change can't be settled, and the matching candidates correctly stay `unknown`.

The full profile is in [`profiles/swat-a6-attack2.example.json`](profiles/swat-a6-attack2.example.json).

## Deployment

| Environment | How | Entry point |
|---|---|---|
| Single host / trial | Docker Compose. Images build from [`deployments/v3/Dockerfile`](deployments/v3/Dockerfile) (Go 1.26, Node 22, Python). | [`deployments/docker-compose.yml`](deployments/docker-compose.yml) |
| EU production | k3s, with image digests pinned in GitOps manifests | Private GitOps repository |
| Resident worker images | Run [`resident-native.yml`](.github/workflows/resident-native.yml) manually on `main` to build and accept them | [`deployments/resident/`](deployments/resident/) |

Database migrations live in [`internal/jobs/migrations/`](internal/jobs/migrations/). The `migrate` service applies them before the API starts.

## Repository layout

```text
webui/                     Next.js workbench (src/components/r20 is the current UI)
internal/
  catalog/                 datasets, runs, access, audit and health APIs
  jobapi/                  analysis versions, artifact verification, replay and shared queries
  jobs/                    job state machine, resident execution, migrations, integration tests, cpagx-v3 entry point
  contracts/               JSON Schema validation on the Go side
services/
  analysis/src/cpag_core/  Python analysis core: parsers, dual-source rules, replay, evaluation, review leads
  worker/cpag_worker/      resident worker, sandbox and isolated executors
schemas/                   versioned data contracts (JSON Schema)
profiles/                  parsing and analysis profiles (synthetic, SWaT A6)
examples/  fixtures/  tests/   example data, fixtures and tests
deployments/               Compose, v3 images, resident deployment and k3s helpers
scripts/                   validation, backup, release and SWaT conversion scripts
docs/                      architecture decisions, deployment notes and development records (docs/refactor)
```

`cmd/cpagx`, `api/`, `services/python-cpag-generator` and the `/workspace` page are from earlier versions and are kept for reference. The current service entry point is `internal/jobs/integration/cmd/cpagx-v3`.

## Known limits

- Only a bounded subset of ENIP/CIP is decoded. An unrecognised record marks only the operations sent to the same PLC as unknown, and the quality record says why.
- Clock offsets are declared in the profile. They are not estimated automatically.
- A successful protocol reply only means the service call succeeded. "Expected change not seen" only means the expected value didn't appear in the samples that were covered. Neither proves a physical effect, a cause or an attack.
- Synthetic examples only test the software's behaviour. They say nothing about accuracy in a real plant.

## Development records

The plans, acceptance notes and operations records for each development round are in [`docs/refactor/`](docs/refactor/) (mostly in Chinese). The internal worker API is described in [`docs/m4-worker-api.md`](docs/m4-worker-api.md).

## License

[MIT](LICENSE)
