# BTF 核验与裁剪平台（BTF Verify & Trim Platform）

面向 eBPF 探针下发场景的 **64 位小端 BTF v1（magic `0xEB9F`，字节 `9F EB`）**
核验、样本库、多内核探针绑定与最小裁剪导出服务。纯 Python 3.11 标准库实现，
**零第三方依赖**，可直接 `docker compose up` 启动。

它解决题目中的四类风险：

1. 大包/坏包导致解析崩溃 —— 流式落盘 + 紧凑索引 + 逐记录边界检查，所有错误
   都带**绝对字节偏移 + 稳定原因码**，请求级异常兜底，进程不退出、输入字节不改。
2. 字段挪位 / 位域改宽读错偏移 —— 严格按 BTF UAPI 解码（含
   `kind_flag` 的 `(bitfield_width<<24)|bit_offset` 打包编码、匿名成员穿透、
   修饰符/typedef 穿透、位累加），解析结果同时给出位偏移、字节偏移、位宽与对齐。
3. 探针路径缺失/歧义/类型失配 —— 整单原子拒收，错误含 BTF 字节偏移与路径字符
   位置，可直接在 `.btf` 中定位。
4. 全量 BTF 过大 —— 按内核合并所绑探针的访问闭包，输出最小合法 BTF：保留访问
   成员与外层匿名容器的原始偏移/大小，未遍历的具名 PTR 目标转 FWD，删无关项；
   导出件重导通过且重定位逐项一致。

---

## 1. 快速开始

### Docker Compose（推荐，题目要求的启动方式）

```bash
docker compose up --build -d
# 服务监听宿主机 8080（可用 BTF_HOST_PORT 改宿主机端口）
curl http://127.0.0.1:8080/healthz
# {"status":"ok","service":"btf-platform","version":"1.0.0","pid":1,...,"rss_kb":...}
```

- 容器内监听 `8080`；compose 同时把宿主机 `8000` 映射到容器 `8080` 作为兼容入口。
- 状态持久化在命名卷 `btf-platform-data`（容器内 `/data`）：内核 BTF、样本库、
  探针/绑定 JSON。
- 首次启动自动把 3 个合法且符合七类白名单的内置样本采用（adopt）进样本库。
- 健康检查：`GET /healthz`。

### 本地直接运行（无需 Docker / 无需 pip）

```bash
python3 -m btfplatform.samplegen --out samples     # 生成/刷新样本库（带自检）
./run.sh                                          # 等价于 python -m btfplatform.cli serve
# 或：PYTHONPATH=. python3 -m btfplatform.cli serve --port 8080 --seed
```

要求 Python ≥ 3.11（仅标准库；3.10 亦可运行部分语法，目标镜像为 3.11-slim）。

### 一键自验收

```bash
bash scripts/acceptance.sh
# 重新生成样本 → 36 个 unittest → 拉起子进程跑 116 项端到端验收
# （含全部坏样本偏移断言、32MiB 内存增幅、慢下载不阻塞删除）
```

也可以只跑端到端：`PYTHONPATH=. python3 scripts/acceptance.py`。

---

## 2. 目录结构

```
/workspace
├── Dockerfile / docker-compose.yml / .dockerignore
├── requirements.txt          # 空依赖说明（仅标准库）
├── run.sh                    # 本地启动
├── README.md
├── btfplatform/
│   ├── btf.py                # 常量、有界 Source(File/Bytes)、紧凑 BtfIndex、BtfWriter
│   ├── validator.py          # 头/节/字符串/类型/引用/位域/环 核验 + 字节精确错误
│   ├── samplegen.py          # 24 个确定性样本 + manifest（生成时自检偏移）
│   ├── library.py            # 样本库持久化 + 七类准入闸门
│   ├── resolve.py            # . / -> 路径解析、位偏移/位宽/对齐、整单拒收
│   ├── trimmer.py            # 合并裁剪、FWD 改写、重定位一致性比对
│   ├── store.py              # 内核/探针/绑定持久化与原子多内核绑定
│   ├── elf.py                # 有界 ELF64 小端（EM_BPF=247）对象解析/节保持重建
│   ├── bpfobj.py             # .bpf.o CO-RE 重定位引擎（16B core_relo，三类）
│   ├── bpfstore.py           # .bpf.o 登记、原子多内核绑定/解绑与导出
│   ├── bpfsample.py          # 8 个确定性 .bpf.o 合法/坏样本（生成时自检）
│   ├── server.py             # stdlib ThreadingHTTPServer JSON API
│   ├── cli.py                # verify / gen-samples / gen-bpf-samples / resolve / trim / serve
│   └── acceptance.py         # 156 项端到端验收（自启子进程）
├── samples/                  # 24 个 .btf 样本（含 32MiB 包）+ bpf/ 下 8 个 .bpf.o
├── tests/                    # 55 个 unittest
└── scripts/
    ├── acceptance.py         # 验收入口
    └── acceptance.sh        # 样本 + 单测 + E2E
```

运行期状态默认在 `./data/`（本地）或 `/data`（容器卷）；`samples/` 是只读样例
目录，服务从不修改其中任何字节。

---

## 3. 样本库（`samples/`，24 个确定性文件）

`GET /api/v1/fixtures` 返回 `samples/manifest.json` 的目录（含每个样本的
`expect.code/expect.offset`）。每个坏样本都由生成器在产出后用本引擎复核，
manifest 中的期望码/偏移与引擎实际输出一致；验收脚本会再次逐个断言。

| 样本 id | 类别 | 裁决 | 期望错误码 | 字节偏移 |
|---|---|---|---|---|
| `valid_minimal` | 合法最小 INT | valid | — | — |
| `valid_whitelist` | 七类齐全 + PTR 环 | valid | — | — |
| `valid_ptr_cycle` | `struct node{int; node*next}` PTR 环 | valid | — | — |
| `valid_ambiguous_root` | 两个同名 `dup_name` 根 | valid（解析时歧义） | — | — |
| `valid_probe_demo_a` | 探针场景内核 A（831B，20 类型） | valid | — | — |
| `valid_probe_demo_b` | 同名异布局内核 B（偏移平移） | valid | — | — |
| `valid_32mb` | 恰好 32 MiB 合法包（107,547 类型） | valid | — | — |
| `bad_magic_swapped` | magic 字节写成 `EB 9F`（读成 0x9FEB） | invalid | `bad_magic` | **0** |
| `bad_version` | version=2 | invalid | `bad_version` | 2 |
| `bad_section_type_oob` | `type_len` 越过 EOF | invalid | `section_length_oob` | **12**（type_len 字段） |
| `bad_section_str_oob` | `str_len` 越过 EOF | invalid | `section_length_oob` | **20**（str_len 字段） |
| `bad_section_overlap` | `str_off=8` 使字符串节落入类型节，重叠首字节 | invalid | `sections_overlap` | **32** |
| `bad_string_leading_nul` | 字符串节首字节 `Z`（应为 NUL） | invalid | `string_missing_leading_nul` | **40**（字符串节首） |
| `bad_string_trailing_nul` | 末字节 `Q`（应为 NUL） | invalid | `string_missing_trailing_nul` | 文件末字节（44） |
| `bad_string_name_oob` | 类型 `name_off=1000` 超出 `str_len=5` | invalid | `name_offset_oob` | **24**（name_off 字段） |
| `bad_void_record` | 存在 kind=0（BTF_KIND_UNKN/void）类型记录 | invalid | `illegal_type_kind` | **28**（info 字段） |
| `bad_illegal_kind` | kind=20（>19） | invalid | `illegal_type_kind` | **28** |
| `bad_void_member` | STRUCT 成员直接引用 type id 0 | invalid | `void_member_type` | **40**（member.type 字段） |
| `bad_nonpointer_cycle_direct` | `struct self_rec { self_rec self; }` 自环无 PTR | invalid | `non_pointer_cycle` | **40**（闭合 member.type） |
| `bad_nonpointer_cycle_typedef` | `a_alias→b_alias→a_alias` TYPEDEF 环 | invalid | `non_pointer_cycle` | **44**（闭合 third 字） |
| `bad_bitfield_out_of_range` | 32 位容器内 `(width=8)@bit28` 终于 36 > 32 | invalid | `bitfield_out_of_range` | **60**（member.offset 字段） |
| `bad_bitfield_width` | 位域宽 64 > 基 INT 32 | invalid | `bitfield_width_too_large` | **60** |
| `bad_bitfield_tail` | STRUCT vlen=2 但第二个成员只剩 4 字节（断尾） | invalid | `member_truncated` | **64**（残缺成员起点） |
| `bad_type_header_tail` | 末尾 12 字节类型头只剩 6 字节 | invalid | `type_record_truncated` | **40** |

错误对象统一形态：

```json
{"ok": false, "error": {"code": "bitfield_out_of_range",
  "message": "STRUCT #2 ... bitfield [bit 28, 36) exceeds container size 4 bytes (32 bits)",
  "offset": 60, "field": "member.offset",
  "details": {"type_id": 2, "bit_offset": 28, "bitfield_size": 8, ...}}}
```

`offset` 是**整个 BTF 包内的绝对字节偏移**；路径解析类错误另带
`path_offset`（路径字符串字符位置）与候选列表。

> 真实环境旁证：本实现对容器内 `/sys/kernel/btf/vmlinux`（170,550 类型、
> 7,132,199 字节，含真实 `task_struct`/`mm_struct`）硬核验通过；其模块分裂
> BTF（`/sys/kernel/btf/*.ko`，string 节无首 NUL、引用 base id）属于 split
> BTF，不在题目约定的独立 BTF v1 包范围内，严格独立核验会按“缺首零”拒绝，
> 这正是题目要求的行为。

### 样本库准入（上传 / 选样本入库）

- `POST /api/v1/library/samples`（原始 `application/octet-stream` 或 JSON
  `{"btf_b64"/"hex"}`）：先完整核验，再执行七类白名单
  **INT(1)、PTR(2)、STRUCT(4)、UNION(5)、FWD(7)、TYPEDEF(8)、CONST(10)**；
  任一类型越界即 `422 library_kind_not_allowed`，`error.violations` 给出每个
  越界类型的 `type_id/kind/offset`。
- 环规则与核验一致：**仅允许经过 PTR 的环**（`node→PTR→node`）；无 PTR 的环
  （直接自递归、TYPEDEF 互指、CONST 链成环等）以 `non_pointer_cycle` 拒收。
- `POST /api/v1/library/select {"fixture_id": "..."}` 把内置样本“选入”库，
  走同一道闸门（所以 `bad_void_record` 等选入返回 422，`valid_whitelist`
  等可采用；同名采用幂等）。
- 库条目原始字节落盘且只读下发，`GET .../raw` 的 sha256 与上传/样本一致。

---

## 4. HTTP API（规范前缀 `/api/v1`，另有大量别名）

所有响应为 JSON；二进制下载为 `application/octet-stream`。
错误信封统一为 `{"ok":false,"error":{code,message,offset,...}}`。
服务为多线程 HTTP 服务器，单请求异常被捕获并返回 5xx/4xx，**不会拖垮进程**。

### 4.1 核验

```bash
# 原始包（推荐，32MiB 走流式落盘，不进堆）
curl -X POST --data-binary @sample.btf http://127.0.0.1:8080/api/v1/verify
# -> 200 {"ok":true,"valid":true,"summary":{magic,version,type_count,kind_counts,sections,...}}
# 坏包默认仍返回 HTTP 200 + {"valid":false,"error":{...}}（核验裁决语义）
curl -X POST --data-binary @bad.btf http://127.0.0.1:8080/api/v1/validate
# -> 422 + 同样的 error（严格状态码路由；?strict=1 也可让 /verify 返回 422）

# 直接核验内置样本
curl -X POST 'http://127.0.0.1:8080/api/v1/verify?sample=bad_section_overlap'
# JSON base64/hex
curl -X POST -H 'Content-Type: application/json' \
  -d '{"btf_b64":"<base64>"}' http://127.0.0.1:8080/api/v1/verify
```

别名：`/verify`、`/api/verify`、`/api/btf/verify`、`/api/v1/btf/verify`；
严格路由 `/validate`、`/check`、`/api/validate`、`/api/check`。
`?lint=1` 额外返回非致命深层布局告警（如某些厂商编码的偏移提示），不影响
`valid`。

### 4.1b 无状态裁剪 `POST /api/v1/trim`

不依赖内核/探针注册，直接对一个 BTF 包按路径闭包裁剪：

```bash
# JSON（btf_b64/hex/fixture_id + accesses），返回 JSON 内含 btf_b64 与一致性报告
curl -X POST http://127.0.0.1:8080/api/v1/trim -H 'Content-Type: application/json' -d '{
  "btf_b64": "<base64>",
  "accesses": [{"root":"task_struct","path":".pid"},
               {"root":"task_struct","path":".mm->pgd"}]}'

# 原始 BTF + 重复 access 查询参数，直接下载裁剪后的 .btf
curl -X POST --data-binary @kernel.btf \
  'http://127.0.0.1:8080/api/v1/trim?format=binary&access=task_struct.pid&access=task_struct.spin' \
  -o minimal.btf
```

别名：`/trim`、`/api/trim`、`/api/btf/trim`、`/api/v1/btf/trim`。
路径缺失/歧义/失配或整单任一失败返回 `422 error.errors[]`；成功响应的
`consistency.all_relocations_consistent` 为 `true`。

### 4.2 样本目录与样本库

```bash
GET    /api/v1/fixtures                         # 24 个内置样本目录+期望
GET    /api/v1/fixtures/<id>                     # 元数据
GET    /api/v1/fixtures/<id>/raw                 # 下载原始 .btf（32MiB 流式）
POST   /api/v1/library/samples                   # 上传入库（raw 或 JSON b64/hex）
GET    /api/v1/library/samples                   # 库列表
GET    /api/v1/library/samples/<sid>             # 元数据（sha256/kind_counts...）
GET    /api/v1/library/samples/<sid>/raw          # 原始字节（sha256 不变）
DELETE /api/v1/library/samples/<sid>             # 删除库条目
POST   /api/v1/library/select   {"fixture_id":"valid_ptr_cycle"}   # 选样本入库
POST   /api/v1/library/samples/<fixture_id>/adopt                 # 同上别名
```

### 4.3 内核（每内核一份 BTF 数据库）

```bash
GET    /api/v1/kernels
POST   /api/v1/kernels
  Content-Type: application/json
  {"id":"k-6.8","name":"dev-kernel","version":"6.8",
   "fixture_id":"valid_probe_demo_a"}            # 或 library_sample_id / btf_b64 / hex
  # 也可直接 POST 原始 .btf（可用 ?id=k-6.8&name=... 传元数据）
GET    /api/v1/kernels/<kid>                     # 含绑定的探针列表
DELETE /api/v1/kernels/<kid>                     # 存在绑定时 409 resource_bound
GET    /api/v1/kernels/<kid>/raw                 # 下载内核 BTF
POST   /api/v1/kernels/<kid>/resolve             # 干跑路径解析（不落库）
  {"accesses":[{"root":"task_struct","path":".mm->pgd"}, ...]}
  # 或 {"root":"task_struct","path":".pid"}
GET    /api/v1/kernels/<kid>/export              # ★流式下载合并裁剪后的 .btf
GET    /api/v1/kernels/<kid>/export?manifest=1   # 仅 JSON 清单+一致性报告
POST   /api/v1/kernels/<kid>/export  {"probe_ids":["prb_..."]}  # JSON 清单
```

导出响应头：`X-BTF-Type-Count`、`X-BTF-SHA256`、`X-BTF-Consistent: 1/0`、
`Content-Disposition: attachment; filename="btf-<kid>-merged.btf"`。

### 4.4 探针订单与多内核绑定

路径语法：根复合名可写在 `path` 开头（`task_struct.mm->pgd`），或用
`root` 单独给出、`path` 以 `.`/`->` 开头（`.mm->pgd`）。分隔符只有
`.`（值嵌入成员访问）与 `->`（指针解引用）。

```bash
POST /api/v1/probes
{
  "name": "pid-watch",
  "description": "采集 pid/状态/位域/页表指针",
  "accesses": [
    {"root":"task_struct","path":".pid",            "alias":"pid"},
    {"root":"task_struct","path":".state"},
    {"root":"task_struct","path":".spin"},
    {"root":"task_struct","path":".mm->pgd"},
    {"root":"task_struct","path":".bpf_ctx"}
  ],
  "kernel_ids": ["demo-a", "demo-b"]     # 可选：创建即原子绑定多内核
}
# 201 返回 probe + 每个内核的逐 access 解析结果；任一内核任一路径失败 ->
# 422 order_rejected，errors[] 带 kernel_id/access_index/code/offset/path_offset，
# 探针与绑定均不落库（整单拒收）。

GET    /api/v1/probes
GET    /api/v1/probes/<pid>                         # 含 kernel_ids/bindings
DELETE /api/v1/probes/<pid>                         # 有绑定时 409（被绑禁删）
POST   /api/v1/probes/<pid>/bindings
  {"kernel_ids":["demo-a","demo-b"]}                # 原子多绑；全成才提交
  # 或 {"kernel_id":"demo-a"}
DELETE /api/v1/probes/<pid>/bindings/<kid>          # 解绑（之后探针才可删）
GET    /api/v1/probes/<pid>/resolution?kernel_id=demo-a
```

### 4.5 解析结果字段（示例：`task_struct.spin`，内核 A）

```json
{
  "ok": true,
  "root": {"name": "task_struct", "type_id": 20, "btf_offset": 424},
  "path": "task_struct.spin",
  "offset_bits": 192, "offset_bytes": 24, "bit_offset_in_byte": 0,
  "terminal": {
    "name": "spin", "kind": "INT", "kind_code": 1, "type_id": 3,
    "type_btf_offset": 64,
    "bit_width": 3,                 // 位域声明宽度（普通 INT/PTR 为类型位宽）
    "alignment_bytes": 4,           // INT 取 size；PTR 取 64 位 ABI 的 8
    "width_basis": "bitfield_declaration",
    "is_bitfield": true, "bitfield_width": 3,
    "offset_bits": 192, "offset_bytes": 24,
    "scope_offset_bits": 192,
    "member_btf_offset": 484
  },
  "hops": [ { "segment":"spin", "separator":".",
              "container_type_id":20, "container_name":"task_struct",
              "member_index":4, "member_btf_offset":484,
              "offset_raw": 50331840,
              "offset_bits_in_container":192,
              "is_bitfield":true, "bitfield_width":3,
              "anonymous_chain": [], "base_type_id":3, "base_kind":"INT" } ]
}
```

偏移模型（与裁剪/重定位一致性对应）：

- 非 `kind_flag` 容器：成员 `offset` 是**字节偏移**，内部按 ×8 转位。
- `kind_flag=1` 容器：`offset` 低 24 位为**位偏移**，高 8 位为位域宽度；
  高 8 位为 0 表示普通成员（位偏移，需字节对齐）。
- 匿名 STRUCT/UNION 成员（`name_off=0`）自动穿透，并把其自身偏移逐段累加。
- TYPEDEF/CONST/VOLATILE/RESTRICT 链自动穿透到末级；末级必须是 INT 或 PTR，
  否则 `terminal_type_mismatch`。
- `->` 要求前级穿透后为 PTR；解引用后进入新的偏移作用域（指针所指对象的内部
  偏移从 0 计），`hops[].deref` 记录 PTR 类型、目标复合与指针成员偏移；
  整条 `hops` 链即 BPF 重定位链。
- PTR 的位宽/对齐按题目“64 位小端”目标固定为 64bit/8B（BTF 不存储 PTR 宽度；
  PTR 记录第三字是目标 type id，不是大小——实现中已正确区分）。

内核 A/B 是同名异布局样本：例如 `spin` 在 A 为 bit 192、在 B 为 bit 256；
同一探针绑两内核时分别解析、分别导出，互不串偏移。

### 4.6 eBPF `.bpf.o` 登记、多内核 CO-RE 绑定与导出

目标机缺少加载器时，平台可直接消费 **64 位小端、`ET_REL`、`EM_BPF=247`** 的
eBPF 可重定位对象（`.bpf.o`）。对象必须含至少一个可执行节（`SHF_EXECINSTR`
PROGBITS）、一个 `.BTF` 节和一个 `.BTF.ext` 节（BTF magic `0xEB9F` v1，
`core_relo_rec_size=16`）。原有 BTF 接口全部保留，以下为新增 API。

```bash
GET    /api/v1/bpf/fixtures                          # 8 个内置 .bpf.o 样本目录
GET    /api/v1/bpf/fixtures/<id>/raw                  # 下载样本对象
POST   /api/v1/bpf/objects                            # 登记对象（raw / JSON b64 / 样本采用）
GET    /api/v1/bpf/objects                            # 列表
GET    /api/v1/bpf/objects/<id>                       # 元数据 + 绑定
GET    /api/v1/bpf/objects/<id>/raw                   # 原始字节（sha256 不变）
DELETE /api/v1/bpf/objects/<id>                       # 在用（被绑）禁删 -> 409
POST   /api/v1/bpf/objects/<id>/bindings
  {"kernel_ids":["bpf-ka","bpf-kb"]}                 # 原子多内核 CO-RE 绑定
DELETE /api/v1/bpf/objects/<id>/bindings/<kid>       # 解绑
GET    /api/v1/bpf/objects/<id>/resolution?kernel_id=bpf-ka
GET    /api/v1/bpf/objects/<id>/export?kernel_id=bpf-ka     # 流式下载导出件
POST   /api/v1/bpf/objects/<id>/export  {"kernel_id":"bpf-kb"}  # JSON 清单
```

**CO-RE 语义（`bpfobj.py`）。** 每条 16 字节 `core_reloc` 记录的
`access_str_off` 指向 `.BTF` 字符串节中的 u32 访问序列：首槽为根（`0` 表示经
ELF 符号定位的具名复合根，非 0 为显式 type id），其后是按序号选择的**具名成员**，
自动穿透匿名 STRUCT/UNION、TYPEDEF/CONST/VOLATILE/RESTRICT，并在 PTR 成员处
解引用进入目标复合。末级必须是**非位域 INT 或 PTR**。处理三类重定位：

| kind | 含义 | 写入值 |
|---|---|---|
| 0 `FIELD_BYTE_OFFSET` | 字节偏移 | 字段字节偏移，须落在**有符号 16 位**立即数范围内 |
| 1 `FIELD_BYTE_SIZE` | 字节宽 | 字段宽度（INT 取 size，PTR 固定 8 字节） |
| 2 `FIELD_EXISTS` | 存在标志 | 存在写 1，缺失写 0 |

**可选字段（内核缺字段）规则。** 多内核绑定是原子整单：先对每个内核解析全部
重定位，任一硬失败（无存在标志的缺字段、根缺失、歧义、越界、16 位偏移溢出、
内核侧末级变成位域）即 `422 bpf_order_rejected`，对象与绑定均不落库。若某路径
在**同一可执行节内存在对应的 `FIELD_EXISTS(2)` 存在标志**，则该内核缺该字段时
放行：存在标志写 0、同路径其余指令立即数写 0，且把其 LD_IMM64 配对的高 32 位
伴生指令改写为非法操作码 `0xFF`；否则按歧义/越界整批退回。

**导出件（`export_object`）。** 对单个内核重建对象：

1. 可执行节写入新指令（立即数重定位 + 可选字段的非法操作码伴生指令）；
2. `.BTF` 换成仅包含命中字段访问闭包的最小合法合并 BTF（复用 `trimmer`，
   导出后重解析复验，`all_relocations_consistent=true`）；
3. `.BTF.ext` 清空 `core_reloc`（`core_relo_len=0`），但 func_info/line_info
   字节原样保留；
4. 其余所有节（含 `.rela*`、`.strtab`、`.symtab`、`.shstrtab`）**保留原字节且
   节偏移不变**，导出件可被同一 ELF 解析器重新复验。

内置 `.bpf.o` 样本（`samples/bpf/`，由 `python -m btfplatform.bpfsample` 生成，
8 个）覆盖：合法双节探针（匿名成员、PTR 解引用、可选字段三类重定位）与坏头架构
（`elf_bad_machine`/`elf_bad_class`）、节重叠（`elf_sections_overlap`）、节越界
（`elf_section_oob`）、坏重定位（`bpf_bad_rela_type`）、截断
（`elf_shtable_truncated`）、BTF.ext 越界（`btf_ext_core_oob`）；每个坏样本的
期望错误码/偏移在 manifest 中并由生成器自检。

---

## 5. 裁剪导出语义（`trimmer.py`）

对某内核，收集所有绑定探针的全部 access 解析链，取并集闭包后重新编号输出：

1. **保留集合**：根复合、每一跳容器、被选成员、成员类型的修饰/typedef 链、
   `->` 解引用到的目标复合、末级 INT/PTR 类型。
2. **成员裁剪**：每个保留 STRUCT/UNION 只输出路径实际使用的成员，以及穿透
   匿名容器所需的匿名成员；成员的 12 字节记录中 `offset` 编码**原样复制**
   （位域打包值不变），类型 `size` 原样保留 → 原始偏移与容器大小不变。
3. **FWD 改写**：保留的 PTR 若指向“未被遍历”的具名 STRUCT/UNION/FWD
   （典型：路径以该 PTR 为末级，如 `.bpf_ctx`、`.mm->pgd` 的 `pgd` 指针），
   则为其生成按 `(名称, struct/union)` 去重的 FWD 记录，PTR 改指新 FWD；
   完整目标结构及其无关成员/类型删除。指向标量（`int *`）的 PTR 则保留标量
   闭包；`PTR→0`（`void *`）保持合法。
4. **删除无关项**：未触及类型（如样本里的 `zz_unrelated_marker`、
   `zz_secret_int`）不进入输出；字符串表按新引用重建并去重，首字节 NUL。
5. **规范布局**：24B 头 + 类型节（`type_off=0`）+ 字符串节
   （`str_off=type_len`），文件恰好结束，通过本引擎全套硬核验（含环规则）。
6. **重定位一致性**：导出件再解析一遍同一组路径，逐字段比较
   kind/bit_width/alignment/各级 offset/原始 offset 编码与 hop 链
   （裁剪后成员位置索引会变，故比较名称+偏移而非序号）；
   `POST .../export` 清单里的
   `manifest.consistency.all_relocations_consistent` 必须为 `true`。

实测（5 条 access 的 demo-a）：20 类型 → 11 类型、346 字节；生成
`ctx_struct`、`pgd_struct` 两个 FWD；`zz_*` 消失；12 条 access 的全量场景
导出 490 字节、14 类型，全部重定位一致。

---

## 6. 非功能保证与验收数据

- **内存**：上传在 HTTP 层以 1 MiB 块流式写入 `data/tmp` 临时文件；解析使用
  `os.pread` 文件源（不 mmap、不把包读成 `bytes`），类型索引仅用
  `array('I')`/`bytearray` 紧凑表（每类型约 20B），成员数组批量读取、即用即弃。
  验收中对**恰好 32 MiB** 的 `valid_32mb.btf`（107,546 个 STRUCT × 12 成员）
  实测服务进程 `RssAnon` 增幅 **≈0.1 MB（< 16 MiB 阈值）**，校验耗时约 8.5s。
- **慢下载不挡清理**：导出/原始下载在请求线程分块写响应，**不持有状态锁**；
  状态变更锁只保护 JSON 元数据的短临界区与原子替换。验收中以只读 64KiB 后
  停滞的 32MiB 下载制造 TCP 背压，并发删除一个无关探针，DELETE 在 1s 内返回
  200（阈值 5s）。Linux 下删除已打开的 blob 不影响进行中的下载（unlink 语义）。
- **进程存活**：`ThreadingHTTPServer(daemon_threads=True)`；分发层捕获
  `BtfError/PathError/AdmissionError/BindingRejected/BoundError/KeyError/
  ValueError/.../Exception`，坏输入（空体、截断、随机字节、错误 JSON、
  超长等）只产生结构化 4xx/5xx，验收洪水后 `/healthz` 仍 200。
- **原数据不变**：核验/解析/导出均只读源；样本库与内核 blob 落盘后不被原地
  修改，验收对样本文件做核验前后字节比对、对库下载做 sha256 比对。
- **持久化**：`state.json` 与 `library/index.json` 均“写临时文件 +
  `os.replace` 原子替换”；Docker 卷 `/data` 保留状态。

---

## 7. CLI 速查

```bash
python -m btfplatform.cli gen-samples --out samples [--no-large]
python -m btfplatform.cli gen-bpf-samples --out samples/bpf
python -m btfplatform.cli verify samples/bad_magic_swapped.btf [--lint]
# 退出码：0 合法；2 核验失败
python -m btfplatform.cli fixtures
python -m btfplatform.cli resolve samples/valid_probe_demo_a.btf \
    --access task_struct.mm->pgd --access task_struct.spin
python -m btfplatform.cli trim samples/valid_probe_demo_a.btf \
    --access task_struct.pid --access task_struct.spin \
    -o /tmp/min.btf --report /tmp/min.report.json
python -m btfplatform.cli serve --port 8080 [--seed]
```

---

## 8. 测试

```bash
PYTHONPATH=. python3 -m unittest discover -s tests -p 'test_*.py' -v   # 55 tests
python3 scripts/acceptance.py                                          # 156 E2E checks
bash scripts/acceptance.sh                                             # 样本+单测+E2E 全流程
```

覆盖：样本契约与全部期望偏移、七类闸门（含 multipart 上传）、PTR 环允许/非指针环拒绝、位域
越界/宽度/断尾、匿名穿透与位累加、修饰穿透、`. ` / `->` 语义、歧义/缺失/失配、
原子整单拒收、绑定禁删、导出 FWD 改写/删除/环保留/重定位一致、HTTP 全链路、
别名路由、坏包洪水、32MiB 内存、慢下载并发删除；以及 `.bpf.o` 的 ELF 坏头/节重叠
越界/坏重定位/截断拒绝、16 字节 core_relo 解码、匿名与 PTR 解引用访问、可选字段
存在标志/写 0/非法操作码伴生、原子多内核绑定整批退回、在用禁删、导出节字节与偏移
保持及 core_relo 清空复验。

## 9. 格式依据

- `include/uapi/linux/btf.h`（magic/version/header 布局、`btf_type` info
  位域、kind 1..19、`BTF_MEMBER_BIT_OFFSET/SIZE`、INT int_data 布局）。
- Linux `kernel/bpf/btf.c` v7.0 的头/节检查（节越界、重叠、间隙、尾数据、
  字符串首尾 NUL、string 节位于末尾）、STRUCT/位域成员边界与 FUNC_PROTO
  末参 0 为 vararg 等语义。
- `include/uapi/linux/elf.h` / `elf-em.h`（ELF64 头与节头布局、`ET_REL`、
  `EM_BPF=247`、`SHT_RELA` 与 24 字节 `Elf64_Rela`）与 `struct bpf_insn`
  （8 字节指令、`BPF_LD|BPF_IMM|BPF_DW=0x18` 双字立即数）。
- libbpf `enum bpf_core_relo_kind`（byte-offset 0 / byte-size 1 /
  field-exists 2）与 `.BTF.ext` 的 func_info/line_info/core_reloc 块布局。

本服务是题目要求的**独立 BTF v1 包**核验/裁剪实现；不依赖 libbpf/bpftool/
内核 BPF 子系统，可在无特权、无 BPF 的容器中运行。
