<h1 align="center">mtk-sla-bypass</h1>

<p align="center">MTK 下载代理（DA）静态分析与 SLA 认证工具：离线指纹分析、SLA 签名复现、DPC 清锁 payload 生成与仿真自检。纯 Python 标准库，无第三方依赖。未实机验证，详见「边界说明」。</p>

<p align="center">
  <a href="https://github.com/napstablook666/mtk-sla-bypass/releases/latest"><img src="https://img.shields.io/github/v/release/napstablook666/mtk-sla-bypass?style=flat-square" alt="Release"></a>
  <a href="https://github.com/napstablook666/mtk-sla-bypass/actions/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/napstablook666/mtk-sla-bypass/release.yml?branch=main&style=flat-square" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22C55E?style=flat-square" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.8%2B-3776AB?style=flat-square" alt="Python 3.8+">
</p>

## Highlights

- **自适应指纹引擎**：adrp/add 配对、xrefs、64K 页校准三重互证，base 自动锁定 `0x40000000`（DA 头 region 表声明优先，校准来源分级标注）
- **9.83GB OTA 包按需提取**：HTTP Range 只拉尾部 + 中央目录 + 选中成员，4MB 分段读目录，实测 82 秒完成且 sha256 与本地一致
- **离线 SLA 签名复现**：BromSla PKCS#1 type1 / DaSla OAEP-SHA256 双路径，自校验 roundtrip 通过；键库来自 mtkclient
- **AArch64 仿真自检**：payload 在仿真层执行，STR/LDR/MOVK 语义与 DPC 清锁效果 7 项断言全过
- **干净失败路径**：非 DA 文件、损坏 zip 一律单行报错退出，退出码分档（0/1/2/3/5），无 traceback

## 架构

```
                          +---------------------------+
                          |          mtksla           |
                          | extract keys scan payload |
                          |      sim  sign  all       |
                          +-------------+-------------+
                                        |
      +----------------+----------------+----------------+----------------+
      |                |                |                |                |
+-----v------+   +-----v------+   +-----v------+   +-----v------+   +-----v------+
|   ofp.py   |   |   da.py    |   | payload.py |   |   sim.py   |   | anchors.py |
|            |   |   fp.py    |   |shellcode.py|   |            |   |   mmm.py   |
| remote OTA |   | DA header  |   | DPC unlock |   |  AArch64   |   |  keydb.py  |
| zip (Range)|   | adaptive   |   | + SLA sign |   |  emulator  |   | RSA anchor |
|            |   | fingerprint|   |   chain    |   |  7 checks  |   | auth parse |
+------------+   +------------+   +------------+   +------------+   +------------+
```

| 模块 | 职责 |
| --- | --- |
| `ofp.py` | 远程 zip 按需提取（EOCD/CD 解析，zip64 边界校验，4xx 不重试） |
| `da.py` + `fp.py` | DA 头解析、基址校准、SLA/DPC 结构指纹 |
| `payload.py` + `shellcode.py` | arm64/arm32 DPC 清锁与 SLA 签名链指令编码 |
| `sim.py` | AArch64 指令仿真器，payload 语义自检 |
| `anchors.py` / `mmm.py` / `keydb.py` | RSA 公钥锚提取、auth 文件解析、签名键库 |

## 使用示例

```bash
mtksla extract --url "https://.../K6_11_C.19_210508.zip" --out K6
mtksla scan --da K6/IMAGES__download_agent__DA_BR.bin
```

`scan` 输出（节选，OPPO K6 实测）：

```json
{
  "hwcode": "0x8a00",
  "base_va": 1073741824,
  "all_hit": true
}
```

`all_hit=true` 表示 DA 头、基址、SLA 结构、DPC 派发、签名调用点五项判据全部命中。

## 快速安装

```bash
pip install https://github.com/napstablook666/mtk-sla-bypass/releases/latest/download/mtksla-1.0.0-py3-none-any.whl
```

或从源码运行：

```bash
git clone https://github.com/napstablook666/mtk-sla-bypass.git
py -3 -m mtksla --help
```

## 快速开始

```bash
# 1. 从本地固件包提取目标文件（也可用 --url 直接吃远程大包）
mtksla extract --source local.zip --out OUT

# 2. 指纹分析，确认 all_hit=true
mtksla scan --da OUT/IMAGES__download_agent__DA_BR.bin

# 3. 生成 DPC 清锁 + SLA 签名 payload
mtksla payload --da OUT/IMAGES__download_agent__DA_BR.bin

# 4. 仿真执行，7 项自检全过再上机
mtksla sim --da OUT/IMAGES__download_agent__DA_BR.bin

# 5. 从 lk.img / auth 匹配签名键库
mtksla keys --dir OUT
```

## 命令

| 命令 | 关键参数 | 作用 |
| --- | --- | --- |
| `extract` | `--source` / `--url` / `--out` | 从本地包或远程 OTA 包按需提取 |
| `keys` | `--dir` | 提取 RSA 锚并对键库分档（SIGN_PATH_AVAILABLE / PUBLIC_KEY_ONLY / NO_PUBLIC_KEY） |
| `scan` | `--da` | DA 头校验、基址校准、指纹分析，输出 `all_hit` |
| `payload` | `--da` | 生成 arm64/arm32 清锁 payload 与签名链 |
| `sim` | `--da` | 仿真执行 payload，7 项语义自检 |
| `sign` | `--key` / `--challenge` | 复现 SLA 签名（challenge 为 32 位 hex，须 16 字节） |
| `all` | `--da` / `--dir` | 一键全管线 |

退出码：`0` 成功；`1` 一般错误；`2` 参数错误；`3` 无命中；`5` 仿真错误。

## 边界说明
- **未在任何实机上跑过完整绕过流程**：指纹分析与 SLA 签名复现在真实 DA 固件（离线）上验证；DPC 清锁 payload 仅经 AArch64 仿真层自检，实机时序、堆布局、guard 页行为均未验证。上实机前自行评估风险，工具不构成刷机建议

- `sign` 的离线自校验路径使用确定性 seed（可复现 roundtrip），实机签名请用键库内真实私钥路径
- `dpc_base` 命中判据偏弱（页对齐大常量 + 派发点），结论需结合 init 链或串口日志确认；`free_writeback` 输出的是泛化候选列表（`candidate_vas`），动态确认后再用
- `vuln_patterns` 三条字节串来自文章特定 build，其他 build MISS 属正常，不计入 `all_hit`
- 仅用于对自己拥有或有权操作的设备做安全研究

## 背景与致谢

- 分析文章：[MTK SLA/DAA 认证机制分析（酷安）](https://www.coolapk.com/feed/75159831)
- [mtkclient](https://github.com/chaosmaster/mtkclient)：SLA 签名键库与认证思路
- [Penumbra](https://github.com/shomykohai/penumbra)：exploit 思路参考
- [LINUX DO](https://linux.do)：开发调试中的交流与反馈

## License

[MIT](LICENSE)

---

<p align="center">
  <a href="https://linux.do?ref=seal-click" title="Best Community · LINUX DO">
    <img src="https://linuxdo-seal.cuishushu.com/seals/seal-best-community.svg" width="309" height="95" alt="Best Community · LINUX DO">
  </a>
</p>

<p align="center">
  <a href="https://linux.do/">LINUX DO</a> · 新的理想型社区 · Where possible begins.
</p>
