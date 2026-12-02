# mtk-sla-bypass

MTK 下载代理（DA）静态分析与 SLA 认证工具：对 DA 固件做离线指纹分析、复现 SLA 签名、生成 DPC 清锁 payload，并在 AArch64 仿真层自检。纯 Python 标准库，无第三方依赖。

来源：酷安文章 [MTK SLA/DAA 认证机制分析](https://www.coolapk.com/feed/75159831) 的配套工具，签名键库与部分思路来自 [mtkclient](https://github.com/chaosmaster/mtkclient) 与 [Penumbra](https://github.com/shomykohai/penumbra)。

## 安装

```bash
pip install https://github.com/napstablook666/mtk-sla-bypass/releases/latest/download/mtksla-1.0.0-py3-none-any.whl
# 或从源码运行：解包后 `py -3 -m mtksla --help`
```

## 用法

```bash
# 从本地包或 9.83GB 的远程 OTA 包按需提取目标文件（HTTP Range，只拉尾部 + 中央目录 + 选中成员）
mtksla extract --url "https://.../package.zip" --out OUT

# 指纹分析：DA 头校验、基址校准、SLA/DPC 结构定位，输出 all_hit 判定
mtksla scan --da OUT/IMAGES__download_agent__DA_BR.bin

# 生成 payload：arm64/arm32 DPC 清锁 + SLA 签名链
mtksla payload --da ...

# 仿真执行 payload，验证 STR/LDR/MOVK 语义与 DPC 清锁效果（7 项自检）
mtksla sim --da ...

# 从 lk.img / auth 提取 RSA 公钥锚，对键库匹配（SIGN_PATH_AVAILABLE / PUBLIC_KEY_ONLY / NO_PUBLIC_KEY）
mtksla keys --dir OUT

# 复现 SLA 签名：BromSla PKCS#1 type1 / DaSla OAEP-SHA256
mtksla sign --key KEY --challenge <32位hex>

# 一键全管线
mtksla all --da ... --dir OUT
```

退出码：`0` 成功；`1` 一般错误；`2` 参数错误；`3` 无命中；`5` 仿真错误。

## 已验证样本

OPPO K6 装机包（DA hwcode `0x8a00`，base `0x40000000`）：scan `all_hit=true`，sim 7 项自检全过，lk.img 提取 2 把 RSA-2048 锚，auth 3 份，远程提取 82 秒完成且 sha256 与本地一致。

## 边界说明

- `sign` 的离线自校验路径使用确定性 seed（可复现 roundtrip），实机签名请用键库内真实私钥路径。
- `dpc_base` 命中判据偏弱（页对齐大常量 + 派发点），结论需结合 init 链或串口日志确认；`free_writeback` 输出的是泛化候选列表（`candidate_vas`），动态确认后再用。
- `vuln_patterns` 三条字节串来自文章特定 build，其他 build MISS 属正常，不计入 `all_hit`。
- 仅用于对自己拥有/有权操作的设备做安全研究。

## License

MIT
