"""SLA 信任锚提取: 在 preloader/lk/auth 中定位 DER RSA 公钥结构。

信任锚 = 设备端验证 SLA/DA 证书用的 RSA 公钥。找到模数 n 后与公开密钥库比对:
命中已知私钥 → 可直接签名响应 (Penumbra 路线); 否则 → DA2 利用链 (文章路线)。
"""

import struct

from . import mmm

EXP_E = b"\x02\x03\x01\x00\x01"  # DER INTEGER e=65537


def _parse_len(data, i):
    b = data[i]
    if b < 0x80:
        return b, i + 1
    nb = b & 0x7F
    if nb == 0 or nb > 4 or i + 1 + nb > len(data):
        return None, None
    return int.from_bytes(data[i + 1:i + 1 + nb], "big"), i + 1 + nb


def extract_rsa_pubkeys(data):
    """扫描 DER RSAPublicKey (SEQUENCE{INTEGER n, INTEGER e=65537})。

    返回 [{offset, n, n_hex, e}] (模数按字节序原样, 首字节可能是 0x00)。
    """
    keys, seen = [], set()
    for m in (i for i in range(max(0, len(data) - 4)) if data[i:i + 5] == EXP_E):
        for back in range(4, 700):
            s = m - back
            if s < 0 or data[s] != 0x30:
                continue
            ln, q = _parse_len(data, s + 1)
            if ln is None or data[q] != 0x02:
                continue
            # 长度域宽度不固定: 2048-bit 是 0x82 (3 字节头), 1024-bit 是 0x81
            # (2 字节头)。硬编码 q == s+4 会静默漏掉所有 1024-bit 锚。
            if q + ln not in (m + 5, m + 4):
                continue
            nlen, q2 = _parse_len(data, q + 1)
            if nlen is None or q2 + nlen > m:
                continue
            n = data[q2:q2 + nlen]
            h = n.hex()
            if h not in seen and nlen >= 128:  # RSA-1024 及以上
                seen.add(h)
                keys.append({"offset": s, "n": n, "n_hex": h, "bits": int.from_bytes(n, "big").bit_length()})
            break
    return keys


def extract_from_files(paths, kind_map=None):
    """多文件提取: {path: [keys...]}。"""
    out = {}
    for p in paths:
        with open(p, "rb") as f:
            data = f.read()
        kind = (kind_map or {}).get(p, "")
        if mmm.is_mmm(data):
            keys = mmm.find_moduli(data)
        else:
            keys = extract_rsa_pubkeys(data)
        if keys:
            out[p] = [{"kind": kind, **k} for k in keys]
    return out
