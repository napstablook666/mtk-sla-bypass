"""auth_sv5.auth (MMM) 解析。

实测结构 (PHZ110, 2272 字节):
  0x0000  "MMM\x01" 魔数
  0x0004  u32 头部长
  0x0038  段 1: FILE_INFO 20 字节名 + 证书体 (含 3 份重复 RSA-2048 模数, 0x2B8/0x4C4/0x6D0)
  0x07D0  段 2: 0x110 字节 (16 字节段头 + 256 字节高熵 blob)
段 2 的 16 字节头形态与 Penumbra 所有 in-file 签名 (0x110 = 16 头 + 0x100 签名) 一致。
"""

import struct

MAGIC = b"MMM\x01"
SIG_HDR_SIZE = 16
RSA_SIG_SIZE = 256


def is_mmm(data):
    return data[:4] == MAGIC


def parse(data):
    """返回 {header, sections: [{offset, size, kind, data}], strings: [...]}。"""
    if not is_mmm(data):
        raise ValueError("not an MMM auth file (magic %r)" % data[:4])
    sections = []
    # 头部之后按已知形态分段: 找 0x110 形态的签名段 (16 字节段头 + 256 字节高熵)
    sig_off = find_signature(data)
    body_start = struct.unpack_from("<I", data, 4)[0] if len(data) >= 8 else 0x38
    if not (0 < body_start < len(data)):
        body_start = 0x38
    if sig_off > body_start:
        sections.append({"offset": body_start, "size": sig_off - body_start,
                         "kind": "cert", "data": data[body_start:sig_off]})
        sections.append({"offset": sig_off, "size": len(data) - sig_off,
                         "kind": "signature", "data": data[sig_off:]})
    else:
        sections.append({"offset": body_start, "size": len(data) - body_start,
                         "kind": "body", "data": data[body_start:]})
    strings = _ascii_strings(data)
    header = {"offset": 0, "size": body_start, "kind": "header",
              "data": data[:body_start]}
    return {"magic": MAGIC, "size": len(data), "header": header,
            "sections": sections, "strings": strings}


def find_signature(data):
    """0x110 布局: 16 字节段头 (MMM\\x01 开头) 紧接 256 字节高熵 blob。"""
    n = len(data)
    for i in range(0, max(0, n - SIG_HDR_SIZE - RSA_SIG_SIZE) + 1):
        if data[i:i + 4] != MAGIC:
            continue
        blob = data[i + SIG_HDR_SIZE:i + SIG_HDR_SIZE + RSA_SIG_SIZE]
        if len(blob) == RSA_SIG_SIZE and _entropy(blob) > 5.0:
            return i
    return -1


def find_moduli(data):
    """证书段内「16 字节零间隔 + 256 字节高熵模数」的三份重复项。"""
    moduli = []
    n = len(data)
    i = 0
    while i <= n - RSA_SIG_SIZE:
        if data[i:i + 16] != b"\x00" * 16:
            i += 1
            continue
        j = i
        while j < n and data[j] == 0:
            j += 1
        if j + RSA_SIG_SIZE <= n:
            blob = data[j:j + RSA_SIG_SIZE]
            if _entropy(blob) > 7.0:
                moduli.append({"offset": j, "n": blob, "n_hex": blob.hex(),
                               "bits": int.from_bytes(blob, "big").bit_length()})
                i = j + RSA_SIG_SIZE
                continue
        i += 1
    return moduli


def _entropy(b):
    from collections import Counter
    import math
    c = Counter(b)
    n = len(b)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def _ascii_strings(data, min_len=4):
    out, cur, start = [], [], 0
    for i, ch in enumerate(data):
        if 0x20 <= ch < 0x7F:
            if not cur:
                start = i
            cur.append(ch)
        else:
            if len(cur) >= min_len:
                out.append((start, bytes(cur).decode()))
            cur = []
    if len(cur) >= min_len:
        out.append((start, bytes(cur).decode()))
    return out
