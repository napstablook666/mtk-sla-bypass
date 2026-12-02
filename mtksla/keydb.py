"""公开 SLA 密钥库 + 签名分支 (Penumbra 架构)。

内嵌: mtkclient (AGPL-3.0) 主力键 + Penumbra (AGPL-3.0) Motorola ODM 键。
`load_mtkclient_keys()` 运行时抓取完整库并缓存为 JSON (跳过字段损坏的条目)。

签名语义 (对齐 Penumbra core/src/auth):
  BromSla (v1.5 type01): RSA PKCS#1 v1.5 type01, raw = sign(0x00 0x01 PS 0x00 challenge)
  DaSla  (v6):           RSA-OAEP-SHA256 + MGF1, encrypt(random || rnd)
命中判定: 设备上报的 pubk_mod 中包含 (memmem) 库内模数 n。
"""

import json
import hashlib
import os
import re
import struct
import urllib.request

E = 0x10001

# (vendor, name, n_hex, d_hex) — d 为 None 表示只有公钥
EMBEDDED = [
    # Penumbra core/src/auth/keys.rs — Motorola G24/G15/G05/E15/G06/G17
    ("Motorola", "Motorola ODMs (Penumbra)",
     "db8f46cf8da80af8cca1aec9ff7b358cfe4cc5659ade5ef9c196905caaf979658349284723bef9524532b21f460c0897468be95d0aa92682144d1bfcb84afc7712ff3b5dc34153e5efe64b465a6d8cf2bd8c2fb1bf27d9c77f26e90baa3ddada18525d3f689441ef7b6dc5c4b8c496b0a9c92f29d26dac8ff8b137d6a93cf26ad391bf6124207ff9eb26e10b65269c6bad38eff0c50aab604a0128b874f24263037c605bc9f855252f78173141d166b632dbb549370af71efdc522532cb55c48b9a39a21ee8e0cc8bb34c394aec92155a16f95b646aa9e5f88c989eaf2d7f615bf5afe619e27dfab5adbbd7999db9590ab0f30c95c98da39616cad6494be52b7",
     "a89df958cec69e5e82f12cc64f21b577a99916043912cc47ed278f88cb79ba847e7601abd8c502beef0bc706038a9c5269486c191b65da800dcd465028ccd5e530beb93e02053ac49d1ff4f17be3245b0bbd0ca7ea51558c439783648502e9ff92ac3696cadf09603d1f89c1d1d09095ee5ee68cace1b3a401ef401de86d3911ea96021dc5b5af36e6babf3d48d6a58a9075d5deeacadbfd09f93748929ef466a9d339d92370334e0e50afc0c43cfb1b9f2bff5e3b5a7012b93e92d8644f032993033245eec56d899837d1080c5aba7e09fe2e2eac06921159775392d64e819daa905a2931352ae02e3a21318b207e0fbfa113e8a32a37987243da2bb57d7d89"),
    # mtkclient da_sla_keys
    ("Tecno/Infinix", "MT6833/MT6853/MT6877 da", None, None),  # 运行时从 mtkclient 加载
    ("Generic", "CodeSigKey", None, None),
    ("Generic", "SecureROSigKey", None, None),
    ("Motorola", "Moto G24", None, None),
    ("Xiaomi", "AuthKey", None, None),
    ("Generic", "IMG_AUTH_KEY.ini (brom)", None, None),
    ("Generic", "SetRsaKey libsla_challenge V5 (brom)", None, None),
]


# ---------------------------------------------------------------- RSA 核心

def _int(b):
    return int.from_bytes(b, "big")


def _bytes(x, n):
    return x.to_bytes(n, "big")


def rsa_raw(m, n, d):
    return pow(m, d, n)


def pkcs1_type01_pad(msg, k):
    """EM = 0x00 || 0x01 || PS(全 0xFF — PKCS#1 type01 规范要求, 非随机) || 0x00 || msg"""
    if len(msg) > k - 11:
        raise ValueError("msg too long")
    ps_len = k - 3 - len(msg)
    return b"\x00\x01" + b"\xff" * ps_len + b"\x00" + msg


def pkcs1_type02_pad(msg, k, rng):
    """EM = 0x00 || 0x02 || PS(nonzero) || 0x00 || msg"""
    if len(msg) > k - 11:
        raise ValueError("msg too long")
    ps_len = k - 3 - len(msg)
    ps = bytearray()
    while len(ps) < ps_len:
        c = rng.randrange(1, 256)
        ps.append(c)
    return b"\x00\x02" + bytes(ps) + b"\x00" + msg


def mgf1(seed, length):
    out = b""
    for i in range((length + 31) // 32):
        out += hashlib.sha256(seed + _bytes(i, 4)).digest()
    return out[:length]


def oaep_sha256_encrypt(msg, n, rng=None, label=b""):
    """RSA-OAEP(SHA-256, MGF1-SHA256) 编码, 返回 k 字节 EM (不做 RSA 运算)。"""
    k = (n.bit_length() + 7) // 8
    hlen = 32
    if len(msg) > k - 2 * hlen - 2:
        raise ValueError("msg too long for OAEP")
    seed = _bytes(rng.randrange(1, 1 << (hlen * 8)), hlen) if rng is not None else os.urandom(hlen)
    lhash = hashlib.sha256(label).digest()
    ps = b"\x00" * (k - len(msg) - 2 * hlen - 2)
    db = lhash + ps + b"\x01" + msg
    db_mask = mgf1(seed, k - hlen - 1)
    masked_db = bytes(a ^ b for a, b in zip(db, db_mask))
    seed_mask = mgf1(masked_db, hlen)
    masked_seed = bytes(a ^ b for a, b in zip(seed, seed_mask))
    return b"\x00" + masked_seed + masked_db


def sign_pkcs1(msg, n, d, k):
    return _bytes(rsa_raw(_int(pkcs1_type01_pad(msg, k)), n, d), k)


def oaep_decode(em, n):
    """纯 OAEP-SHA256 解包 (不做 RSA 运算): em = 0x00 || masked_seed || masked_db。"""
    k = (n.bit_length() + 7) // 8
    em = _bytes(_int(em), k)
    if em[0] != 0:
        raise ValueError("OAEP lead byte")
    masked_seed, masked_db = em[1:33], em[33:]
    seed = bytes(a ^ b for a, b in zip(masked_seed, mgf1(masked_db, 32)))
    db = bytes(a ^ b for a, b in zip(masked_db, mgf1(seed, k - 33)))
    lhash, rest = db[:32], db[32:]
    if lhash != hashlib.sha256(b"").digest():
        raise ValueError("OAEP lhash mismatch")
    i = rest.index(b"\x01")
    return rest[i + 1:]


def decrypt_oaep_priv(em, n, d):
    """私钥侧 OAEP 解包: 对密文做一次私钥运算后解包。"""
    k = (n.bit_length() + 7) // 8
    return oaep_decode(_bytes(rsa_raw(_int(em), n, d), k), n)


# ---------------------------------------------------------------- 密钥库

KEYS_JSON_CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data_mtkclient_keys.json")
MTKCLIENT_URL = "https://raw.githubusercontent.com/bkerler/mtkclient/main/mtkclient/Library/Auth/sla_keys.py"


class KnownKey:
    __slots__ = ("vendor", "name", "n", "d")

    def __init__(self, vendor, name, n, d=None):
        self.vendor, self.name, self.n, self.d = vendor, name, n, d

    def has_private(self):
        return self.d is not None


def _norm_mod(hexstr):
    """模数归一: 接受 "0x" 前缀/空白/大小写, 返回整数。"""
    h = hexstr.strip().lower().replace(" ", "").replace("_", "")
    if h.startswith("0x"):
        h = h[2:]
    return int(h, 16)


def _load_embedded():
    keys = []
    for vendor, name, n_hex, d_hex in EMBEDDED:
        if n_hex and d_hex:
            keys.append(KnownKey(vendor, name, _norm_mod(n_hex), int(d_hex, 16)))
    return keys


def fetch_mtkclient_keys(force=False):
    """抓取 mtkclient sla_keys.py 并解析全部 SlaKey(...) 条目, 缓存 JSON。"""
    if os.path.exists(KEYS_JSON_CACHE) and not force:
        with open(KEYS_JSON_CACHE, encoding="utf-8") as f:
            raw = json.load(f)
        return [KnownKey(r["vendor"], r["name"], r["n"], r.get("d")) for r in raw]
    req = urllib.request.Request(MTKCLIENT_URL, headers={"User-Agent": "mtksla/0.1"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        src = resp.read().decode("utf-8", "replace")
    keys = []
    for block in re.findall(r"SlaKey\((.*?)\)\s*,?\s*\n", src, re.S):
        vm = re.search(r'vendor\s*=\s*"([^"]+)"', block)
        nm = re.search(r'name\s*=\s*"([^"]*)"', block)
        dm = re.search(r'\bd\s*=\s*(0x[0-9a-fA-F]+|\d+)', block)
        nx = re.search(r'\bn\s*=\s*(0x[0-9a-fA-F]+|\d+)', block)
        nxh = re.search(r'\bn\s*=\s*"([0-9A-Fa-f]+)"', block)
        if not (vm and nm):
            continue
        try:
            n = int(nx.group(1), 16) if nx and nx.group(1).startswith("0x") else \
                (int(nx.group(1)) if nx else (_norm_mod(nxh.group(1)) if nxh else None))
            d = None
            if dm:
                d = int(dm.group(1), 16) if dm.group(1).startswith("0x") else int(dm.group(1))
            if n and n.bit_length() >= 1024:
                keys.append(KnownKey(vm.group(1), nm.group(1), n, d))
        except (ValueError, AttributeError):
            continue  # 字段损坏/引用未定义变量的条目
    os.makedirs(os.path.dirname(KEYS_JSON_CACHE), exist_ok=True)
    with open(KEYS_JSON_CACHE, "w", encoding="utf-8") as f:
        json.dump([{"vendor": k.vendor, "name": k.name, "n": k.n, "d": k.d} for k in keys], f)
    return keys


def all_keys(use_remote=True):
    keys = _load_embedded()
    if use_remote:
        try:
            keys.extend(fetch_mtkclient_keys())
        except Exception:  # noqa: BLE001 — 离线时退化为内嵌库
            pass
    return keys


def match_by_modulus(pub_n, keys):
    """Penumbra 语义: 设备模数字节串中包含库内模数字节 → 命中。"""
    pub_b = _bytes(pub_n, (pub_n.bit_length() + 7) // 8)
    hits = []
    for k in keys:
        kb = _bytes(k.n, (k.n.bit_length() + 7) // 8)
        if len(kb) <= len(pub_b) and kb in pub_b:
            hits.append(k)
    return hits


def sign_sla_challenge(challenge, key, rng=None):
    """BromSla type01 签名 (Penumbra sign_brom_sla 的纯 Python 等价)。"""
    k = (key.n.bit_length() + 7) // 8
    return sign_pkcs1(challenge, key.n, key.d, k)


def sign_da_sla_offline(rnd, key):
    """自校验专用 DaSla 构造: OAEP seed 由 sha256(rnd) 确定性导出。

    仅用于离线自检 roundtrip; 实机签名必须用 sign_da_sla (随机 seed)。
    """
    k = (key.n.bit_length() + 7) // 8
    em = oaep_encrypt_raw(rnd, key.n)
    return _bytes(rsa_raw(_int(em), key.n, key.d), k)


def sign_da_sla(rnd, key):
    """DaSla OAEP-SHA256 (Penumbra sign_da_sla 等价): 0x100 字节密文。

    实机路线: OAEP seed 随机 (os.urandom), 真机 Brom/DA 按标准 OAEP 解包。
    """
    k = (key.n.bit_length() + 7) // 8
    em = oaep_sha256_encrypt(rnd, key.n)
    return _bytes(rsa_raw(_int(em), key.n, key.d), k)


class _DeterministicRng:
    """把 sha256(rnd) 当作 OAEP seed 来源: 让 sign_da_sla_offline 可复现。

    走同一个 oaep_sha256_encrypt 编码器 (单一 OAEP 实现), 只把 seed 换成
    确定性值。msg 过长等长度检查由编码器负责。
    """

    def __init__(self, rnd):
        self._seed = int.from_bytes(hashlib.sha256(rnd).digest(), "big")

    def randrange(self, lo, hi):
        return self._seed % (hi - lo) + lo


def oaep_encrypt_raw(rnd, n):
    """确定性 OAEP 编码 (seed = sha256(rnd)) — 仅供离线自校验。"""
    return oaep_sha256_encrypt(rnd, n, rng=_DeterministicRng(rnd))
