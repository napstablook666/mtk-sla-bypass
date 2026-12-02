"""固件包读取: 本地 zip 与远程 zip (HTTP Range 分段) 的按需提取。

oplus/MTK 官方整包 (如 PHZ110 的 9.83GB SMT 包) 通常为 store/deflate 混合 zip。
本模块只按需拉取目标成员 (auth/preloader/lk/DA/scatter) 的字节段, 不下载整包。
"""

import os
import re
import struct
import urllib.error
import urllib.request
import zlib

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) mtksla/0.1"

EOCD = b"PK\x05\x06"
EOCD64_LOC = b"PK\x06\x07"
EOCD64 = b"PK\x06\x06"
CD_HEADER = b"PK\x01\x02"
LF_HEADER = b"PK\x03\x04"


class ZipEntry:
    def __init__(self, name, method, comp_size, uncomp_size, lho):
        self.name = name
        self.method = method
        self.comp_size = comp_size
        self.uncomp_size = uncomp_size
        self.local_header_offset = lho

    def __repr__(self):
        return f"<{self.name} m={self.method} cs={self.comp_size} us={self.uncomp_size} lho={self.local_header_offset:#x}>"


def _fetch_range(url, start, length, retries=3):
    """HTTP Range 读取 [start, start+length)。"""
    last_err = None
    for _ in range(retries):
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": UA,
                    "Range": f"bytes={start}-{start + length - 1}",
                },
            )
            with urllib.request.urlopen(req, timeout=120) as resp:
                data = resp.read()
                if len(data) != length:
                    raise RuntimeError(f"short range: expected {length}, got {len(data)}")
                return data
        except urllib.error.HTTPError as e:
            if 400 <= e.code < 500:
                raise  # 4xx 是确定性错误 (403/404), 重试无意义
            last_err = e
        except Exception as e:  # noqa: BLE001 — 网络重试 (5xx/超时/短读)
            last_err = e
    raise RuntimeError(f"range fetch failed {start}+{length}: {last_err}")


def _make_fetch(source):
    """统一取数接口: source 为 URL(远程) 或本地文件路径。"""
    if re.match(r"^https?://", source):
        size = _remote_size(source)
        return lambda off, ln: _fetch_range(source, off, ln), source, size
    f = open(source, "rb")
    f.seek(0, os.SEEK_END)
    size = f.tell()
    def _local_fetch(off, ln):
        f.seek(off)
        data = f.read(ln)
        if len(data) != ln:  # 短读会让 CD 拼接静默缺字节 (F1)
            raise RuntimeError(f"local short read at {off:#x}: want {ln}, got {len(data)}")
        return data
    return _local_fetch, source, size


def _remote_size(url):
    try:
        head_req = urllib.request.Request(url, headers={"User-Agent": UA}, method="HEAD")
        with urllib.request.urlopen(head_req, timeout=60) as resp:
            cr = resp.headers.get("Content-Range", "")
            m = re.search(r"/(\d+)$", cr)
            if m:
                return int(m.group(1))
            cl = resp.headers.get("Content-Length")
            if cl:
                return int(cl)
    except Exception:  # noqa: BLE001 — HEAD 可能被服务器拒绝
        pass
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Range": "bytes=0-0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        cr = resp.headers.get("Content-Range", "")
        m = re.search(r"/(\d+)$", cr)
        if m:
            return int(m.group(1))
        cl = resp.headers.get("Content-Length")
        if cl:
            return int(cl)
    raise RuntimeError(f"cannot determine size of {url}")


def _find_eocd64(fetch, size):
    """返回 (eocd64_offset, cd_offset, cd_size)。兼容 zip32 与 zip64。"""
    tail_len = min(65557, size)
    tail = _tail(fetch, size, tail_len)
    # EOCD 必须让 "22 字节结构 + 注释长度" 恰好落到 tail 末尾 (允许 EOCD 后无
    # 多余字节)。只 rfind 第一个命中会抓到注释里的 PK\x05\x06, 于是读出注释
    # 里的假 cd_off, 静默返回 0 个成员。从后往前找第一个自洽的候选。
    # 两个判据一起用:
    #  1. 22 字节结构 + 注释长度必须恰好落到 tail 末尾 (排除包内数据巧合)
    #  2. CD 必须真的能对上 (cd_off+cd_size 在包内, 且 cd_off 处是 CD 头)
    # 只做 (1) 不够: 注释里塞一个 comment_len=0 的假 EOCD 也满足 (1),
    # 会让工具静默返回 0 个成员。候选按 CD 可信度打分, 平手取靠后的。
    cands = []
    pos = len(tail)
    while True:
        pos = tail.rfind(EOCD, 0, pos)
        if pos < 0:
            break
        if pos + 22 > len(tail):
            continue
        comment_len, = struct.unpack_from("<H", tail, pos + 20)
        if pos + 22 + comment_len != len(tail):
            continue
        cands.append(pos)
    if not cands:
        raise RuntimeError("no self-consistent EOCD (comment length mismatch)")

    def _cd_ok(p):
        csz, coff = struct.unpack_from("<II", tail, p + 12)
        if csz == 0xFFFFFFFF or coff == 0xFFFFFFFF:
            return 1  # zip64 标记, 交给 locator 分支判定
        if csz == 0:
            return 1
        if coff + csz > size:
            return 0
        try:
            return 2 if fetch(coff, 4) == CD_HEADER else 0
        except Exception:  # noqa: BLE001 — 取不到就当不可信
            return 0

    i = max(cands, key=lambda p: (_cd_ok(p), p))
    if _cd_ok(i) == 0:
        raise RuntimeError("EOCD found but central directory does not validate")
    cd_size, cd_off = struct.unpack_from("<II", tail, i + 12)
    # zip64 locator 紧贴 EOCD 之前 (20 字节); 只认这个位置, 避免 rfind 命中别处的巧合
    j = i - 20
    if j >= 0 and tail[j:j + 4] == EOCD64_LOC:
        eocd64_off = struct.unpack_from("<Q", tail, j + 8)[0]
        buf = fetch(eocd64_off, 56)
        if len(buf) < 56 or buf[:4] != EOCD64:
            raise RuntimeError(f"bad zip64 EOCD @ {eocd64_off:#x}")
        cd_size = struct.unpack_from("<Q", buf, 40)[0]
        cd_off = struct.unpack_from("<Q", buf, 48)[0]
        return eocd64_off, cd_off, cd_size
    if cd_off == 0xFFFFFFFF or cd_size == 0xFFFFFFFF:
        raise RuntimeError("zip64 fields missing but no locator")
    return None, cd_off, cd_size


def _tail(fetch, size, length):
    return fetch(size - length, length)


def read_central_directory(fetch, size):
    _, cd_off, cd_size = _find_eocd64(fetch, size)
    if cd_off + cd_size > size:  # 损坏的尾部会把空列表包装成正常结果 (F2)
        raise RuntimeError(
            f"central directory out of range: {cd_off:#x}+{cd_size:#x} > size {size:#x}")
    entries = []
    off = 0
    # CD 可能很长: 4MB 分段拉取后拼接 (单次 Range 请求有服务端上限风险)
    CHUNK = 4 << 20
    parts = []
    got = 0
    while got < cd_size:
        ln = min(CHUNK, cd_size - got)
        parts.append(fetch(cd_off + got, ln))
        got += ln
    cd = b"".join(parts)
    while off + 46 <= len(cd):
        if cd[off:off + 4] != CD_HEADER:
            break
        nlen, elen, clen = struct.unpack_from("<HHH", cd, off + 28)
        method, = struct.unpack_from("<H", cd, off + 10)
        csize, usize = struct.unpack_from("<II", cd, off + 20)
        lho, = struct.unpack_from("<I", cd, off + 42)
        name = cd[off + 46:off + 46 + nlen].decode("utf-8", "replace")
        extra = cd[off + 46 + nlen:off + 46 + nlen + elen]
        # zip64 extra: id=0x0001, 原始 0xFFFFFFFF 字段按 (usize, csize, lho) 顺序补齐
        if 0xFFFFFFFF in (csize, usize, lho):
            p = 0
            while p + 4 <= len(extra):
                xid, xsz = struct.unpack_from("<HH", extra, p)
                if xid == 1:
                    q, qend = p + 4, min(p + 4 + xsz, len(extra))
                    if usize == 0xFFFFFFFF and q + 8 <= qend:
                        usize = struct.unpack_from("<Q", extra, q)[0]; q += 8
                    if csize == 0xFFFFFFFF and q + 8 <= qend:
                        csize = struct.unpack_from("<Q", extra, q)[0]; q += 8
                    if lho == 0xFFFFFFFF and q + 8 <= qend:
                        lho = struct.unpack_from("<Q", extra, q)[0]; q += 8
                    break
                p += 4 + xsz
        entries.append(ZipEntry(name, method, csize, usize, lho))
        off += 46 + nlen + elen + clen
    if off != cd_size:  # 走不完 cd_size 说明 CD 截断/损坏, 报错而非静默少条目 (F3)
        raise RuntimeError(f"central directory truncated: walked {off} of {cd_size} bytes")
    return entries


def read_member(fetch, size, entry):
    """按需读取并解压一个 zip 成员。"""
    hdr = fetch(entry.local_header_offset, 30)
    if hdr[:4] != LF_HEADER:
        raise RuntimeError(f"bad local header for {entry.name}")
    nlen, elen = struct.unpack_from("<HH", hdr, 26)
    data_start = entry.local_header_offset + 30 + nlen + elen
    raw = fetch(data_start, entry.comp_size)
    if entry.method == 0:
        return raw
    if entry.method == 8:
        d = zlib.decompressobj(-15)
        out = d.decompress(raw)
        out += d.flush()
        return out
    raise RuntimeError(f"unsupported method {entry.method} for {entry.name}")


# 目标成员选择规则 (PHZ110 实测命名: IMAGES__download_agent__DA_BR.bin 等)
# 规则命中后按最短名挑, 因此排除项要挡住同目录下的非 DA 成员 (xsd/xml)。
# 目录条目本身由 select_members 的 "不以 / 结尾" 判据挡掉。
RULES = [
    ("auth", re.compile(r"auth", re.I), []),
    ("preloader", re.compile(r"preloader", re.I), []),
    ("lk", re.compile(r"(^|[/__])lk(\.|_|$)|[/ ]lk\.img|__lk__", re.I), []),
    ("da", re.compile(r"download[_ -]?agent|(^|[/__])DA[^A-Za-z0-9_]|_DA\.bin", re.I),
     [re.compile(r"\.(xsd|xml|txt|json)$", re.I)]),
    ("scatter", re.compile(r"scatter", re.I), []),
    # 签名包优先 all-in-one-signature; MTK_AllInOne_DA.bin 是 DA 本体, 不是签名
    ("allinone_sig", re.compile(r"all-in-one[-_]?signature|signature", re.I), []),
]

# 同类多真候选时的优先收窄: 本包 da 有 download_agent/DA_BR.bin (文章目标路径)
# 与 MTK_AllInOne_DA.bin 两个都是 DA (本包内两者字节相同, 是同一份二进制的两份
# 拷贝; 其他包可能内容分化)。按最短名会选中后者, 先收窄到 download_agent/ 目录;
# 收窄为空则回退全候选, 兼容只有单一 DA 的其他包。
PREFER = {
    # [/\\] 匹配包内原始路径, __ 匹配 extract 落盘的扁平名 (IMAGES__download_agent__DA_BR.bin)
    "da": re.compile(r"download[_ -]?agent(?:[/\\]|__)", re.I),
}


def _prefer_wins(cat, new_name, cur_name):
    """同类两个候选谁该赢: PREFER 命中者优先, 同级按最短名。

    select_members 与 cli.find_files 共用这一条规则, 保证远程包提取与
    本地目录扫描对同一文件集选出同一个目标。
    """
    prefer = PREFER.get(cat)
    if prefer:
        nw = bool(prefer.search(new_name))
        cu = bool(prefer.search(cur_name))
        if nw != cu:
            return nw
    return len(new_name) < len(cur_name)
def select_members(entries):
    """按规则挑出目标成员: {category: ZipEntry}。

    跳过目录条目 (csize/usize 为 0 且名以 / 结尾), 否则会选中一个空成员。
    候选裁决走 _prefer_wins (PREFER 收窄 + 最短名), 与 find_files 同源。
    """
    picked = {}
    for cat, rx, excludes in RULES:
        matches = [e for e in entries
                   if e.name and not e.name.endswith("/")
                   and rx.search(e.name)
                   and not any(x.search(e.name) for x in excludes)]
        for e in matches:
            cur = picked.get(cat)
            if cur is None or _prefer_wins(cat, e.name, cur.name):
                picked[cat] = e
    return picked


def extract(source, out_dir, categories=None):
    """从本地或远程包按需提取目标成员到 out_dir。

    返回 {category: {"name", "path", "size"}}。categories 限选类别, None 全选。
    """
    fetch, src_label, size = _make_fetch(source)
    entries = read_central_directory(fetch, size)
    picked = select_members(entries)
    if categories:
        picked = {k: v for k, v in picked.items() if k in categories}
    os.makedirs(out_dir, exist_ok=True)
    out = {}
    for cat, entry in sorted(picked.items()):
        data = read_member(fetch, size, entry)
        flat = entry.name.replace("/", "__")
        path = os.path.join(out_dir, flat)
        with open(path, "wb") as f:
            f.write(data)
        out[cat] = {"name": entry.name, "path": path, "size": len(data)}
        if len(data) != entry.uncomp_size:
            raise RuntimeError(f"size mismatch for {entry.name}: {len(data)} != {entry.uncomp_size}")
    return out, {"source": src_label, "package_size": size, "entries_total": len(entries)}
