"""MTK Download Agent 文件解析。

头部实测 (PHZ110 DA_BR.bin, raw 1323548B):
  0x00  "MTK_DOWNLOAD_AGENT"
  0x20  版本串, 如 "MTK_DA_v6_2023-12-27"
  0x60  u32 region 数; 0x64 u32 0x22668899; 0x68 u32 头版本=1;
  0x6C  u32 0x1236DADA; 0x70 u16 hwcode; 0x72/0x74 ...
  0x7C  region 表, 每项 20 字节: {u32 type, u32 offset, u32 size, u32 addr, u32 _}
DA1 (预loader校验体) 与 DA2 (XML 协议体, 加载地址 0x40000000) 是利用链目标。
"""

import struct

MAGIC = b"MTK_DOWNLOAD_AGENT"


class Region:
    def __init__(self, rtype, offset, size, addr):
        self.type, self.offset, self.size, self.addr = rtype, offset, size, addr

    def __repr__(self):
        return f"<region type={self.type:#x} off={self.offset:#x} size={self.size:#x} addr={self.addr:#x}>"


class DAFile:
    def __init__(self, data):
        if data[:len(MAGIC)] != MAGIC:
            raise ValueError("not a MTK DA file")
        self.data = data
        # 版本串限定在 0x20..0x60 窗口内取 NUL 结尾 (无界 index 会越过头部进 region 表)
        vend = data.find(b"\x00", 0x20, 0x60)
        self.version = data[0x20:vend].decode("ascii", "replace") if vend > 0 else ""
        num, = struct.unpack_from("<I", data, 0x60)
        magic, = struct.unpack_from("<I", data, 0x64)
        hdr_ver, = struct.unpack_from("<I", data, 0x68)
        magic2, = struct.unpack_from("<I", data, 0x6C)
        if magic != 0x22668899 or hdr_ver != 1 or magic2 != 0x1236DADA:
            raise ValueError(f"unexpected DA header magic {magic:#x} v{hdr_ver} {magic2:#x}")
        self.hwcode, = struct.unpack_from("<H", data, 0x70)
        self.regions = []
        for i in range(min(num, 16)):
            t, off, sz, addr, _ = struct.unpack_from("<IIIII", data, 0x7C + i * 20)
            if sz and off + sz <= len(data):
                self.regions.append(Region(t, off, sz, addr))

    # ---- 区域选择

    def da1(self):
        for r in self.regions:
            if 0x02000000 <= r.addr < 0x03000000:
                return r
        return self.regions[0] if self.regions else None

    def da2(self):
        for r in self.regions:
            if r.addr >= 0x40000000:
                return r
        return None

    def bytes_of(self, region):
        return self.data[region.offset:region.offset + region.size]

    def to_dict(self):
        return {
            "version": self.version,
            "hwcode": f"{self.hwcode:#06x}",
            "size": len(self.data),
            "regions": [{"type": r.type, "offset": r.offset, "size": r.size, "addr": r.addr}
                        for r in self.regions],
        }
