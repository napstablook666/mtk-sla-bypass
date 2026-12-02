"""CLI: py -3 -m mtksla <extract|keys|scan|payload|sim|sign|all>"""

import argparse
import json
import os
import re
import sys

from . import __version__, anchors, da as damod, fp as fpmod, keydb, mmm, ofp, payload as plmod, sim

DEFAULT_DIR = "_work/files"
DEFAULT_EVIDENCE = os.path.join(".omt3", "evidence", "mtksla")


def find_files(dirpath):
    cats = {}
    if not os.path.isdir(dirpath):
        return cats
    for name in sorted(os.listdir(dirpath)):
        path = os.path.join(dirpath, name)
        if not os.path.isfile(path):
            continue
        for cat, rx, excludes in ofp.RULES:
            if not rx.search(name) or any(x.search(name) for x in excludes):
                continue
            # 与 ofp.select_members 同一套规则: PREFER 收窄 (da 优先
            # download_agent/ 目录), 再按最短名; 收窄为空回退全候选。
            cur = cats.get(cat)
            if cur is None or ofp._prefer_wins(cat, name, os.path.basename(cur)):
                cats[cat] = path
            break
    return cats

def _out(obj, text=None):
    if text:
        print(text)
    print(json.dumps(obj, ensure_ascii=False, indent=2, default=str))


def cmd_extract(a):
    out, meta = ofp.extract(a.source, a.out)
    _out({"ok": True, "meta": meta, "files": out})
    return 0


def cmd_keys(a):
    files = find_files(a.dir)
    if not files:
        print("no firmware files found under --dir", file=sys.stderr)
        return 2
    report = {"dir": a.dir, "anchors": [], "database": {}, "verdict": None}
    keys = keydb.all_keys(use_remote=not a.offline)
    report["database"] = {"total": len(keys),
                          "with_private": sum(1 for k in keys if k.has_private())}
    kind_map = {p: c for c, p in files.items()}
    found = anchors.extract_from_files([p for p in files.values()], kind_map)
    for path, ks in found.items():
        for k in ks:
            pub_n = int.from_bytes(k["n"], "big")
            hits = keydb.match_by_modulus(pub_n, keys)
            entry = {"file": path, "kind": k["kind"], "offset": hex(k["offset"]),
                     "bits": k["bits"], "n_head": k["n_hex"][:16], "n_tail": k["n_hex"][-16:],
                     "matches": [{"vendor": h.vendor, "name": h.name,
                                  "private": h.has_private()} for h in hits]}
            report["anchors"].append(entry)
    matched = [e for e in report["anchors"] if e["matches"]]
    # 只有"命中且带私钥"才能走签名路线; 光模数命中但库内只有公钥 → 仍得走利用链
    signable = [e for e in matched
                if any(m["private"] for m in e["matches"])]
    if signable:
        report["verdict"] = ("SIGN_PATH_AVAILABLE — 命中带私钥的已知键, 可直接签名响应 "
                             "(Penumbra 路线)")
    elif matched:
        report["verdict"] = ("PUBLIC_KEY_ONLY — 信任锚命中公开库但无对应私钥, "
                             "签名不可行 → 走 DA2 利用链 (文章路线)")
    else:
        report["verdict"] = ("NO_PUBLIC_KEY — 信任锚不在公开密钥库, 走 DA2 利用链 "
                             "(文章路线)")
    auth = files.get("auth")
    if auth:
        with open(auth, "rb") as f:
            data = f.read()
        if mmm.is_mmm(data):
            pr = mmm.parse(data)
            report["auth_mmm"] = {"size": pr["size"], "sections": [
                {"offset": hex(s["offset"]), "size": hex(s["size"]), "kind": s["kind"]}
                for s in pr["sections"]]}
    _out(report, text=report["verdict"])
    return 0


def cmd_scan(a):
    da_path = a.da or find_files(a.dir).get("da")
    if not da_path:
        print("DA file not found", file=sys.stderr)
        return 2
    with open(da_path, "rb") as f:
        d = damod.DAFile(f.read())
    da2 = d.da2()
    if da2 is None:
        print("DA2 region not found", file=sys.stderr)
        return 2
    fpo = fpmod.derive(d.bytes_of(da2), declared_base=da2.addr)
    print(fpmod.summarize(fpo))
    print(f"DA: {da_path} ver={d.version} hwcode={d.hwcode:#06x}")
    _out({"da": d.to_dict(),
          "da2": {"offset": da2.offset, "size": da2.size, "addr": hex(da2.addr)},
          "fingerprints": fpo})
    return 0 if fpo["all_hit"] else 2

def cmd_payload(a):
    da_path = a.da or find_files(a.dir).get("da")
    if not da_path:
        print("DA file not found", file=sys.stderr)
        return 2
    with open(da_path, "rb") as f:
        d = damod.DAFile(f.read())
    da2 = d.da2()
    if da2 is None:
        print("DA2 region not found", file=sys.stderr)
        return 2
    fpo = fpmod.derive(d.bytes_of(da2), declared_base=da2.addr)
    for k in ("read_host_file", "allocator", "dpc_dispatch", "free_writeback"):
        if not fpo[k]["hit"]:
            print(fpmod.summarize(fpo), file=sys.stderr)
            return 2
    # 运行时布局与 sim.Device 一致 (真机由串口观测)
    dev = sim.Device(fpo, len(d.bytes_of(da2)))
    real = plmod.build("a64", dpc=dev.dpc, sled_va=dev.sled_va,
                       loop_va=dev.base + fpo["dpc_dispatch"]["off"],
                       freelist_head=dev.freelist_head_addr,
                       fake_addr=dev.aio_hdr, sled_words=0x400)
    # ARM32 结构变体 (合成地址, 验证几何断言: 假 chunk 从第 5 字节起)
    sym = plmod.build("a32", 0x40001000, 0x40200000, 0x40000600,
                      0x43521000, 0x43520000, sled_words=0x400)
    print("stream_head(a64) =", real["stream"][:32].hex())
    print("stream_head(a32) =", sym["stream"][:24].hex())
    _out({"ok": True, "a64_real": plmod.describe(real),
          "a32_structural": plmod.describe(sym),
          "runtime_layout": {"heap_base": hex(dev.heap_base), "dpc": hex(dev.dpc),
                             "sled_va": hex(dev.sled_va)}})
    return 0

def cmd_sim(a):
    da_path = a.da or find_files(a.dir).get("da")
    if not da_path:
        print("DA file not found", file=sys.stderr)
        return 2
    try:
        report = sim.run(da_path)
    except sim.SimError as e:          # 仿真断言失败 = 链路不成立, 不是崩溃
        print(f"sim failed: {e}", file=sys.stderr)
        return 5
    for e in report["events"]:
        print("·", e)
    _out(report)
    return 0


def cmd_sign(a):
    # challenge 长度是纯用法错误, 与模数是否命中无关: 提前校验, 否则用户敲错
    # 长度却拿到 "no known key"(rc3), 会误判成密钥库问题。
    if a.challenge:
        try:
            challenge = bytes.fromhex(a.challenge)
        except ValueError:
            print(f"challenge is not valid hex: {a.challenge!r}", file=sys.stderr)
            return 2
        if len(challenge) != 16:
            print(f"challenge must be 16 bytes, got {len(challenge)}", file=sys.stderr)
            return 2
    else:
        challenge = None
    if a.modulus:
        pub_n = int(a.modulus, 16)
    else:
        auth = a.auth or find_files(a.dir).get("auth")
        if not auth:
            print("auth file not found", file=sys.stderr)
            return 2
        with open(auth, "rb") as f:
            data = f.read()
        ks = anchors.extract_from_files([auth]).get(auth, [])
        if not ks:
            print("no anchor found", file=sys.stderr)
            return 2
        pub_n = int.from_bytes(ks[0]["n"], "big")
    keys = keydb.all_keys(use_remote=not a.offline)
    hits = keydb.match_by_modulus(pub_n, keys)
    if not hits:
        _out({"ok": False, "verdict": "no known key for this modulus"})
        return 3
    key = next((h for h in hits if h.has_private()), None)
    out = {"modulus_head": hex(pub_n)[:20],
           "matches": [{"vendor": h.vendor, "name": h.name,
                        "private": h.has_private()} for h in hits]}
    if key and challenge is not None:
        sig = keydb.sign_sla_challenge(challenge, key)
        rnd = bytes(range(32))
        # 自校验走确定性构造 (seed=sha256(rnd)); 实机签名是随机 seed 的 sign_da_sla
        dasig = keydb.sign_da_sla_offline(rnd, key)
        k = (key.n.bit_length() + 7) // 8
        em = keydb.rsa_raw(int.from_bytes(dasig, "big"), key.n, keydb.E)
        try:
            roundtrip = keydb.oaep_decode(em.to_bytes(k, "big"), key.n) == rnd
        except ValueError:
            roundtrip = False
        out.update({"ok": True, "key": f"{key.vendor}/{key.name}",
                    "brom_sla_sig": sig.hex(), "da_sla_sig": dasig.hex(),
                    "da_sla_roundtrip": roundtrip})
        if not roundtrip:
            return 4
    elif key:
        out.update({"ok": True, "key": f"{key.vendor}/{key.name}",
                    "note": "库内有私钥, 但未给 --challenge, 未生成签名"})
    else:
        out.update({"ok": True, "key": None,
                    "note": "hit but no private key embedded"})
    _out(out)
    return 0


def cmd_all(a):
    code = 0
    steps = {}
    out_dir = a.out or DEFAULT_EVIDENCE
    os.makedirs(out_dir, exist_ok=True)
    src = a.source
    if src:
        out, meta = ofp.extract(src, a.dir)
        steps["extract"] = {"ok": True, "meta": meta, "files": out}
    steps["keys"] = {"code": cmd_keys(argparse.Namespace(dir=a.dir, offline=a.offline))}
    da_path = a.da or find_files(a.dir).get("da")
    steps["scan"] = {"code": cmd_scan(argparse.Namespace(da=da_path, dir=a.dir))}
    steps["payload"] = {"code": cmd_payload(argparse.Namespace(da=da_path, dir=a.dir))}
    steps["sim"] = {"code": cmd_sim(argparse.Namespace(da=da_path, dir=a.dir))}
    code = max(v.get("code", 0) if isinstance(v, dict) else 0 for v in steps.values())
    report = {"tool": "mtksla", "version": __version__, "steps": {k: v for k, v in steps.items()},
              "exit_code": code}
    path = os.path.join(out_dir, "mtksla_report.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2, default=str)
    print(f"report → {path}")
    return code


def main(argv=None):
    ap = argparse.ArgumentParser(prog="mtksla", description="MTK v6 SLA 认证分析与绕过")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("extract", help="从本地/远程包按需提取目标成员")
    p.add_argument("--source", "--url", "--zip-url", dest="source", required=True,
                   help="zip 路径或 URL (--url/--zip-url 为兼容别名)")
    p.add_argument("--out", default=DEFAULT_DIR)
    p.set_defaults(fn=cmd_extract)

    p = sub.add_parser("keys", help="auth MMM 解析 + 信任锚提取 + 密钥库比对")
    p.add_argument("--dir", default=DEFAULT_DIR)
    p.add_argument("--offline", action="store_true")
    p.set_defaults(fn=cmd_keys)

    p = sub.add_parser("scan", help="DA2 指纹推导 (6 项, 任一缺失即失败)")
    p.add_argument("--da", default=None)
    p.add_argument("--dir", default=DEFAULT_DIR)
    p.set_defaults(fn=cmd_scan)

    p = sub.add_parser("payload", help="payload 构造与结构断言 (D4)")
    p.add_argument("--da", default=None)
    p.add_argument("--dir", default=DEFAULT_DIR)
    p.set_defaults(fn=cmd_payload)

    p = sub.add_parser("sim", help="全链路仿真 (D5)")
    p.add_argument("--da", default=None)
    p.add_argument("--dir", default=DEFAULT_DIR)
    p.set_defaults(fn=cmd_sim)

    p = sub.add_parser("sign", help="签名分支 (命中已知密钥时)")
    p.add_argument("--modulus", default=None)
    p.add_argument("--auth", default=None)
    p.add_argument("--dir", default=DEFAULT_DIR)
    p.add_argument("--challenge", default=None, help="hex, 16B")
    p.add_argument("--offline", action="store_true")
    p.set_defaults(fn=cmd_sign)

    p = sub.add_parser("all", help="extract→keys→scan→payload→sim 一条命令")
    p.add_argument("--source", "--zip-url", dest="source", default=None)
    p.add_argument("--da", default=None)
    p.add_argument("--dir", default=DEFAULT_DIR)
    p.add_argument("--out", default=DEFAULT_EVIDENCE)
    p.add_argument("--offline", action="store_true")
    p.set_defaults(fn=cmd_all)

    a = ap.parse_args(argv)
    try:
        return a.fn(a)
    except (OSError, RuntimeError, ValueError) as e:
        # 输入/网络/解析失败 → 干净的 stderr + 退出码, 不甩 traceback
        print(f"{a.cmd}: {type(e).__name__}: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
