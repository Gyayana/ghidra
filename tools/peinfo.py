#!/usr/bin/env python3
"""只依赖标准库的文件类型识别。

用法：peinfo.py <文件>          输出一段 JSON
     peinfo.py <文件> --brief   只输出类别

kind         文件类别：pe / dotnet / mixed / elf / macho / ole / zip / 7z / ... / unknown
lang         可直接传给 analyzeHeadless -processor 的语言规范；空串 = 让 Ghidra 自己识别
arch         x86 / x86_64 / aarch64 ...
is_dll       PE 的 DLL 标志
clr          .NET：纯 IL（dotnet）或 C++/CLI 混合模式（mixed，ILSpy 处理不了）
upx          节区名以 UPX 开头
compile_time PE 头里的编译时间（可伪造，仅供参考；可复现构建会填假日期）
"""
import json
import struct
import sys
import time

PE_MACHINE = {
    0x014c: ("x86", "x86:LE:32:default"),
    0x8664: ("x86_64", "x86:LE:64:default"),
    0xaa64: ("aarch64", "AARCH64:LE:64:v8A"),
    0xa641: ("arm64ec", ""),
    0x01c0: ("arm", "ARM:LE:32:v7"),
    0x01c4: ("armnt", "ARM:LE:32:v8"),
}
ELF_MACHINE = {0x03: "x86", 0x3e: "x86_64", 0xb7: "aarch64", 0x28: "arm", 0xf3: "riscv64"}
# cputype 低 32 位
MACHO_CPU = {0x07: "x86", 0x0c: "arm64_32", 0x01000007: "x86_64", 0x0100000c: "arm64"}
MACHO_MAGIC = {
    b"\xfe\xed\xfa\xce": "<", b"\xce\xfa\xed\xfe": ">",
    b"\xfe\xed\xfa\xcf": "<", b"\xcf\xfa\xed\xfe": ">",
    b"\xca\xfe\xba\xbf": ">", b"\xbf\xba\xfe\xca": "<",
}

SIGS = [
    (0, b"MZ", "mz"),
    (0, b"\x7fELF", "elf"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (0, b"PK\x03\x04", "zip"), (0, b"PK\x05\x06", "zip"), (0, b"PK\x07\x08", "zip"),
    (0, b"7z\xbc\xaf\x27\x1c", "7z"),
    (0, b"Rar!\x1a\x07", "rar"),
    (0, b"MSCF", "cab"),
    (0, b"\x1f\x8b", "gzip"),
    (0, b"\xfd7zXZ\x00", "xz"),
    (0, b"BZh", "bzip2"),
    (0, b"\x28\xb5\x2f\xfd", "zstd"),
]


def raw_kind(head):
    for off, sig, kind in SIGS:
        if head.startswith(sig):
            return kind
    if head[:4] in MACHO_MAGIC:
        return "macho"
    if head[:4] in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        return "macho"
    if len(head) > 262 and head[257:262] == b"ustar":
        return "tar"
    if len(head) > 0x8001 and head[0x8000:0x8008] == b"CD001":
        return "iso"
    return "unknown"


def pe_info(f, size):
    f.seek(0x3c)
    (pe_off,) = struct.unpack("<I", f.read(4))
    if pe_off + 24 > size:
        return {"kind": "mz", "note": "MZ 头但不是 PE"}
    f.seek(pe_off)
    if f.read(4) != b"PE\x00\x00":
        return {"kind": "mz", "note": "DOS/NE 程序或已加壳，不是 PE"}
    machine, nsec, ts, _sym, _nsym, opt_size, chars = struct.unpack("<HHIIIHH", f.read(20))
    opt = pe_off + 24
    f.seek(opt)
    bits = 64 if struct.unpack("<H", f.read(2))[0] == 0x20b else 32
    dd = opt + (112 if bits == 64 else 96)        # 数据目录起点
    f.seek(dd - 4)
    (nrva,) = struct.unpack("<I", f.read(4))
    res = {
        "kind": "pe", "bits": bits, "machine": hex(machine), "compile_time": ts,
        "is_dll": bool(chars & 0x2000), "clr": "", "upx": False, "sections": [],
    }
    res["arch"], res["lang"] = PE_MACHINE.get(machine, ("", ""))
    if machine == 0xa641:          # ARM64EC 的机器码是 0x8664，靠 CHPE 目录识别；这里不细分
        res["arch"], res["lang"] = ("arm64ec", "")

    f.seek(opt + opt_size)
    sections = []
    for _ in range(nsec):
        hdr = f.read(40)
        if len(hdr) < 40:
            break
        name = hdr[:8].rstrip(b"\x00").decode("latin1")
        vsize, va, raw_size, raw_off = struct.unpack("<IIII", hdr[8:24])
        sections.append((name, va, vsize, raw_off, raw_size))
        if name.startswith("UPX"):
            res["upx"] = True
    res["sections"] = [s[0] for s in sections]

    def rva2off(r):
        for _n, va, vs, ro, rs in sections:
            if va <= r < va + max(vs, rs):
                return r - va + ro
        return None

    if nrva > 14:
        f.seek(dd + 14 * 8)                     # IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR
        rva, _sz = struct.unpack("<II", f.read(8))
        if rva:
            flags = None
            off = rva2off(rva)
            if off is not None:
                f.seek(off + 16)
                data = f.read(4)
                if len(data) == 4:
                    flags = struct.unpack("<I", data)[0]
            if flags is None:
                res["clr"] = "dotnet"           # 读不到 COR 头，按纯 IL 处理
            elif flags & 1:                     # ILONLY
                res["clr"] = "dotnet"           # 0x14c + ILONLY = AnyCPU
            else:
                res["clr"] = "mixed"           # C++/CLI，ILSpy 不支持
            if res["clr"] == "dotnet":
                res["arch"], res["lang"] = ("", "")
    return res


def info(path):
    try:
        f = open(path, "rb")
        size = f.seek(0, 2)
        f.seek(0)
        head = f.read(0x8100)
    except OSError as e:
        return {"kind": "unreadable", "error": str(e)}
    with f:
        kind = raw_kind(head)
        if kind == "macho":
            end = MACHO_MAGIC[head[:4]]
            f.seek(4)
            (cputype,) = struct.unpack(end + "I", f.read(4))
            return {"kind": "macho", "arch": MACHO_CPU.get(cputype & 0xffffffff, ""), "lang": ""}
        if kind == "elf":
            f.seek(4)
            cls = f.read(1)[0]
            end = ">" if f.read(1)[0] == 2 else "<"
            f.seek(18)
            (m,) = struct.unpack(end + "H", f.read(2))
            return {"kind": "elf", "bits": 32 if cls == 1 else 64,
                    "arch": ELF_MACHINE.get(m, ""), "lang": ""}
        if kind == "mz":
            return pe_info(f, size)
        return {"kind": kind, "arch": "", "lang": ""}


def main():
    path = sys.argv[1]
    res = info(path)
    res.setdefault("arch", "")
    res.setdefault("lang", "")
    if res.get("clr"):
        res["kind"] = res["clr"]          # dotnet / mixed
    if "--brief" in sys.argv[2:]:
        print(res["kind"])
        return
    if isinstance(res.get("compile_time"), int):
        try:
            res["compile_time"] = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(res["compile_time"]))
        except (OverflowError, ValueError):
            res["compile_time"] = str(res["compile_time"])
    print(json.dumps(res, ensure_ascii=False))


if __name__ == "__main__":
    main()
# 注：部分内容可能由AI生成
