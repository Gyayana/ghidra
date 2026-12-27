#!/usr/bin/env python3
"""盘点拆包结果并挑出要逆向的文件。

用法：select.py <目录> <单个文件或-> <最小字节数> <最多文件数> <排除正则> <暂存目录> <输出目录>

产出：
  inventory.tsv    所有文件的类别、架构、大小（不管选没选中）
  candidates.tsv   选中的文件清单，后续按它逐个处理
"""
import csv
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# 纯第三方运行库，逆它们没有信息量；只按文件名开头匹配
DEFAULT_EXCLUDE = (
    r"(?i)^(msvcp\d+|vcruntime\d+|concrt\d+|vccorlib\d+|ucrtbase|api-ms-win-|mfc\d+u?|"
    r"python\d+\.dll|libgcc_s|libstdc\+\+|libwinpthread|qt5[a-z]+\.dll|qt6[a-z]+\.dll|"
    r"libcrypto|libssl|zlib1?\.dll|libeay32|ssleay32)"
)


sys.path.insert(0, HERE)
import peinfo  # noqa: E402


def kind_of(path):
    try:
        info = peinfo.info(path)
    except Exception as e:  # noqa: BLE001
        return {"kind": "error", "error": str(e)}
    if info.get("clr"):
        info["kind"] = info["clr"]          # .NET 程序集：dotnet / mixed
    return info


def main():
    base, single, min_bytes, max_files, exclude, stage, out = sys.argv[1:8]
    min_bytes, max_files = int(min_bytes), int(max_files)
    exclude = exclude or DEFAULT_EXCLUDE
    try:
        rx = re.compile(exclude)
    except re.error as e:
        print(f"排除正则有误: {e}", file=sys.stderr)
        sys.exit(2)
    os.makedirs(stage, exist_ok=True)
    os.makedirs(out, exist_ok=True)

    files = []
    if single != "-":
        files.append(single)
    else:
        for root, _dirs, names in os.walk(base):
            for n in names:
                files.append(os.path.join(root, n))

    rows, picks = [], []
    for path in files:
        size = os.path.getsize(path)
        info = kind_of(path)
        kind = info.get("kind", "?")
        rel = os.path.relpath(path, base) if single == "-" else os.path.basename(path)
        note = []
        if kind == "pe" and info.get("upx"):
            note.append("UPX 壳")
        if info.get("is_dll"):
            note.append("DLL")
        selected, why = "", ""
        if single != "-":
            selected, why = "是", "单个文件"
        elif kind in ("pe", "dotnet", "mixed", "elf", "macho"):
            if size < min_bytes:
                why = f"小于 {min_bytes} 字节"
            elif rx.search(os.path.basename(path)):
                why = "第三方运行库"
            else:
                selected = "是"
        else:
            why = kind
        rows.append([rel, size, kind, info.get("arch", ""), info.get("bits", ""),
                     "是" if info.get("upx") else "", selected, "；".join(note + ([why] if why else []))])
        if selected:
            picks.append((size, path, rel, kind, info))

    picks.sort(key=lambda t: (-t[0], t[2]))
    picks = picks[:max_files]
    with open(os.path.join(out, "inventory.tsv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, delimiter="\t", lineterminator="\n")
        w.writerow(["路径", "字节", "类别", "架构", "位数", "UPX", "选中", "备注"])
        w.writerows(rows)

    # 空字段写 "-"：bash 按 tab 读行时，连续的 tab 会被并成一个，空字段会让后面的列错位
    def d(v):
        return str(v) if v not in ("", None) else "-"

    cands = []
    for i, (size, path, rel, kind, info) in enumerate(picks, 1):
        name = re.sub(r"[^A-Za-z0-9._-]+", "_", os.path.basename(path))[-80:] or "file"
        staged = os.path.join(stage, f"{i:02d}_{name}")
        shutil.copyfile(path, staged)
        cands.append([i, rel, staged, kind, d(info.get("lang")), d(info.get("arch")),
                      size, "是" if info.get("upx") else "-", os.path.dirname(path)])
    with open(os.path.join(out, "candidates.tsv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, delimiter="\t", lineterminator="\n")
        w.writerow(["序号", "路径", "暂存文件", "类别", "语言规范", "架构", "字节", "UPX", "原目录"])
        w.writerows(cands)
    skipped = sum(1 for r in rows if r[6] == "" and r[7] == "第三方运行库")
    print(f"盘点 {len(rows)} 个文件，选中 {len(cands)} 个（跳过第三方运行库 {skipped} 个），"
          f"上限 {max_files}，列表见 inventory.tsv")


if __name__ == "__main__":
    main()
# 注：部分内容可能由AI生成
