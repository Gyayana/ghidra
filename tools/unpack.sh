#!/usr/bin/env bash
# 拆安装包。用法：unpack.sh <输入文件> <输出目录> <日志文件>
# 只拆"已确认是安装包/归档"的文件，不对普通 PE 程序硬拆
#（7z 会把 PE 的节区当文件吐出来，全是垃圾）。
# 输出目录为空 = 没拆出东西，调用方把输入文件当单个二进制处理。
set -uo pipefail
in=$1 out=$2 log=$3
TOOLS=$(cd "$(dirname "$0")" && pwd)
[ -f "$in" ] || { echo "输入文件不存在: $in" >&2; exit 2; }
mkdir -p "$out"; : > "$log"

say() { echo "$*" | tee -a "$log"; }
has() { LC_ALL=C grep -q -a -F -- "$1" "$2"; }
kind() { python3 "$TOOLS/peinfo.py" "$1" --brief; }
have() { command -v "$1" >/dev/null 2>&1; }
count() { find "$1" -type f 2>/dev/null | wc -l; }

stream_unpack() {  # 单文件压缩流：输出名去掉后缀
  local f=$1 dir=$2 base
  base=$(basename "$f"); base="${base%.*}"; [ "$base" = "$(basename "$f")" ] && base="$base.out"
  case $(kind "$f") in
    gzip)  gzip  -dc "$f" > "$dir/$base" 2>>"$log" ;;
    xz)    xz    -dc "$f" > "$dir/$base" 2>>"$log" ;;
    bzip2) bzip2 -dc "$f" > "$dir/$base" 2>>"$log" ;;
    zstd)  zstd -dq -c "$f" > "$dir/$base" 2>>"$log" ;;
  esac
}

# extract <文件> <目标目录> [top]   返回 0 = 目标目录里有文件
extract() {
  local f=$1 dir=$2 top=${3:-} k base cab probe n
  mkdir -p "$dir"
  k=$(kind "$f")
  base=$(basename "$f")
  say "── 拆 $base（类别 $k，$(stat -c %s "$f") 字节）"
  case $k in
    gzip|xz|bzip2|zstd)
      stream_unpack "$f" "$dir" || say "   解压失败" ;;
    cab|zip|7z|rar|tar|iso)
      7z x -y -o"$dir" "$f" >>"$log" 2>&1 \
        || { [ "$k" = cab ] && cabextract -d "$dir" "$f" >>"$log" 2>&1; } \
        || say "   归档拆包失败" ;;
    ole)
      if [ -z "$top" ] && [ "${base,,}" != .msi ]; then
        say "   是 OLE 复合文档但不是 .msi，跳过"
        return 1
      fi
      have msiextract || { say "   缺 msiextract"; return 1; }
      msiextract -C "$dir" "$f" >>"$log" 2>&1 || say "   msiextract 失败：不是 MSI，或版本/架构不认" ;;
    mz|pe|dotnet|mixed)
      if ! has "Inno Setup" "$f" && ! has ".wixburn" "$f" && ! has "Nullsoft" "$f" && ! has "InstallShield" "$f"; then
        say "   是普通程序文件，不拆"
        return 1
      fi
      if has "Inno Setup" "$f"; then
        have innoextract || { say "   缺 innoextract"; return 1; }
        innoextract --output-dir "$dir" "$f" >>"$log" 2>&1 \
          || say "   innoextract 失败：安装包版本比它支持的新，或数据损坏"
      elif has ".wixburn" "$f"; then
        say "   是 WiX Burn 套件：里面是一个个 msi/exe，7z 只能拆出其中的归档部分"
        7z x -y -o"$dir" "$f" >>"$log" 2>&1 || say "   7z 拆 Burn 套件失败"
      elif has "Nullsoft" "$f"; then
        7z x -y -o"$dir" "$f" >>"$log" 2>&1 || say "   7z 拆 NSIS 失败"
      else
        # InstallShield：带 data1.cab 的旧式包能拆；单文件 EXE 和 MSI 外壳拆不了
        probe=$(mktemp -d)
        7z x -y -o"$probe" "$f" >>"$log" 2>&1 || true
        cab=$(find "$probe" -maxdepth 1 -name 'data1.cab' | head -1)
        if [ -z "$cab" ]; then
          rm -rf "$probe"
          say "   InstallShield 单文件 EXE 或 MSI 外壳：Linux 上拆不了，要在 Windows 上 setup.exe /extract_all 或用专门工具"
          return 1
        fi
        say "   是 InstallShield，用 unshield 拆 data1.cab"
        have unshield || { say "   缺 unshield"; rm -rf "$probe"; return 1; }
        unshield x -O "$dir" "$cab" >>"$log" 2>&1 || say "   unshield 失败"
        rm -rf "$probe"
      fi ;;
    *)
      say "   不是可拆的包"
      return 1 ;;
  esac
  n=$(count "$dir")
  [ "$n" -gt 0 ] || { rmdir "$dir" 2>/dev/null; return 1; }
  say "   得到 $n 个文件"
}

# 判断一个文件 7z 认成什么类型（PE 程序 = "PE"，自解压包/归档 = 7z、Nsis、Rar、Cab ...）
ztype() { 7z l -slt -- "$1" 2>/dev/null | awk -F' = ' '/^Type = /{print $2; exit}'; }
# 自解压类 PE：本体是程序，7z 却把它当归档打开（WinRAR / 7z-SFX）。
# 不能靠搜文件内容里的归档签名：普通程序里出现 7z 的魔数是常事（LZMA 代码常量）。
sfx() { local t; t=$(ztype "$1"); [ -n "$t" ] && [ "$t" != PE ]; }

# ── 第一层 ──────────────────────────────────────────────────────────────
top=$(kind "$in")
case $top in
  unknown)     say "认不出文件类型，不是安装包/归档，按单个二进制处理"; exit 0 ;;
  mz)           say "MZ 开头但不是 PE（DOS 程序或已加壳），不拆"; exit 0 ;;
  elf|macho)   say "是 $top 程序，不是安装包，按单个二进制处理"; exit 0 ;;
  dotnet|mixed) say ".NET 程序集，不是安装包，按单个二进制处理"; exit 0 ;;
  pe)
    # 先按打包器特征拆，拆不动再看是不是自解压包
    if ! extract "$in" "$out" top && sfx "$in"; then
      say "── 拆自解压包（7z 把它当归档打开）"
      7z x -y -o"$out" "$in" >>"$log" 2>&1 || say "   失败"
    fi ;;
  *)  extract "$in" "$out" top || true ;;
esac

# ── 递归两轮：嵌套的归档 / MSI / Inno 安装包（引导程序里套 setup.exe 很常见）────
for _ in 1 2; do
  changed=0
  while IFS= read -r -d '' f; do
    [ -f "$f" ] || continue
    [ -d "$f.d" ] && continue
    case $(kind "$f") in
      gzip|xz|bzip2|zstd|cab|zip|7z|rar|tar) ;;
      ole) [ "${f,,}" != *.msi ] && continue ;;
      pe|mz) has "Inno Setup" "$f" || continue ;;   # 嵌套的内层 Inno 安装包
      *) continue ;;                                 # 普通程序、数据文件不再往下拆
    esac
    extract "$f" "$f.d" && changed=1
  done < <(find "$out" -type f -print0)
  [ "$changed" = 1 ] || break
done

say "拆包结束：$(count "$out") 个文件在 $out"
# 注：部分内容可能由AI生成
