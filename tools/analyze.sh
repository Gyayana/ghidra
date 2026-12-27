#!/usr/bin/env bash
# 拆包 → 盘点 → 逐个文件分流：.NET 走 ILSpy，原生的脱 UPX 后走 Ghidra。
# 全部用环境变量传参：
#   TARGET WORK OUT GHIDRA_HOME   输入文件 / 工作目录 / 产物目录 / Ghidra 解压目录
#   MIN_BYTES FN_TIMEOUT ANALYZE_MINUTES MAX_FILES MIN_FILE_BYTES EXCLUDE_RE LANG_ID KEEP_PROJECT
set -uo pipefail
: "${TARGET}" "${WORK}" "${OUT}" "${GHIDRA_HOME}"
MIN_BYTES=${MIN_BYTES:-8} FN_TIMEOUT=${FN_TIMEOUT:-60} ANALYZE_MINUTES=${ANALYZE_MINUTES:-120}
MAX_FILES=${MAX_FILES:-20} MIN_FILE_BYTES=${MIN_FILE_BYTES:-16384} EXCLUDE_RE=${EXCLUDE_RE:-}
LANG_ID=${LANG_ID:-} KEEP_PROJECT=${KEEP_PROJECT:-false}
TOOLS=$(cd "$(dirname "$0")" && pwd)
SCRIPTS=$(cd "$TOOLS/../ghidra-scripts" && pwd)
HEADLESS="$GHIDRA_HOME/support/analyzeHeadless"
mkdir -p "$WORK" "$OUT" "$WORK/staged" "$WORK/proj"
rm -f "$OUT/headless.log" "$OUT/index.tsv"
touch "$OUT/headless.log"

# ── 1. 拆包 ────────────────────────────────────────────────────────────
unpack="$WORK/unpacked"
rm -rf "$unpack"
bash "$TOOLS/unpack.sh" "$TARGET" "$unpack" "$OUT/unpack.log" || true

if [ "$(find "$unpack" -type f | wc -l)" -gt 0 ]; then
  base=$unpack; single=-
else
  base=$(dirname "$TARGET"); single=$TARGET
  echo "没有拆出文件，把输入文件本身当分析对象" | tee -a "$OUT/unpack.log"
fi

# ── 2. 盘点 + 选文件 ─────────────────────────────────────────────────────
python3 "$TOOLS/select.py" "$base" "$single" "$MIN_FILE_BYTES" "$MAX_FILES" "$EXCLUDE_RE" \
  "$WORK/staged" "$OUT" || { echo "::error::盘点失败"; exit 1; }

n=$(($(wc -l < "$OUT/candidates.tsv") - 1))
if [ "$n" -eq 0 ] && [ "$single" = - ]; then
  # 拆是拆开了，但里面没有够格分析的程序（典型：NSIS 卸载器只拆出插件和一个位图）→ 退回去分析输入文件本身
  mv "$OUT/inventory.tsv" "$OUT/inventory-unpacked.tsv"
  echo "拆出来的文件里没有可分析的程序，改为分析输入文件本身（拆出清单见 inventory-unpacked.tsv）" | tee -a "$OUT/unpack.log"
  python3 "$TOOLS/select.py" "$(dirname "$TARGET")" "$TARGET" "$MIN_FILE_BYTES" "$MAX_FILES" "$EXCLUDE_RE" \
    "$WORK/staged" "$OUT" || { echo "::error::盘点失败"; exit 1; }
  n=$(($(wc -l < "$OUT/candidates.tsv") - 1))
fi
[ "$n" -gt 0 ] || { echo "::error::没有可分析的程序文件，看 inventory.tsv 里都是些什么"; exit 1; }

# ── 3. 需要的话装 ILSpy ─────────────────────────────────────────────────
if cut -f4 "$OUT/candidates.tsv" | tail -n +2 | grep -qx dotnet; then
  if ! command -v ilspycmd >/dev/null 2>&1; then
    echo "安装 ilspycmd"
    export PATH="$PATH:$HOME/.dotnet/tools"
    dotnet tool install -g ilspycmd --version "${ILSPYCMD_VERSION:-9.*}" >>"$OUT/headless.log" 2>&1 || {
      [ -x "$HOME/.dotnet/tools/ilspycmd" ] || { echo "::error::ilspycmd 安装失败，见 headless.log"; }
    }
  fi
fi

# ── 4. 逐个处理 ─────────────────────────────────────────────────────────
ok=0; fail=0
printf '序号\t文件\t字节\t类别\t架构\tUPX\t工具\t状态\t函数数\t备注\n' > "$OUT/index.tsv"
while IFS=$'\t' read -r nn rel f kind lang arch size upx origdir; do
  [ "${nn:-1}" = 序号 ] && continue
  name=$(basename "$rel"); tag="${nn}"   # 产物目录用原始文件名，不用暂存名（暂存名带序号，会变成 1-01_xxx）
  tool=ghidra; status=fail; note=; funcs=; input=$f; upxstate=-
  if [ "$upx" = 是 ]; then
    if upx -d -q -o "$WORK/staged/$nn.unp.exe" "$f" >>"$OUT/headless.log" 2>&1; then
      input="$WORK/staged/$nn.unp.exe"; upxstate=已脱壳
    else
      upxstate=脱壳失败
    fi
  fi
  lang_use=$lang
  [ "$lang" = - ] && lang_use=            # .NET 程序集没有语言规范；- 是 select.py 的空值占位
  [ -n "$LANG_ID" ] && lang_use=$LANG_ID

  if [ "$kind" = dotnet ] && [ "$upxstate" != 是 ]; then
    dir="$OUT/$tag-$name.net"
    mkdir -p "$dir"
    if PATH="$PATH:$HOME/.dotnet/tools" ilspycmd -p -o "$dir" "$f" -r "$origdir" >>"$OUT/headless.log" 2>&1; then
      tool=ilspycmd; status=ok
    else
      note="ilspycmd 失败，改走 Ghidra"; kind=pe
      rm -rf "$dir"
    fi
  fi

  if [ "$tool" = ghidra ]; then
    # analyzeHeadless 的超时参数单位是秒（实跑确认：传 15 就是 15 秒，不是 15 分钟）
    args=(-import "$input" -overwrite -analysisTimeoutPerFile "$((ANALYZE_MINUTES * 60))"
          -scriptPath "$SCRIPTS" -postScript ExportDecomp.java "$OUT/$tag-$name" "$MIN_BYTES" "$FN_TIMEOUT")
    [ "$KEEP_PROJECT" = true ] || args+=(-deleteProject)
    [ -n "$lang_use" ] && args+=(-processor "$lang_use")
    mkdir -p "$OUT/$tag-$name" "$WORK/proj/$tag"
    "$HEADLESS" "$WORK/proj/$tag" proj "${args[@]}" >>"$OUT/headless.log" 2>&1
    if [ -f "$OUT/$tag-$name/summary.json" ]; then
      status=ok
      if [ "$KEEP_PROJECT" = true ]; then
        tar -C "$WORK/proj/$tag" -I 'zstd -19 -T0' -cf "$OUT/$tag-$name/project.tar.zst" proj
      fi
    else
      [ -z "$note" ] && note="没有生成 summary.json"
    fi
  fi

  if [ "$status" = ok ]; then
    ok=$((ok + 1))
    funcs=$( [ -f "$OUT/$tag-$name/summary.json" ] \
      && python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["totalFunctions"])' "$OUT/$tag-$name/summary.json" 2>/dev/null \
      || find "$OUT/$tag-$name.net" -name '*.cs' 2>/dev/null | wc -l )
  else
    fail=$((fail + 1))
    rm -rf "$OUT/$tag-$name" "$OUT/$tag-$name.net" "$WORK/proj/$tag"
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$nn" "$rel" "$size" "$kind" "${arch/-/}" "$upxstate" "$tool" "$status" "$funcs" "$note" >> "$OUT/index.tsv"
done < "$OUT/candidates.tsv"

echo "完成：成功 $ok，失败 $fail。明细 index.tsv，日志 headless.log"
[ "$ok" -gt 0 ] || { echo "::error::没有任何文件分析成功"; exit 1; }
exit 0
# 注：部分内容可能由AI生成
