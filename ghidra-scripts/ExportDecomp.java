import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;

import java.io.File;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Headless 反编译导出脚本。
 * 用法（analyzeHeadless -postScript 参数）：
 *   ExportDecomp.java <输出目录> [最小函数字节数，默认 8] [单函数反编译超时秒，默认 60]
 * 产出：
 *   functions.tsv   入口地址 / 大小 / 状态 / 签名
 *   decompiled.c    全部函数的伪 C 代码（带地址注释，可 grep）
 *   summary.json    程序语言、编译器规范、函数统计
 */
public class ExportDecomp extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        File outDir = new File(args.length > 0 ? args[0] : "ghidra-out");
        long minBytes = args.length > 1 ? Long.parseLong(args[1]) : 8L;
        int timeoutSec = args.length > 2 ? Integer.parseInt(args[2]) : 60;

        if (!outDir.isDirectory() && !outDir.mkdirs()) {
            throw new IOException("无法创建输出目录: " + outDir);
        }

        DecompInterface decomp = new DecompInterface();
        decomp.toggleCCode(true);
        decomp.toggleSyntaxTree(true);
        if (!decomp.openProgram(currentProgram)) {
            println("反编译器初始化失败: " + decomp.getLastMessage());
        }

        FunctionManager fm = currentProgram.getFunctionManager();
        PrintWriter tsv = new PrintWriter(new File(outDir, "functions.tsv"), StandardCharsets.UTF_8);
        PrintWriter c = new PrintWriter(new File(outDir, "decompiled.c"), StandardCharsets.UTF_8);

        tsv.println("entry\tsize\tstatus\tsignature");
        c.println("/* program: " + currentProgram.getName()
                + " | language: " + currentProgram.getLanguageID().getIdAsString()
                + " | compiler: " + currentProgram.getCompilerSpec().getCompilerSpecID()
                + " */\n");

        long total = 0, decompiled = 0, skipped = 0, failed = 0, timedOut = 0;
        List<Map<String, Object>> all = new ArrayList<>();

        for (Function f : fm.getFunctions(true)) {
            total++;
            long size = f.getBody().getNumAddresses();
            boolean tiny = f.isExternal() || f.isThunk() || size < minBytes;
            String sig = clean(f.getSignature().toString());

            if (tiny) {
                skipped++;
                tsv.println(f.getEntryPoint() + "\t" + size + "\t"
                        + (f.isExternal() ? "ext" : f.isThunk() ? "thunk" : "tiny") + "\t" + sig);
                continue;
            }

            DecompileResults res = decomp.decompileFunction(f, timeoutSec, monitor);
            String code = null;
            if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                code = res.getDecompiledFunction().getC();
                decompiled++;
            } else {
                failed++;
                if (res != null && res.isTimedOut()) {
                    timedOut++;
                }
                println("FAIL " + f.getEntryPoint() + " " + f.getName() + ": "
                        + (res == null ? "" : res.getErrorMessage()));
            }

            tsv.println(f.getEntryPoint() + "\t" + size + "\t" + (code != null ? "ok" : "fail") + "\t" + sig);
            c.println("\n/* ===== " + f.getName() + " @ " + f.getEntryPoint()
                    + " (" + size + " bytes) ===== */");
            c.println(code != null ? code : "/* 反编译失败 */");

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("entry", f.getEntryPoint().toString());
            row.put("name", f.getName());
            row.put("size", size);
            row.put("ok", code != null);
            all.add(row);
        }
        tsv.close();
        c.close();
        decomp.dispose();

        all.sort((a, b) -> Long.compare((long) b.get("size"), (long) a.get("size")));

        StringBuilder json = new StringBuilder("{\n");
        json.append("  \"program\": ").append(j(currentProgram.getName())).append(",\n");
        json.append("  \"language\": ").append(j(currentProgram.getLanguageID().getIdAsString())).append(",\n");
        json.append("  \"compilerSpec\": ").append(j(currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString())).append(",\n");
        json.append("  \"imageBase\": ").append(j(currentProgram.getImageBase().toString())).append(",\n");
        json.append("  \"executableFormat\": ").append(j(currentProgram.getExecutableFormat())).append(",\n");
        json.append("  \"totalFunctions\": ").append(total).append(",\n");
        json.append("  \"decompiled\": ").append(decompiled).append(",\n");
        json.append("  \"failed\": ").append(failed).append(",\n");
        json.append("  \"timedOut\": ").append(timedOut).append(",\n");
        json.append("  \"skippedTinyOrExternal\": ").append(skipped).append(",\n");
        json.append("  \"largestFunctions\": [\n");
        int shown = Math.min(200, all.size());
        for (int i = 0; i < shown; i++) {
            Map<String, Object> r = all.get(i);
            json.append("    {\"entry\": ").append(j(r.get("entry").toString()))
                    .append(", \"name\": ").append(j(r.get("name").toString()))
                    .append(", \"size\": ").append(r.get("size"))
                    .append(", \"ok\": ").append(r.get("ok")).append("}")
                    .append(i < shown - 1 ? ",\n" : "\n");
        }
        json.append("  ]\n}\n");
        try (PrintWriter w = new PrintWriter(new File(outDir, "summary.json"), StandardCharsets.UTF_8)) {
            w.print(json);
        }
        println("EXPORT DONE: total=" + total + " decompiled=" + decompiled
                + " failed=" + failed + " -> " + outDir.getAbsolutePath());
    }

    /** 手写 JSON 字符串转义，不依赖 Ghidra 自带的第三方库 */
    private static String j(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            switch (ch) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (ch < 0x20) {
                        b.append(String.format("\\u%04x", (int) ch));
                    } else {
                        b.append(ch);
                    }
            }
        }
        return b.append('"').toString();
    }

    private static String clean(String s) {
        return s == null ? "" : s.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ');
    }
}
// 注：部分内容可能由AI生成
