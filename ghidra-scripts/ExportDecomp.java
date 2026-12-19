import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import com.google.gson.GsonBuilder;

import java.io.File;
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
 *   functions.tsv   入口地址 / 大小 / 签名 / 是否有反编译结果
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

        tsv.println("entry\tsize\tflags\tsignature");
        c.println("/* program: " + currentProgram.getName()
                + " | language: " + currentProgram.getLanguageID().getIdAsString()
                + " | compiler: " + currentProgram.getCompilerSpec().getCompilerSpecID()
                + " */\n");

        long total = 0, decompiled = 0, tooSmall = 0, failed = 0, timedOut = 0;
        List<Map<String, Object>> biggest = new ArrayList<>();

        for (Function f : fm.getFunctions(true)) {
            total++;
            long size = f.getBody().getNumAddresses();
            boolean skip = f.isExternal() || f.isThunk() || size < minBytes;
            if (skip && (f.isExternal() || f.isThunk())) {
                tooSmall++;
            }
            if (skip) {
                tsv.println(f.getEntryPoint() + "\t" + size + "\t"
                        + (f.isExternal() ? "ext " : f.isThunk() ? "thunk " : "tiny ")
                        + "\t" + clean(f.getSignature().toString()));
                continue;
            }

            DecompileResults res = decomp.decompileFunction(f, timeoutSec, monitor);
            String code = null;
            if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                code = res.getDecompiledFunction().getC();
                decompiled++;
            } else {
                failed++;
                String msg = res == null ? "" : String.valueOf(res.getErrorMessage());
                if (res != null && !res.isTimedOut()) timedOut += 0;
                timedOut += (res != null && res.isTimedOut()) ? 1 : 0;
                println("FAIL " + f.getEntryPoint() + " " + f.getName() + ": " + msg);
            }

            String flags = code != null ? "ok" : "fail";
            tsv.println(f.getEntryPoint() + "\t" + size + "\t" + flags + "\t"
                    + clean(f.getSignature().toString()));

            c.println("\n/* ===== " + f.getName() + " @ " + f.getEntryPoint()
                    + " (" + size + " bytes) ===== */");
            c.println(code != null ? code : "/* 反编译失败 */");

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("entry", f.getEntryPoint().toString());
            row.put("name", f.getName());
            row.put("size", size);
            row.put("ok", code != null);
            biggest.add(row);
        }
        tsv.close();
        c.close();
        decomp.dispose();

        biggest.sort((a, b) -> Long.compare((long) b.get("size"), (long) a.get("size"))));
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("program", currentProgram.getName());
        summary.put("language", currentProgram.getLanguageID().getIdAsString());
        summary.put("compilerSpec", currentProgram.getCompilerSpec().getCompilerSpecID());
        summary.put("imageBase", currentProgram.getImageBase().toString());
        summary.put("executableFormat", currentProgram.getExecutableFormat());
        summary.put("totalFunctions", total);
        summary.put("decompiled", decompiled);
        summary.put("failed", failed);
        summary.put("timedOut", timedOut);
        summary.put("skippedTinyOrExternal", tooSmall);
        summary.put("largestFunctions", biggest.subList(0, Math.min(200, biggest.size())));

        try (PrintWriter w = new PrintWriter(new File(outDir, "summary.json"), StandardCharsets.UTF_8)) {
            w.println(new GsonBuilder().setPrettyPrinting().create().toJson(summary));
        }
        println("EXPORT DONE: total=" + total + " decompiled=" + decompiled
                + " failed=" + failed + " -> " + outDir.getAbsolutePath());
    }

    private static String clean(String s) {
        return s == null ? "" : s.replace('\t', ' ').replace('\n', ' ');
    }
}
// 注：部分内容可能由AI生成
