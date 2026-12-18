import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.pcode.FunctionPrototype;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.LocalSymbolMap;

// Batch-decompiles a list of target VAs in a single headless Ghidra JVM invocation
// using a multithreaded ThreadLocal<DecompInterface> pool and exports structured
// JSON (`win2win.ghidra-batch-decomp.v1`).
//
// Script arguments:
//   args[0]: path to VA list file (manifest JSON, JSON array of VAs, or newline-separated hex VAs)
//   args[1]: path to output JSON file
//   args[2]: optional per-function decompile timeout in seconds (default: 30)
//   args[3]: optional worker thread count (default: WIN2WIN_GHIDRA_THREADS env var or min(8, max(2, cpus/2)))
//
// @category Win2Win
public class ExportGiantDecomp extends GhidraScript {
    private static final String OUTPUT_SCHEMA = "win2win.ghidra-batch-decomp.v1";
    private static final int DEFAULT_TIMEOUT_SECONDS = 30;
    private static final String THREADS_ENV_VAR = "WIN2WIN_GHIDRA_THREADS";

    private static int resolveThreadCount(String[] args) {
        if (args.length >= 4 && args[3] != null && !args[3].isBlank()) {
            return Math.max(1, Integer.parseInt(args[3].trim()));
        }
        String envVal = System.getenv(THREADS_ENV_VAR);
        if (envVal != null && !envVal.isBlank()) {
            try {
                return Math.max(1, Integer.parseInt(envVal.trim()));
            } catch (NumberFormatException ignored) {
                // Fall back to CPU-based default if env var is malformed.
            }
        }
        return Math.min(8, Math.max(2, Runtime.getRuntime().availableProcessors() / 2));
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2 || args.length > 4) {
            throw new IllegalArgumentException(
                "Expected <va_list_or_manifest> <output.json> [per_func_timeout_seconds] [threads]");
        }

        Path inputPath = Path.of(args[0]);
        Path outputPath = Path.of(args[1]);
        int timeoutSeconds = DEFAULT_TIMEOUT_SECONDS;
        if (args.length >= 3 && !args[2].isBlank()) {
            timeoutSeconds = Math.max(1, Integer.parseInt(args[2].trim()));
        }
        int requestedThreads = resolveThreadCount(args);

        List<Long> targetVas = loadTargetVas(inputPath);
        int totalTargets = targetVas.size();
        int workerThreads = Math.max(1, Math.min(requestedThreads, Math.max(1, totalTargets)));

        long startNanos = System.nanoTime();

        // Phase 1 (serial on main thread): resolve/create all Functions in currentProgram
        // before launching parallel DecompInterface workers so ProgramDB has zero write contention.
        Function[] resolvedFunctions = new Function[totalTargets];
        ConcurrentHashMap<Integer, JsonObject> resultsByIndex = new ConcurrentHashMap<>(totalTargets);
        List<Integer> decompileIndices = new ArrayList<>(totalTargets);

        for (int i = 0; i < totalTargets; i++) {
            if (monitor.isCancelled()) {
                break;
            }
            long va = targetVas.get(i);
            Function fn = resolveOrCreateFunction(va);
            if (fn == null) {
                resultsByIndex.put(i, buildNoFunctionReport(va));
            } else {
                resolvedFunctions[i] = fn;
                decompileIndices.add(i);
            }
        }

        // Phase 2 (parallel): each worker thread owns its own DecompInterface via ThreadLocal.
        ConcurrentLinkedQueue<DecompInterface> allDecompilers = new ConcurrentLinkedQueue<>();
        ThreadLocal<DecompInterface> threadDecompiler = new ThreadLocal<>();
        final int finalTimeoutSeconds = timeoutSeconds;

        ExecutorService pool = Executors.newFixedThreadPool(workerThreads);
        try {
            List<Future<?>> futures = new ArrayList<>(decompileIndices.size());
            for (final int idx : decompileIndices) {
                final long va = targetVas.get(idx);
                final Function fn = resolvedFunctions[idx];
                futures.add(pool.submit(() -> {
                    if (monitor.isCancelled()) {
                        return;
                    }
                    try {
                        DecompInterface decompiler = threadDecompiler.get();
                        if (decompiler == null) {
                            decompiler = createConfiguredDecompiler();
                            threadDecompiler.set(decompiler);
                            allDecompilers.add(decompiler);
                        }
                        JsonObject fnReport = decompileResolvedFunction(decompiler, va, fn, finalTimeoutSeconds);
                        resultsByIndex.put(idx, fnReport);
                    } catch (Throwable exc) {
                        resultsByIndex.put(idx, buildExceptionReport(va, fn, exc));
                    }
                }));
            }

            for (Future<?> f : futures) {
                f.get();
            }
        } finally {
            pool.shutdown();
            try {
                if (!pool.awaitTermination(60, TimeUnit.SECONDS)) {
                    pool.shutdownNow();
                }
            } catch (InterruptedException ie) {
                pool.shutdownNow();
                Thread.currentThread().interrupt();
            }
            for (DecompInterface d : allDecompilers) {
                try {
                    d.dispose();
                } catch (Exception ignored) {
                    // Best-effort cleanup of native decompiler process.
                }
            }
        }

        long elapsedMs = Math.max(1L, TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos));

        JsonArray exportedFunctions = new JsonArray();
        int decompiledCount = 0;
        int failedCount = 0;
        for (int i = 0; i < totalTargets; i++) {
            JsonObject fnReport = resultsByIndex.get(i);
            if (fnReport == null) {
                continue;
            }
            if ("ok".equals(fnReport.get("status").getAsString())) {
                decompiledCount++;
            } else {
                failedCount++;
            }
            exportedFunctions.add(fnReport);
        }

        double funcsPerSec = (exportedFunctions.size() * 1000.0) / elapsedMs;
        String imageHash = currentProgram.getExecutableSHA256();
        JsonObject report = new JsonObject();
        report.addProperty("schema", OUTPUT_SCHEMA);
        report.addProperty("tool_version", Application.getApplicationVersion());
        report.addProperty("program_name", currentProgram.getName());
        report.addProperty(
            "image_sha256",
            imageHash != null ? imageHash.toLowerCase(Locale.ROOT) : "");
        report.addProperty("timeout_seconds", timeoutSeconds);
        report.addProperty("threads", workerThreads);
        report.addProperty("elapsed_ms", elapsedMs);
        report.addProperty("count", exportedFunctions.size());
        report.addProperty("decompiled_count", decompiledCount);
        report.addProperty("failed_count", failedCount);
        report.add("functions", exportedFunctions);

        if (outputPath.getParent() != null) {
            Files.createDirectories(outputPath.getParent());
        }
        Files.writeString(
            outputPath,
            new GsonBuilder().serializeNulls().setPrettyPrinting().create().toJson(report) + "\n",
            StandardCharsets.UTF_8);
        println(String.format(
            Locale.ROOT,
            "ExportGiantDecomp: exported %d/%d functions (failed=%d, threads=%d, elapsed_ms=%d, %.2f funcs/s) to %s",
            decompiledCount,
            exportedFunctions.size(),
            failedCount,
            workerThreads,
            elapsedMs,
            funcsPerSec,
            outputPath));
    }

    private DecompInterface createConfiguredDecompiler() {
        DecompInterface decompiler = new DecompInterface();
        DecompileOptions options = new DecompileOptions();
        decompiler.setOptions(options);
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        decompiler.setSimplificationStyle("decompile");
        if (!decompiler.openProgram(currentProgram)) {
            String msg = decompiler.getLastMessage();
            decompiler.dispose();
            throw new IllegalStateException("Failed to open program in DecompInterface: " + msg);
        }
        return decompiler;
    }

    private Function resolveOrCreateFunction(long va) {
        Address addr = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(va);
        Function fn = getFunctionAt(addr);
        if (fn == null) {
            if (getInstructionAt(addr) == null) {
                DisassembleCommand disasm = new DisassembleCommand(addr, null, true);
                disasm.applyTo(currentProgram, monitor);
            }
            try {
                fn = createFunction(addr, null);
            } catch (Exception exc) {
                fn = getFunctionAt(addr);
            }
            if (fn == null) {
                fn = getFunctionContaining(addr);
                if (fn != null && !fn.getEntryPoint().equals(addr)) {
                    fn = null;
                }
            }
        }
        return fn;
    }

    private JsonObject buildNoFunctionReport(long va) {
        JsonObject obj = new JsonObject();
        obj.addProperty("va", String.format(Locale.ROOT, "0x%08x", va));
        obj.addProperty("name", String.format(Locale.ROOT, "FUN_%08x", va));
        obj.add("signature", JsonNull.INSTANCE);
        obj.addProperty("calling_convention", "unknown");
        obj.add("return_type", JsonNull.INSTANCE);
        obj.add("decompiled_c", JsonNull.INSTANCE);
        obj.add("callees", new JsonArray());
        obj.add("params", new JsonArray());
        obj.add("local_vars", new JsonArray());
        obj.addProperty("size", 0);
        obj.addProperty("status", "no_function");
        obj.addProperty("error", "could not disassemble or create function at VA");
        return obj;
    }

    private JsonObject buildExceptionReport(long va, Function fn, Throwable exc) {
        JsonObject obj = new JsonObject();
        obj.addProperty("va", String.format(Locale.ROOT, "0x%08x", va));
        obj.addProperty("name", fn != null ? fn.getName() : String.format(Locale.ROOT, "FUN_%08x", va));
        obj.add("signature", JsonNull.INSTANCE);
        obj.addProperty("calling_convention", "unknown");
        obj.add("return_type", JsonNull.INSTANCE);
        obj.add("decompiled_c", JsonNull.INSTANCE);
        obj.add("callees", new JsonArray());
        obj.add("params", new JsonArray());
        obj.add("local_vars", new JsonArray());
        obj.addProperty("size", (fn != null && fn.getBody() != null) ? fn.getBody().getNumAddresses() : 0L);
        obj.addProperty("status", "failed");
        String msg = exc != null ? exc.toString() : "unknown worker exception";
        obj.addProperty("error", msg);
        return obj;
    }

    private JsonObject decompileResolvedFunction(
            DecompInterface decompiler, long va, Function fn, int timeoutSeconds) {
        JsonObject obj = new JsonObject();
        obj.addProperty("va", String.format(Locale.ROOT, "0x%08x", va));
        obj.addProperty("name", fn.getName());
        obj.addProperty("size", fn.getBody() != null ? fn.getBody().getNumAddresses() : 0L);

        DecompileResults result = decompiler.decompileFunction(fn, timeoutSeconds, monitor);
        boolean ok = result != null && result.decompileCompleted() && result.getDecompiledFunction() != null;

        HighFunction highFn = ok ? result.getHighFunction() : null;
        FunctionPrototype proto = highFn != null ? highFn.getFunctionPrototype() : null;

        String callingConv = fn.getCallingConventionName();
        if (proto != null && proto.getModelName() != null && !proto.getModelName().isBlank()
                && !"unknown".equalsIgnoreCase(proto.getModelName())) {
            callingConv = proto.getModelName();
        }
        if (callingConv == null || callingConv.isBlank()) {
            callingConv = "unknown";
        }
        obj.addProperty("calling_convention", callingConv);

        String signature = fn.getSignature() != null ? fn.getSignature().getPrototypeString() : "";
        if (ok && result.getDecompiledFunction().getSignature() != null
                && !result.getDecompiledFunction().getSignature().isBlank()) {
            signature = result.getDecompiledFunction().getSignature().trim();
        }
        obj.addProperty("signature", signature);

        String returnType = "void";
        if (proto != null && proto.getReturnType() != null) {
            returnType = proto.getReturnType().getDisplayName();
        } else if (fn.getReturnType() != null) {
            returnType = fn.getReturnType().getDisplayName();
        }
        obj.addProperty("return_type", returnType);

        // Callees
        JsonArray calleesArr = new JsonArray();
        try {
            List<Function> calledList = new ArrayList<>(fn.getCalledFunctions(monitor));
            calledList.sort(Comparator.comparingLong(f -> f.getEntryPoint().getOffset()));
            for (Function callee : calledList) {
                JsonObject c = new JsonObject();
                c.addProperty("va", String.format(Locale.ROOT, "0x%08x", callee.getEntryPoint().getOffset()));
                c.addProperty("name", callee.getName());
                calleesArr.add(c);
            }
        } catch (Exception ignored) {
            // Leave callees empty if listing lookup fails
        }
        obj.add("callees", calleesArr);

        // Parameters (prefer decompiler-inferred HighFunction prototype)
        JsonArray paramsArr = new JsonArray();
        if (proto != null && proto.getNumParams() > 0) {
            for (int i = 0; i < proto.getNumParams(); i++) {
                HighSymbol sym = proto.getParam(i);
                JsonObject p = new JsonObject();
                p.addProperty("name", sym != null ? sym.getName() : ("param_" + (i + 1)));
                p.addProperty(
                    "type",
                    (sym != null && sym.getDataType() != null)
                        ? sym.getDataType().getDisplayName()
                        : "undefined4");
                String storage = "";
                if (sym != null && sym.getStorage() != null) {
                    storage = sym.getStorage().toString();
                }
                p.addProperty("storage", storage);
                paramsArr.add(p);
            }
        } else {
            for (Parameter param : fn.getParameters()) {
                JsonObject p = new JsonObject();
                p.addProperty("name", param.getName());
                p.addProperty(
                    "type",
                    param.getDataType() != null ? param.getDataType().getDisplayName() : "undefined4");
                p.addProperty(
                    "storage",
                    param.getVariableStorage() != null ? param.getVariableStorage().toString() : "");
                paramsArr.add(p);
            }
        }
        obj.add("params", paramsArr);

        // Local variables
        JsonArray localsArr = new JsonArray();
        if (highFn != null && highFn.getLocalSymbolMap() != null) {
            LocalSymbolMap symMap = highFn.getLocalSymbolMap();
            Iterator<HighSymbol> it = symMap.getSymbols();
            while (it.hasNext()) {
                HighSymbol sym = it.next();
                if (sym == null || sym.isParameter()) {
                    continue;
                }
                JsonObject lv = new JsonObject();
                lv.addProperty("name", sym.getName());
                lv.addProperty(
                    "type",
                    sym.getDataType() != null ? sym.getDataType().getDisplayName() : "undefined4");
                localsArr.add(lv);
            }
        } else {
            for (Variable v : fn.getLocalVariables()) {
                JsonObject lv = new JsonObject();
                lv.addProperty("name", v.getName());
                lv.addProperty(
                    "type",
                    v.getDataType() != null ? v.getDataType().getDisplayName() : "undefined4");
                localsArr.add(lv);
            }
        }
        obj.add("local_vars", localsArr);

        if (ok) {
            obj.addProperty("decompiled_c", result.getDecompiledFunction().getC());
            obj.addProperty("status", "ok");
            obj.add("error", JsonNull.INSTANCE);
        } else {
            obj.add("decompiled_c", JsonNull.INSTANCE);
            obj.addProperty("status", "failed");
            String err = (result == null) ? "decompiler returned null" : result.getErrorMessage();
            obj.addProperty("error", (err == null || err.isBlank()) ? "decompilation failed" : err.trim());
        }
        return obj;
    }

    private List<Long> loadTargetVas(Path path) throws Exception {
        String raw = Files.readString(path, StandardCharsets.UTF_8).trim();
        Set<Long> vas = new LinkedHashSet<>();
        if (raw.isEmpty()) {
            return new ArrayList<>(vas);
        }
        if (raw.startsWith("{") || raw.startsWith("[")) {
            JsonElement root = JsonParser.parseString(raw);
            if (root.isJsonArray()) {
                extractVasFromArray(root.getAsJsonArray(), vas);
            } else if (root.isJsonObject()) {
                JsonObject obj = root.getAsJsonObject();
                if (obj.has("functions") && obj.get("functions").isJsonArray()) {
                    extractVasFromArray(obj.getAsJsonArray("functions"), vas);
                } else if (obj.has("vas") && obj.get("vas").isJsonArray()) {
                    extractVasFromArray(obj.getAsJsonArray("vas"), vas);
                }
            }
        } else {
            for (String line : raw.split("\\R")) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.startsWith("//")) {
                    continue;
                }
                String token = trimmed.split("\\s+")[0];
                vas.add(parseVa(token));
            }
        }
        return new ArrayList<>(vas);
    }

    private void extractVasFromArray(JsonArray arr, Set<Long> out) {
        for (JsonElement elem : arr) {
            if (elem.isJsonPrimitive()) {
                out.add(parseVa(elem.getAsString()));
            } else if (elem.isJsonObject()) {
                JsonObject item = elem.getAsJsonObject();
                if (item.has("va") && !item.get("va").isJsonNull()) {
                    out.add(parseVa(item.get("va").getAsString()));
                } else if (item.has("entry") && !item.get("entry").isJsonNull()) {
                    out.add(parseVa(item.get("entry").getAsString()));
                }
            }
        }
    }

    private long parseVa(String token) {
        String s = token.trim();
        if (s.startsWith("0x") || s.startsWith("0X")) {
            return Long.parseUnsignedLong(s.substring(2), 16);
        }
        return Long.parseUnsignedLong(s, 10);
    }
}
