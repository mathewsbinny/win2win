import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.BooleanDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.FloatDataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.LongLongDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.ShortDataType;
import ghidra.program.model.data.SignedByteDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.UnsignedCharDataType;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.program.model.data.UnsignedLongLongDataType;
import ghidra.program.model.data.UnsignedShortDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;

// Imports a declarative win2win.module-recovery-plan.v1 plan, applies structs,
// labels, and function signatures, and decompiles every function in the module.
// @category Win2Win
public class RecoverModule extends GhidraScript {
    private static final String EXPECTED_SCHEMA = "win2win.module-recovery-plan.v1";
    private static final int DECOMPILE_TIMEOUT_SECONDS = 60;

    @Override
    protected void run() throws Exception {
        var args = getScriptArgs();
        if (args.length != 2) {
            throw new IllegalArgumentException("Expected <plan.json> and <decompiler.json> output path");
        }

        JsonObject plan;
        try (Reader reader = Files.newBufferedReader(Path.of(args[0]))) {
            plan = JsonParser.parseReader(reader).getAsJsonObject();
        }

        if (!plan.has("schema") || !EXPECTED_SCHEMA.equals(plan.get("schema").getAsString())) {
            throw new IllegalArgumentException("Expected recovery plan schema " + EXPECTED_SCHEMA);
        }

        var imageHash = currentProgram.getExecutableSHA256();
        var expectedHash = plan.get("image_sha256").getAsString();
        if (imageHash == null || !imageHash.equalsIgnoreCase(expectedHash)) {
            throw new IllegalArgumentException(
                "Imported PE SHA-256 (" + imageHash + ") does not match plan (" + expectedHash + ")");
        }

        var moduleName = plan.get("module").getAsString();
        var structTypes = registerStructs(plan);
        applyVtableSymbols(plan);
        applyGlobals(plan, structTypes);

        var recoveredFunctions = new ArrayList<RecoveredFunction>();
        for (var item : plan.getAsJsonArray("functions")) {
            var fnSpec = item.getAsJsonObject();
            var function = applyFunction(fnSpec, structTypes);
            recoveredFunctions.add(new RecoveredFunction(fnSpec.get("name").getAsString(), function));
            if (fnSpec.has("direct_calls") && !fnSpec.get("direct_calls").isJsonNull()) {
                verifyDirectCalls(fnSpec.getAsJsonArray("direct_calls"));
            }
        }
        if (plan.has("direct_calls") && !plan.get("direct_calls").isJsonNull()) {
            verifyDirectCalls(plan.getAsJsonArray("direct_calls"));
        }

        var decompiler = new DecompInterface();
        try {
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException(decompiler.getLastMessage());
            }
            var candidates = new JsonArray();
            for (var recovered : recoveredFunctions) {
                var function = recovered.function;
                var result = decompiler.decompileFunction(function, DECOMPILE_TIMEOUT_SECONDS, monitor);
                var candidate = new JsonObject();
                candidate.addProperty("entry", function.getEntryPoint().getOffset());
                candidate.addProperty("name", recovered.name);
                candidate.addProperty("signature", function.getSignature().getPrototypeString());
                boolean ok = result != null && result.decompileCompleted() && result.getDecompiledFunction() != null;
                candidate.addProperty("decompiled", ok);
                if (ok) {
                    candidate.addProperty("candidate_c", result.getDecompiledFunction().getC());
                    candidate.add("reason", JsonNull.INSTANCE);
                } else {
                    candidate.add("candidate_c", JsonNull.INSTANCE);
                    String reason = result == null ? "decompiler returned null result" : result.getErrorMessage();
                    candidate.addProperty("reason", reason == null || reason.isEmpty() ? "decompilation failed" : reason);
                }
                candidates.add(candidate);
            }

            var report = new JsonObject();
            report.addProperty("tool_version", Application.getApplicationVersion());
            report.addProperty("image_sha256", imageHash.toLowerCase(Locale.ROOT));
            report.addProperty("module", moduleName);
            report.add("candidates", candidates);
            Files.writeString(
                Path.of(args[1]),
                new GsonBuilder().serializeNulls().setPrettyPrinting().create().toJson(report) + "\n");
        } finally {
            decompiler.dispose();
        }
    }

    private Map<String, DataType> registerStructs(JsonObject plan) {
        var manager = currentProgram.getDataTypeManager();
        var structsByName = new LinkedHashMap<String, DataType>();
        if (!plan.has("structs") || plan.get("structs").isJsonNull()) {
            return structsByName;
        }

        var structArray = plan.getAsJsonArray("structs");
        var builders = new LinkedHashMap<String, StructureDataType>();

        // Pass 1: register all struct shells so self-referential and cross-struct pointers resolve.
        for (var item : structArray) {
            var spec = item.getAsJsonObject();
            var name = spec.get("name").getAsString();
            int size = parseInt(spec.get("size"));
            var layout = new StructureDataType(name, size, manager);
            var added = manager.addDataType(layout, DataTypeConflictHandler.REPLACE_HANDLER);
            builders.put(name, layout);
            structsByName.put(name, added);
        }

        // Pass 2: populate all struct fields and commit the final layouts.
        for (var item : structArray) {
            var spec = item.getAsJsonObject();
            var name = spec.get("name").getAsString();
            var layout = builders.get(name);
            if (spec.has("fields") && !spec.get("fields").isJsonNull()) {
                for (var fieldElem : spec.getAsJsonArray("fields")) {
                    var field = fieldElem.getAsJsonObject();
                    int offset = parseInt(field.get("offset"));
                    int size = parseInt(field.get("size"));
                    var fieldName = field.get("name").getAsString();
                    var kind = field.has("kind") && !field.get("kind").isJsonNull()
                        ? field.get("kind").getAsString()
                        : "scalar";
                    var typeSpec = field.has("type") && !field.get("type").isJsonNull()
                        ? field.get("type").getAsString()
                        : null;
                    DataType fieldType = resolveFieldType(typeSpec, kind, size, structsByName, manager);
                    layout.replaceAtOffset(offset, fieldType, size, fieldName, kind);
                }
            }
            var committed = manager.addDataType(layout, DataTypeConflictHandler.REPLACE_HANDLER);
            structsByName.put(name, committed);
        }

        return structsByName;
    }

    private DataType resolveFieldType(
            String typeSpec,
            String kind,
            int size,
            Map<String, DataType> structs,
            DataTypeManager manager) {
        if ("opaque".equalsIgnoreCase(kind)) {
            return new ArrayDataType(ByteDataType.dataType, size, 1);
        }
        if (typeSpec != null && !typeSpec.isBlank()) {
            return resolveType(typeSpec, structs, manager);
        }
        String normalizedKind = kind == null ? "" : kind.trim().toLowerCase(Locale.ROOT);
        return switch (normalizedKind) {
            case "bool" -> BooleanDataType.dataType;
            case "i8", "int8", "schar" -> SignedByteDataType.dataType;
            case "char" -> CharDataType.dataType;
            case "u8", "uint8", "byte", "uchar" -> UnsignedCharDataType.dataType;
            case "i16", "int16", "short" -> ShortDataType.dataType;
            case "u16", "uint16", "ushort" -> UnsignedShortDataType.dataType;
            case "i32", "int32", "int" -> IntegerDataType.dataType;
            case "u32", "uint32", "uint", "vtable" -> UnsignedIntegerDataType.dataType;
            case "i64", "int64" -> LongLongDataType.dataType;
            case "u64", "uint64" -> UnsignedLongLongDataType.dataType;
            case "f32", "float" -> FloatDataType.dataType;
            case "f64", "double" -> DoubleDataType.dataType;
            case "pointer", "ptr" -> new PointerDataType(VoidDataType.dataType, manager);
            default -> switch (size) {
                case 1 -> ByteDataType.dataType;
                case 2 -> UnsignedShortDataType.dataType;
                case 4 -> UnsignedIntegerDataType.dataType;
                case 8 -> UnsignedLongLongDataType.dataType;
                default -> new ArrayDataType(ByteDataType.dataType, size, 1);
            };
        };
    }

    private DataType resolveType(String rawType, Map<String, DataType> structs, DataTypeManager manager) {
        String type = rawType.trim();
        while (type.startsWith("const ") || type.startsWith("volatile ") || type.startsWith("struct ")) {
            if (type.startsWith("const ")) {
                type = type.substring(6).trim();
            } else if (type.startsWith("volatile ")) {
                type = type.substring(9).trim();
            } else if (type.startsWith("struct ")) {
                type = type.substring(7).trim();
            }
        }
        if (type.endsWith("*")) {
            String inner = type.substring(0, type.length() - 1).trim();
            while (inner.endsWith(" const") || inner.endsWith(" volatile")) {
                if (inner.endsWith(" const")) {
                    inner = inner.substring(0, inner.length() - 6).trim();
                } else {
                    inner = inner.substring(0, inner.length() - 9).trim();
                }
            }
            return new PointerDataType(resolveType(inner, structs, manager), manager);
        }
        if (type.startsWith("std::")) {
            type = type.substring(5).trim();
        }
        if (structs.containsKey(type)) {
            return structs.get(type);
        }
        String normalized = type.replaceAll("\\s+", " ").toLowerCase(Locale.ROOT);
        return switch (normalized) {
            case "void" -> VoidDataType.dataType;
            case "bool" -> BooleanDataType.dataType;
            case "char" -> CharDataType.dataType;
            case "signed char", "int8_t", "i8" -> SignedByteDataType.dataType;
            case "unsigned char", "uint8_t", "u8", "byte", "uchar" -> UnsignedCharDataType.dataType;
            case "short", "short int", "int16_t", "i16" -> ShortDataType.dataType;
            case "unsigned short", "unsigned short int", "uint16_t", "u16", "ushort" -> UnsignedShortDataType.dataType;
            case "int", "signed", "signed int", "long", "long int", "int32_t", "i32" -> IntegerDataType.dataType;
            case "unsigned", "unsigned int", "unsigned long", "unsigned long int", "uint32_t", "u32", "uint", "dword" ->
                UnsignedIntegerDataType.dataType;
            case "long long", "long long int", "int64_t", "i64" -> LongLongDataType.dataType;
            case "unsigned long long", "unsigned long long int", "uint64_t", "u64", "qword" ->
                UnsignedLongLongDataType.dataType;
            case "float", "f32" -> FloatDataType.dataType;
            case "double", "f64" -> DoubleDataType.dataType;
            default -> throw new IllegalArgumentException("Unsupported type in recovery plan: " + rawType);
        };
    }

    private void applyVtableSymbols(JsonObject plan) throws Exception {
        if (!plan.has("vtable_symbols") || plan.get("vtable_symbols").isJsonNull()) {
            return;
        }
        var element = plan.get("vtable_symbols");
        if (element.isJsonObject()) {
            for (var entry : element.getAsJsonObject().entrySet()) {
                var table = entry.getValue().getAsJsonObject();
                var address = toAddr(parseLong(table.get("address")));
                var className = table.has("class")
                    ? table.get("class").getAsString()
                    : entry.getKey().split("::")[0];
                var label = table.has("symbol")
                    ? table.get("symbol").getAsString()
                    : "guest_vtable_" + className;
                ensureLabel(address, label);
            }
        } else if (element.isJsonArray()) {
            for (var item : element.getAsJsonArray()) {
                var table = item.getAsJsonObject();
                var address = toAddr(parseLong(table.get("address")));
                var className = table.get("class").getAsString();
                var label = table.has("symbol")
                    ? table.get("symbol").getAsString()
                    : "guest_vtable_" + className;
                ensureLabel(address, label);
            }
        }
    }

    private void applyGlobals(JsonObject plan, Map<String, DataType> structs) throws Exception {
        if (!plan.has("globals") || plan.get("globals").isJsonNull()) {
            return;
        }
        var element = plan.get("globals");
        if (element.isJsonObject()) {
            for (var entry : element.getAsJsonObject().entrySet()) {
                var spec = entry.getValue().getAsJsonObject();
                var address = toAddr(parseLong(spec.get("address")));
                ensureLabel(address, entry.getKey());
            }
        } else if (element.isJsonArray()) {
            for (var item : element.getAsJsonArray()) {
                var spec = item.getAsJsonObject();
                var address = toAddr(parseLong(spec.get("address")));
                var name = spec.get("name").getAsString();
                ensureLabel(address, name);
            }
        }
    }

    private void ensureLabel(Address address, String name) throws Exception {
        var symbolTable = currentProgram.getSymbolTable();
        for (Symbol existing : symbolTable.getSymbols(address)) {
            if (existing.getName().equals(name)) {
                existing.setPrimary();
                return;
            }
        }
        symbolTable.createLabel(address, name, SourceType.USER_DEFINED);
    }

    private Function applyFunction(JsonObject fnSpec, Map<String, DataType> structs) throws Exception {
        var manager = currentProgram.getDataTypeManager();
        var start = toAddr(parseLong(fnSpec.get("entry")));
        int length = parseInt(fnSpec.get("bytes"));
        var end = start.add(length - 1);
        var range = new AddressSet(start, end);
        var name = fnSpec.get("name").getAsString();
        var callingConvention = fnSpec.has("calling_convention") && !fnSpec.get("calling_convention").isJsonNull()
            ? fnSpec.get("calling_convention").getAsString()
            : "__cdecl";

        if (getInstructionAt(start) == null) {
            var command = new DisassembleCommand(start, range, true);
            if (!command.applyTo(currentProgram, monitor)) {
                throw new IllegalStateException("Disassembly failed at " + start + ": " + command.getStatusMsg());
            }
        }

        var functionManager = currentProgram.getFunctionManager();
        var function = functionManager.getFunctionAt(start);
        if (function == null) {
            function = functionManager.createFunction(name, start, range, SourceType.USER_DEFINED);
        } else if (!name.equals(function.getName())) {
            function.setName(name, SourceType.USER_DEFINED);
        }

        var returnTypeName = fnSpec.has("return_type") && !fnSpec.get("return_type").isJsonNull()
            ? fnSpec.get("return_type").getAsString()
            : "void";
        var returnType = resolveType(returnTypeName, structs, manager);
        var returnParam = new ReturnParameterImpl(returnType, currentProgram);

        var params = new ArrayList<Parameter>();
        if (fnSpec.has("params") && !fnSpec.get("params").isJsonNull()) {
            for (var paramElem : fnSpec.getAsJsonArray("params")) {
                var paramSpec = paramElem.getAsJsonObject();
                var paramName = paramSpec.get("name").getAsString();
                var paramType = resolveType(paramSpec.get("type").getAsString(), structs, manager);
                params.add(new ParameterImpl(paramName, paramType, currentProgram));
            }
        }

        function.updateFunction(
            callingConvention,
            returnParam,
            params,
            Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
            true,
            SourceType.USER_DEFINED);
        return function;
    }

    private void verifyDirectCalls(JsonArray calls) {
        for (var claim : calls) {
            var call = claim.getAsJsonObject();
            var source = toAddr(parseLong(call.get("source")));
            var target = toAddr(parseLong(call.get("target")));
            var op = getInstructionAt(source);
            if (op == null || !op.getFlowType().isCall()
                    || op.getFlows().length != 1 || !op.getFlows()[0].equals(target)) {
                throw new IllegalStateException("Decoded call differs from the pinned evidence at " + source);
            }
        }
    }

    private static long parseLong(JsonElement elem) {
        if (elem.isJsonPrimitive() && elem.getAsJsonPrimitive().isString()) {
            return Long.decode(elem.getAsString().trim());
        }
        return elem.getAsLong();
    }

    private static int parseInt(JsonElement elem) {
        return Math.toIntExact(parseLong(elem));
    }

    private record RecoveredFunction(String name, Function function) {}
}
