import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.program.model.data.UnsignedShortDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.symbol.SourceType;

// Imports verified i386 constructor boundaries and layout before producing candidate C.
// @category Win2Win
public class RecoverConstructors extends GhidraScript {
    @Override
    protected void run() throws Exception {
        var args = getScriptArgs();
        if (args.length != 2) throw new IllegalArgumentException("Expected a recovery plan and output path");
        JsonObject record;
        try (Reader reader = Files.newBufferedReader(Path.of(args[0]))) {
            record = JsonParser.parseReader(reader).getAsJsonObject();
        }
        var imageHash = currentProgram.getExecutableSHA256();
        if (!imageHash.equalsIgnoreCase(record.get("image_sha256").getAsString()))
            throw new IllegalArgumentException("Imported PE does not match the verified recovery record");

        DataType objectPointer = makeLayout(record.getAsJsonObject("object"));
        if (record.has("vtable_symbols")) {
            for (var symbol : record.getAsJsonObject("vtable_symbols").entrySet()) {
                var table = symbol.getValue().getAsJsonObject();
                var address = toAddr(table.get("address").getAsLong());
                var name = "guest_vtable_" + table.get("class").getAsString();
                currentProgram.getSymbolTable().createLabel(address, name, SourceType.USER_DEFINED);
            }
        }
        var functions = new ArrayList<Function>();
        for (var item : record.getAsJsonArray("bodies")) {
            var body = item.getAsJsonObject();
            var start = toAddr(body.get("entry").getAsLong());
            var end = start.add(body.get("bytes").getAsInt() - 1);
            var range = new AddressSet(start, end);
            var command = new DisassembleCommand(start, range, true);
            if (!command.applyTo(currentProgram, monitor))
                throw new IllegalStateException(command.getStatusMsg());
            var function = currentProgram.getFunctionManager().createFunction("recovered_" + start, start, range,
                                                                              SourceType.USER_DEFINED);
            function.updateFunction("__thiscall",
                new ReturnParameterImpl(objectPointer, currentProgram.getRegister("EAX"), currentProgram),
                List.of(new ParameterImpl("self", objectPointer, currentProgram.getRegister("ECX"), currentProgram),
                        new ParameterImpl("argument", UnsignedIntegerDataType.dataType, 4, currentProgram)),
                Function.FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.USER_DEFINED);
            functions.add(function);
        }
        for (var claim : record.getAsJsonArray("direct_calls")) {
            var call = claim.getAsJsonObject();
            var source = toAddr(call.get("source").getAsLong());
            var target = toAddr(call.get("target").getAsLong());
            var op = getInstructionAt(source);
            if (op == null || !op.getFlowType().isCall() ||
                op.getFlows().length != 1 || !op.getFlows()[0].equals(target))
                throw new IllegalStateException("Decoded call differs from the pinned evidence at " + source);
        }

        var decompiler = new DecompInterface();
        try {
            if (!decompiler.openProgram(currentProgram))
                throw new IllegalStateException(decompiler.getLastMessage());
            var candidates = new JsonArray();
            for (var function : functions) {
                var result = decompiler.decompileFunction(function, 30, monitor);
                var candidate = new JsonObject();
                candidate.addProperty("entry", function.getEntryPoint().getOffset());
                candidate.addProperty("signature", function.getSignature().getPrototypeString());
                candidate.addProperty("decompiled", result.decompileCompleted());
                if (result.decompileCompleted() && result.getDecompiledFunction() != null)
                    candidate.addProperty("candidate_c", result.getDecompiledFunction().getC());
                else
                    candidate.addProperty("reason", result.getErrorMessage());
                candidates.add(candidate);
            }
            var report = new JsonObject();
            report.addProperty("tool_version", Application.getApplicationVersion());
            report.addProperty("image_sha256", imageHash);
            report.add("candidates", candidates);
            Files.writeString(Path.of(args[1]), new GsonBuilder().setPrettyPrinting().create().toJson(report) + "\n");
        } finally {
            decompiler.dispose();
        }
    }

    private DataType makeLayout(JsonObject object) {
        var manager = currentProgram.getDataTypeManager();
        var layout = new StructureDataType(object.get("name").getAsString(), object.get("size").getAsInt(), manager);
        for (var item : object.getAsJsonArray("fields")) {
            var field = item.getAsJsonObject();
            int size = field.get("size").getAsInt();
            var kind = field.get("kind").getAsString();
            DataType type = kind.equals("opaque")
                ? new ArrayDataType(ByteDataType.dataType, size, 1)
                : switch (size) {
                    case 1 -> ByteDataType.dataType;
                    case 2 -> UnsignedShortDataType.dataType;
                    case 4 -> UnsignedIntegerDataType.dataType;
                    default -> throw new IllegalArgumentException("Unsupported layout field width " + size);
                };
            layout.replaceAtOffset(field.get("offset").getAsInt(), type, size, field.get("name").getAsString(), kind);
        }
        return new PointerDataType(manager.addDataType(layout, DataTypeConflictHandler.KEEP_HANDLER), manager);
    }
}
