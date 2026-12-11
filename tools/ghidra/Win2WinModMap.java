// Import Win2Win candidates and export explicitly reviewed PE32 symbols.
// @category Win2Win

import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;

import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;

public class Win2WinModMap extends GhidraScript {
    private static final String CANDIDATE = "Win2Win Candidate";
    private static final String REVIEWED = "Win2Win Reviewed";
    private static final long MAX_RVA = 0xffffffffL;

    private record Candidate(Address address, long rva, String status) { }

    @Override
    public void run() throws Exception {
        String hash = executableHash();
        String[] args = getScriptArgs();
        Path receipt = null;
        if (args.length >= 2 && "status-file".equals(args[0])) {
            receipt = Path.of(args[1]);
            args = Arrays.copyOfRange(args, 2, args.length);
            if (Files.exists(receipt)) {
                throw new IllegalArgumentException("status file already exists");
            }
        }
        String action = args.length == 0 && !isRunningHeadless()
            ? askChoice("Win2Win mod map", "Action", List.of("import", "review", "export"), "import")
            : args.length == 0 ? "" : args[0];
        switch (action) {
            case "import" -> importCandidates(fileArgument(args, "Open Win2Win mod map", "Open"), hash);
            case "review" -> {
                if (args.length == 0) {
                    review(currentAddress, askString("Review Win2Win symbol", "Evidence note"));
                }
                else if (args.length == 3) {
                    long rva = Long.parseUnsignedLong(args[1].replaceFirst("^0[xX]", ""), 16);
                    review(address(rva), args[2]);
                }
                else {
                    throw new IllegalArgumentException("usage: review <hex-rva> <evidence-note>");
                }
            }
            case "export" -> exportReviewed(fileArgument(args, "Save Win2Win symbols", "Save"), hash);
            default -> throw new IllegalArgumentException("usage: import <map.json>, " +
                "review <hex-rva> <evidence-note>, or export <symbols.json>");
        }
        if (receipt != null) {
            Files.writeString(receipt, action + "\n", StandardOpenOption.CREATE_NEW);
        }
    }

    private Path fileArgument(String[] args, String title, String button) throws Exception {
        if (args.length == 0) {
            return askFile(title, button).toPath();
        }
        if (args.length != 2) {
            throw new IllegalArgumentException("expected one JSON path for " + args[0]);
        }
        return Path.of(args[1]);
    }

    private String executableHash() {
        if (currentProgram == null ||
            !currentProgram.getLanguageID().toString().startsWith("x86:LE:32:") ||
            !"Portable Executable (PE)".equals(currentProgram.getExecutableFormat())) {
            throw new IllegalArgumentException("open an x86 PE32 program in Ghidra");
        }
        String hash = currentProgram.getExecutableSHA256();
        if (hash == null || !hash.matches("[0-9a-fA-F]{64}")) {
            throw new IllegalArgumentException("the Ghidra program has no original executable SHA-256");
        }
        return hash.toLowerCase(Locale.ROOT);
    }

    private Address address(long rva) throws Exception {
        if (rva < 0 || rva > MAX_RVA) {
            throw new IllegalArgumentException("RVA is outside the 32-bit image range");
        }
        return currentProgram.getImageBase().addNoWrap(rva);
    }

    private long rva(Address address) {
        Address base = currentProgram.getImageBase();
        if (address == null || !address.getAddressSpace().equals(base.getAddressSpace()) ||
            !currentProgram.getMemory().contains(address)) {
            throw new IllegalArgumentException("symbol is outside the loaded image");
        }
        long rva = address.subtract(base);
        if (rva < 0 || rva > MAX_RVA) {
            throw new IllegalArgumentException("symbol is outside the 32-bit image range");
        }
        return rva;
    }

    private void importCandidates(Path path, String hash) throws Exception {
        JsonObject map;
        try (Reader reader = Files.newBufferedReader(path)) {
            map = JsonParser.parseReader(reader).getAsJsonObject();
        }
        if (!"win2win.mod-map.v1".equals(map.get("schema").getAsString())) {
            throw new IllegalArgumentException("expected win2win.mod-map.v1");
        }
        JsonObject image = map.getAsJsonObject("image");
        if (!"i386".equals(image.get("machine").getAsString()) ||
            !hash.equalsIgnoreCase(image.get("sha256").getAsString())) {
            throw new IllegalArgumentException("mod map does not match the loaded executable SHA-256 and machine");
        }
        long size = image.get("size").getAsBigDecimal().longValueExact();
        if (size <= 0 || size > MAX_RVA) {
            throw new IllegalArgumentException("invalid PE image size");
        }

        List<Candidate> candidates = new ArrayList<>();
        var seen = new HashSet<Long>();
        int skipped = 0;
        for (JsonElement element : map.getAsJsonArray("functions")) {
            monitor.checkCancelled();
            JsonObject row = element.getAsJsonObject();
            long rva = row.get("rva").getAsBigDecimal().longValueExact();
            if (rva < 0 || rva >= size || !seen.add(rva)) {
                throw new IllegalArgumentException("out-of-range or duplicate candidate RVA: " + rva);
            }
            Address address = address(rva);
            var block = currentProgram.getMemory().getBlock(address);
            if (block == null || !block.isExecute()) {
                skipped++;
                continue;
            }
            candidates.add(new Candidate(address, rva, row.get("translation_status").getAsString()));
        }

        int transaction = currentProgram.startTransaction("Import Win2Win candidates");
        boolean commit = false;
        int labels = 0;
        try {
            for (Candidate row : candidates) {
                monitor.checkCancelled();
                currentProgram.getBookmarkManager().setBookmark(row.address(), BookmarkType.ANALYSIS,
                    CANDIDATE, "RVA 0x%x | %s".formatted(row.rva(), row.status()));
                if (currentProgram.getSymbolTable().getPrimarySymbol(row.address()) == null) {
                    currentProgram.getSymbolTable().createLabel(row.address(),
                        "win2win_candidate_%08x".formatted(row.rva()), SourceType.ANALYSIS);
                    labels++;
                }
            }
            commit = true;
        }
        finally {
            currentProgram.endTransaction(transaction, commit);
        }
        println("Win2Win candidates: %d bookmarked, %d new labels, %d non-executable or unmapped".formatted(
            candidates.size(), labels, skipped));
    }

    private static boolean reviewedName(Symbol symbol) {
        return symbol != null && (symbol.getSource() == SourceType.USER_DEFINED ||
            symbol.getSource() == SourceType.IMPORTED);
    }

    private JsonObject annotation(Address address, String evidence) {
        long rva = rva(address);
        if (evidence == null || evidence.isBlank()) {
            throw new IllegalArgumentException("review evidence must be nonempty");
        }
        Function function = currentProgram.getFunctionManager().getFunctionAt(address);
        Data data = currentProgram.getListing().getDefinedDataAt(address);
        Symbol name = function == null ? currentProgram.getSymbolTable().getPrimarySymbol(address)
            : function.getSymbol();
        if (!reviewedName(name) || (function == null && data == null)) {
            throw new IllegalArgumentException("review requires a named function entry or defined data symbol at " +
                address);
        }
        JsonObject row = new JsonObject();
        row.addProperty("rva", rva);
        row.addProperty("kind", function == null ? "data" : "function");
        row.addProperty("name", name.getName(true));
        row.addProperty("evidence", evidence.strip());
        if (function == null) {
            row.addProperty("type", data.getDataType().getDisplayName());
        }
        else if (function.getSignatureSource() == SourceType.USER_DEFINED ||
                 function.getSignatureSource() == SourceType.IMPORTED) {
            row.addProperty("type", function.getPrototypeString(true, false));
            String convention = function.getCallingConventionName();
            if (convention != null && !convention.isBlank() && !convention.equals("unknown")) {
                row.addProperty("calling_convention", convention);
            }
        }
        return row;
    }

    private void review(Address address, String evidence) {
        annotation(address, evidence);
        int transaction = currentProgram.startTransaction("Review Win2Win symbol");
        boolean commit = false;
        try {
            currentProgram.getBookmarkManager().setBookmark(address, BookmarkType.NOTE, REVIEWED, evidence.strip());
            commit = true;
        }
        finally {
            currentProgram.endTransaction(transaction, commit);
        }
        println("Win2Win review recorded at " + address);
    }

    private void exportReviewed(Path path, String hash) throws Exception {
        List<JsonObject> rows = new ArrayList<>();
        var notes = currentProgram.getBookmarkManager().getBookmarksIterator(BookmarkType.NOTE);
        while (notes.hasNext()) {
            monitor.checkCancelled();
            var note = notes.next();
            if (REVIEWED.equals(note.getCategory())) {
                rows.add(annotation(note.getAddress(), note.getComment()));
            }
        }
        rows.sort(Comparator.comparingLong(row -> row.get("rva").getAsLong()));
        JsonArray symbols = new JsonArray();
        rows.forEach(symbols::add);
        JsonObject output = new JsonObject();
        output.addProperty("schema", "win2win.mod-symbols.v1");
        output.addProperty("image_sha256", hash);
        output.add("symbols", symbols);
        Path destination = path.toAbsolutePath();
        Path temp = Files.createTempFile(destination.getParent(), "win2win-symbols-", ".tmp");
        try {
            Files.writeString(temp, new GsonBuilder().setPrettyPrinting().create().toJson(output) + "\n");
            Files.move(temp, destination);
        }
        finally {
            Files.deleteIfExists(temp);
        }
        println("Win2Win reviewed symbols: " + rows.size());
    }
}
