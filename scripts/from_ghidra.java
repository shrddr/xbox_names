// Export address names to names.tsv in the repository root.
//@category Symbol

import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public class from_ghidra extends GhidraScript {
    @Override
    public void run() throws Exception {
        if (currentProgram == null) {
            throw new IllegalStateException("Open a program before exporting names.");
        }

        Path directory = Path.of(getSourceFile().getAbsolutePath()).toRealPath().getParent();
        Path output = directory.resolveSibling("names.tsv");
        Set<String> excluded = new HashSet<>(Files.readAllLines(
            directory.resolve("excluded_names.txt"), StandardCharsets.UTF_8));
        Address base = currentProgram.getImageBase();
        Listing listing = currentProgram.getListing();
        Memory memory = currentProgram.getMemory();
        Map<Long, String> names = new TreeMap<>(Long::compareUnsigned);

        SymbolIterator symbols = currentProgram.getSymbolTable()
            .getPrimarySymbolIterator(memory, true);
        while (symbols.hasNext()) {
            checkCancellation(monitor);
            Symbol symbol = symbols.next();
            if (symbol.getParentNamespace() instanceof Function) {
                continue;
            }
            Address address = symbol.getAddress();
            String name = symbol.getName();
            if (!inImage(address, base, memory)) {
                continue;
            }
            String imported = importStubName(symbol);
            if (imported != null) {
                name = imported;
            }
            // Every tool names import slots from the import table, so they are not shared.
            else if (isDefaultName(symbol, listing) || name.startsWith("__imp_")) {
                continue;
            }
            if (!excluded.contains(name)) {
                names.put(address.subtract(base), to_ghidra.sharedName(name));
            }
        }

        Path temp = Files.createTempFile(output.getParent(), "names-", ".tmp");
        try {
            try (BufferedWriter tsv = Files.newBufferedWriter(temp, StandardCharsets.UTF_8)) {
                tsv.write("rva\tname\n");
                for (Map.Entry<Long, String> row : names.entrySet()) {
                    checkCancellation(monitor);
                    String name = row.getValue().replace("\\", "\\\\").replace("\t", "\\t")
                        .replace("\r", "\\r").replace("\n", "\\n");
                    tsv.write(String.format("0x%016x\t%s\n", row.getKey(), name));
                }
            }
            checkCancellation(monitor);
            Files.move(temp, output, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        }
        finally {
            Files.deleteIfExists(temp);
        }

        println("Exported " + names.size() + " names to " + output + " (image base " + base + ")");
    }

    static void checkCancellation(TaskMonitor monitor) throws CancelledException {
        // isCancelled is available across Ghidra versions with either spelling of the check method.
        if (monitor.isCancelled()) {
            throw new CancelledException();
        }
    }

    static boolean isDefaultName(Symbol symbol, Listing listing) {
        SourceType source = symbol.getSource();
        // IDA's placeholder for an unidentified library function, possibly imported from names.tsv.
        if (symbol.getName().matches("unknown_libname_[0-9]+")) {
            return true;
        }
        if (isThunkName(symbol)) {
            return true;
        }
        return source == SourceType.DEFAULT || (source == SourceType.ANALYSIS &&
            StringDataInstance.isString(listing.getDefinedDataAt(symbol.getAddress())));
    }

    // The import table's name for an unrenamed import stub. Ghidra shows a derived, possibly demangled name.
    static String importStubName(Symbol symbol) {
        if (symbol.getSource() != SourceType.DEFAULT || !(symbol.getObject() instanceof Function function)) {
            return null;
        }
        Function target = function.getThunkedFunction(false);
        if (target == null || !target.isExternal()) {
            return null;
        }
        String original = target.getExternalLocation().getOriginalImportedName();
        // Imports by ordinal have no name of their own, but Ghidra resolves many of them.
        return original != null && !original.startsWith("Ordinal_") ? original : target.getName();
    }

    // Whether the symbol is j_<target> on a direct jump to that target. Ghidra shows the target's name there.
    static boolean isThunkName(Symbol symbol) {
        String name = symbol.getName();
        if (!name.startsWith("j_")) {
            return false;
        }
        Memory memory = symbol.getProgram().getMemory();
        try {
            Address address = symbol.getAddress();
            if ((memory.getByte(address) & 0xff) != 0xe9) {
                return false;
            }
            Address target = address.add(5L + memory.getInt(address.add(1)));
            Symbol current = symbol.getProgram().getSymbolTable().getPrimarySymbol(target);
            return current != null && name.equals("j_" + current.getName());
        }
        catch (MemoryAccessException | AddressOutOfBoundsException error) {
            return false;
        }
    }

    static boolean inImage(Address address, Address base, Memory memory) {
        if (!address.getAddressSpace().equals(base.getAddressSpace()) || address.compareTo(base) < 0) {
            return false;
        }
        MemoryBlock block = memory.getBlock(address);
        // Windows analysis adds the thread environment block, with a label on every field, as "tdb".
        return block != null && block.isLoaded() && !MemoryBlock.EXTERNAL_BLOCK_NAME.equals(block.getName())
            && !"tdb".equals(block.getName());
    }
}
