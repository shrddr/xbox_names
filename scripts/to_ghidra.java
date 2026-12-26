// Apply names.tsv from the repository root to the open program.
//@category Symbol

import java.io.BufferedReader;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;

public class to_ghidra extends GhidraScript {
    private static final boolean OVERWRITE_EXISTING = false;
    private static final Pattern RVA = Pattern.compile("0x[0-9a-fA-F]{1,16}");

    @Override
    public void run() throws Exception {
        if (currentProgram == null) {
            throw new IllegalStateException("Open a program before importing names.");
        }
        Path directory = Path.of(getSourceFile().getAbsolutePath()).toRealPath().getParent();
        Path input = directory.resolveSibling("names.tsv");
        Map<BigInteger, String> names = readNames(input, monitor);
        Address base = currentProgram.getImageBase();
        Memory memory = currentProgram.getMemory();
        Listing listing = currentProgram.getListing();
        SymbolTable symbols = currentProgram.getSymbolTable();
        int applied = 0;
        int unchanged = 0;
        int skipped = 0;

        for (Map.Entry<BigInteger, String> row : names.entrySet()) {
            from_ghidra.checkCancellation(monitor);
            String rva = "0x" + row.getKey().toString(16);
            Address address;
            try {
                address = base.addNoWrap(row.getKey());
            }
            catch (AddressOverflowException overflow) {
                println("Skipped RVA " + rva + ": address overflow");
                skipped++;
                continue;
            }
            if (!from_ghidra.inImage(address, base, memory)) {
                println("Skipped RVA " + rva + ": outside the mapped image");
                skipped++;
                continue;
            }
            String name = symbolName(row.getValue());
            Symbol current = symbols.getPrimarySymbol(address);
            boolean local = current != null && current.getParentNamespace() instanceof Function;
            if (current != null && !local && current.getName().equals(name)) {
                unchanged++;
                continue;
            }
            if (current != null && !local && !OVERWRITE_EXISTING && !from_ghidra.isDefaultName(current, listing)) {
                println("Skipped RVA " + rva + ": existing name " + current.getName() + ", requested " + name);
                skipped++;
                continue;
            }
            try {
                if (current == null || local || current.isDynamic()) {
                    Symbol label = symbols.createLabel(address, name, SourceType.USER_DEFINED);
                    if (!label.isPrimary()) {
                        label.setPrimary();
                    }
                }
                else {
                    current.setName(name, SourceType.USER_DEFINED);
                }
                applied++;
            }
            catch (DuplicateNameException | InvalidInputException error) {
                println("Skipped RVA " + rva + ": " + error.getMessage());
                skipped++;
            }
        }

        println("Applied " + applied + " names, " + unchanged + " already matched, " + skipped +
            " skipped (image base " + base + ")");
    }

    // Ghidra rejects spaces in C++ template argument lists.
    static String symbolName(String name) {
        return name.replace(", ", ",");
    }

    // The shared list writes a space after each comma, which Ghidra cannot store.
    static String sharedName(String name) {
        return name.replaceAll(",(?=\\S)", ", ");
    }

    static Map<BigInteger, String> readNames(Path input, ghidra.util.task.TaskMonitor monitor) throws Exception {
        Map<BigInteger, String> names = new LinkedHashMap<>();
        try (BufferedReader tsv = Files.newBufferedReader(input, StandardCharsets.UTF_8)) {
            String header = tsv.readLine();
            if (!"rva\tname".equals(header) && !"\uFEFFrva\tname".equals(header)) {
                throw new IOException(input + ": expected an rva/name TSV header");
            }
            int lineNumber = 1;
            String line;
            while ((line = tsv.readLine()) != null) {
                from_ghidra.checkCancellation(monitor);
                String location = input + ":" + ++lineNumber;
                String[] fields = line.split("\t", -1);
                if (fields.length != 2 || !RVA.matcher(fields[0]).matches()) {
                    throw new IOException(location + ": expected a hexadecimal RVA and one name");
                }
                BigInteger rva = new BigInteger(fields[0].substring(2), 16);
                String name = decodeName(fields[1], location);
                if (names.putIfAbsent(rva, name) != null) {
                    throw new IOException(location + ": duplicate RVA " + fields[0]);
                }
            }
        }
        return names;
    }

    private static String decodeName(String field, String location) throws IOException {
        if (field.isEmpty() || field.indexOf('\0') >= 0) {
            throw new IOException(location + ": expected a nonempty name without NUL bytes");
        }
        StringBuilder name = new StringBuilder();
        for (int i = 0; i < field.length(); i++) {
            char character = field.charAt(i);
            if (character != '\\') {
                name.append(character);
                continue;
            }
            if (++i == field.length()) {
                throw new IOException(location + ": incomplete name escape");
            }
            switch (field.charAt(i)) {
                case '\\': name.append('\\'); break;
                case 't': name.append('\t'); break;
                case 'r': name.append('\r'); break;
                case 'n': name.append('\n'); break;
                default: throw new IOException(location + ": invalid name escape");
            }
        }
        return name.toString();
    }
}
