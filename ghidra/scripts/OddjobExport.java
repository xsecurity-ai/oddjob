// Writes what Ghidra found in the current program as JSON lines, for Oddjob.
// Arguments: the output file, and when to stop decompiling (epoch seconds).
import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalLocationIterator;
import ghidra.program.model.symbol.ExternalManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.util.DefinedStringIterator;

public class OddjobExport extends GhidraScript {
    // Each is at or under what the server takes (backend/app/binaries.py).
    private static final int SECTIONS = 1000, SYMBOLS = 20_000, STRINGS = 50_000;
    private static final int FUNCTIONS = 20_000, CALLS = 200, BATCH = 500;
    private static final int NAME = 300, TEXT = 1000, CODE = 200_000;
    private static final long TOTAL = 48L << 20;
    private static final int SECONDS_EACH = 30;

    private BufferedWriter out;
    private long written;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        long stop = Long.parseLong(args[1]) * 1000;
        try (BufferedWriter w = Files.newBufferedWriter(Path.of(args[0]), StandardCharsets.UTF_8)) {
            out = w;
            export(stop);
        }
    }

    private void export(long stop) throws Exception {
        List<Function> functions = new ArrayList<>();
        int found = 0;
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            found++;
            if (functions.size() < FUNCTIONS) {
                functions.add(f);
            }
        }
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("k", "info");
        info.put("format", cut(currentProgram.getExecutableFormat(), NAME));
        info.put("arch", currentProgram.getLanguageID().getIdAsString());
        info.put("compiler", cut(currentProgram.getCompiler(), NAME));
        info.put("compiler_spec", currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString());
        info.put("image_base", currentProgram.getImageBase().toString());
        info.put("ghidra", Application.getApplicationVersion());
        info.put("functions_found", found);
        line(info);

        List<Object> rows = new ArrayList<>();
        for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
            if (rows.size() >= SECTIONS) {
                break;
            }
            rows.add(List.of(cut(b.getName(), NAME), b.getStart().toString(), b.getSize(),
                (b.isRead() ? "r" : "-") + (b.isWrite() ? "w" : "-") + (b.isExecute() ? "x" : "-")));
        }
        batches("sections", rows);
        imports();
        exports();
        strings();
        functions(functions);
        code(functions, stop);
    }

    private void imports() throws Exception {
        List<Object> rows = new ArrayList<>();
        ExternalManager em = currentProgram.getExternalManager();
        for (String lib : em.getExternalLibraryNames()) {
            ExternalLocationIterator it = em.getExternalLocations(lib);
            while (it.hasNext() && rows.size() < SYMBOLS) {
                ExternalLocation at = it.next();
                rows.add(List.of(cut(lib.equals("<EXTERNAL>") ? "" : lib, NAME), cut(at.getLabel(), NAME)));
            }
        }
        batches("imports", rows);
    }

    private void exports() throws Exception {
        List<Object> rows = new ArrayList<>();
        for (Address a : currentProgram.getSymbolTable().getExternalEntryPointIterator()) {
            if (rows.size() >= SYMBOLS) {
                break;
            }
            Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(a);
            if (s != null && a.isMemoryAddress()) {
                rows.add(List.of(a.toString(), cut(s.getName(true), NAME)));
            }
        }
        batches("exports", rows);
    }

    private void strings() throws Exception {
        List<Object> rows = new ArrayList<>();
        for (Data d : DefinedStringIterator.forProgram(currentProgram)) {
            if (rows.size() >= STRINGS) {
                break;
            }
            monitor.checkCancelled();
            Object v = d.getValue();
            if (v instanceof String s && !s.isBlank()) {
                rows.add(List.of(d.getAddress().toString(), cut(s, TEXT)));
            }
        }
        batches("strings", rows);
    }

    private void functions(List<Function> functions) throws Exception {
        List<Object> rows = new ArrayList<>();
        for (Function f : functions) {
            rows.add(List.of(f.getEntryPoint().toString(), name(f),
                f.getBody().getNumAddresses(), f.isThunk() ? "thunk" : "code",
                f.getCallingFunctions(monitor).size(), f.getCalledFunctions(monitor).size()));
        }
        batches("functions", rows);
    }

    private void code(List<Function> functions, long stop) throws Exception {
        DecompInterface ifc = new DecompInterface();
        ifc.setOptions(new DecompileOptions());
        ifc.toggleSyntaxTree(false);
        int done = 0, failed = 0, left = 0;
        try {
            ifc.openProgram(currentProgram);
            for (Function f : functions) {
                String c = null;
                long rest = (stop - System.currentTimeMillis()) / 1000;
                if (written > TOTAL) {
                    left += f.isThunk() ? 0 : 1;
                    continue;
                } else if (f.isThunk()) {
                    // Only who calls it: that is how a use of an import is found.
                } else if (rest <= 0) {
                    left++;
                } else {
                    DecompileResults r = ifc.decompileFunction(f, (int) Math.min(rest, SECONDS_EACH), monitor);
                    c = r.getDecompiledFunction() == null ? null : r.getDecompiledFunction().getC();
                    if (c == null) {
                        failed++;
                    } else {
                        done++;
                    }
                }
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("k", "code");
                row.put("at", f.getEntryPoint().toString());
                row.put("callers", calls(f.getCallingFunctions(monitor)));
                row.put("callees", calls(f.getCalledFunctions(monitor)));
                row.put("c", c == null ? null : cut(c, CODE));
                line(row);
            }
        } finally {
            ifc.dispose();
        }
        Map<String, Object> end = new LinkedHashMap<>();
        end.put("k", "end");
        end.put("decompiled", done);
        end.put("failed", failed);
        end.put("not_reached", left);
        line(end);
    }

    private static List<Object> calls(Iterable<Function> of) {
        List<Object> out = new ArrayList<>();
        for (Function f : of) {
            if (out.size() >= CALLS) {
                break;
            }
            out.add(List.of(f.isExternal() ? "" : f.getEntryPoint().toString(), name(f)));
        }
        return out;
    }

    private void batches(String kind, List<Object> rows) throws Exception {
        for (int i = 0; i < rows.size(); i += BATCH) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("k", kind);
            m.put("v", rows.subList(i, Math.min(i + BATCH, rows.size())));
            line(m);
        }
    }

    private static String name(Function f) {
        return cut(f.getName(true).replaceFirst("^<EXTERNAL>::", ""), NAME);
    }

    private static String cut(String s, int n) {
        return s == null ? "" : s.length() <= n ? s : s.substring(0, n);
    }

    private void line(Object v) throws Exception {
        StringBuilder b = new StringBuilder();
        json(b, v);
        b.append('\n');
        written += b.length();
        out.append(b);
    }

    private static void json(StringBuilder b, Object v) {
        if (v == null || v instanceof Number) {
            b.append(v);
        } else if (v instanceof Map<?, ?> m) {
            b.append('{');
            String sep = "";
            for (Map.Entry<?, ?> e : m.entrySet()) {
                b.append(sep);
                json(b, e.getKey());
                b.append(':');
                json(b, e.getValue());
                sep = ",";
            }
            b.append('}');
        } else if (v instanceof List<?> l) {
            b.append('[');
            String sep = "";
            for (Object x : l) {
                b.append(sep);
                json(b, x);
                sep = ",";
            }
            b.append(']');
        } else {
            b.append('"');
            for (char c : v.toString().toCharArray()) {
                if (c == '"' || c == '\\') {
                    b.append('\\').append(c);
                } else if (c < 0x20 || c > 0x7e) {
                    b.append(String.format("\\u%04x", (int) c));
                } else {
                    b.append(c);
                }
            }
            b.append('"');
        }
    }
}
