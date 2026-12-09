import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.HashSet;
import java.util.Set;

// Spike: find functions referencing the GORTMGMT / DRINETTM magic strings
// and dump their decompilation for review.
public class SpikeGort extends GhidraScript {

    private static final String[] TARGETS = {"GORTMGMT", "DRINETTM"};

    @Override
    protected void run() throws Exception {
        String outPath = getScriptArgs().length > 0 ? getScriptArgs()[0] : "/tmp/spike_out.txt";
        PrintWriter out = new PrintWriter(new FileWriter(outPath));
        Set<Function> funcs = new HashSet<>();

        DataIterator it = currentProgram.getListing().getDefinedData(true);
        while (it.hasNext()) {
            Data d = it.next();
            Object v = d.getValue();
            if (v instanceof String) {
                String s = (String) v;
                for (String t : TARGETS) {
                    if (s.contains(t)) {
                        out.println("STRING " + t + " @ " + d.getAddress() + " value=" + s);
                        for (Reference r : getReferencesTo(d.getAddress())) {
                            Function f = getFunctionContaining(r.getFromAddress());
                            out.println("  ref from " + r.getFromAddress() + " in " +
                                (f != null ? f.getName() + " @ " + f.getEntryPoint() : "<no function>"));
                            if (f != null) funcs.add(f);
                        }
                    }
                }
            }
        }

        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        for (Function f : funcs) {
            out.println("\n===== FUNCTION " + f.getName() + " @ " + f.getEntryPoint() + " =====");
            DecompileResults res = decomp.decompileFunction(f, 120, monitor);
            if (res != null && res.getDecompiledFunction() != null) {
                String c = res.getDecompiledFunction().getC();
                out.println(c.length() > 30000 ? c.substring(0, 30000) + "\n...[truncated]" : c);
            } else {
                out.println("<decompile failed: " + (res != null ? res.getErrorMessage() : "null") + ">");
            }
        }
        decomp.dispose();
        out.close();
        println("SpikeGort wrote " + outPath + " functions=" + funcs.size());
    }
}
