import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.io.FileWriter;
import java.io.PrintWriter;

// Dump discovery-related functions from DDService64d (host daemon).
public class SpikeDisc extends GhidraScript {

    private static final String[] KEYS = {
        "NetDiscoveryAgent", "DiscoveryAgent", "ProcessGortInfo",
        "HandleTimeoutEvent", "NetBroadcastThread", "BroadcastToAddress"
    };

    @Override
    protected void run() throws Exception {
        String outPath = getScriptArgs().length > 0 ? getScriptArgs()[0] : "/tmp/spikedisc_out.txt";
        PrintWriter out = new PrintWriter(new FileWriter(outPath));
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        int n = 0;
        FunctionIterator fi = currentProgram.getFunctionManager().getFunctions(true);
        while (fi.hasNext()) {
            Function f = fi.next();
            String name = f.getName();
            boolean hit = false;
            for (String k : KEYS) if (name.contains(k)) { hit = true; break; }
            if (!hit) continue;
            n++;
            out.println("===== " + name + " @ " + f.getEntryPoint() + " =====");
            DecompileResults res = decomp.decompileFunction(f, 300, monitor);
            if (res != null && res.getDecompiledFunction() != null) {
                String c = res.getDecompiledFunction().getC();
                out.println(c.length() > 50000 ? c.substring(0, 50000) + "\n...[truncated]" : c);
            } else {
                out.println("<decompile failed: " + (res != null ? res.getErrorMessage() : "null") + ">");
            }
            out.println();
        }
        out.println("TOTAL MATCHED " + n);
        decomp.dispose();
        out.close();
        println("SpikeDisc wrote " + outPath + " matched=" + n);
    }
}
