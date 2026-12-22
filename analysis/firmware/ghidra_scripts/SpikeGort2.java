import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.Reference;
import java.io.FileWriter;
import java.io.PrintWriter;

public class SpikeGort2 extends GhidraScript {

    @Override
    protected void run() throws Exception {
        String outPath = getScriptArgs().length > 0 ? getScriptArgs()[0] : "/tmp/spike2_out.txt";
        PrintWriter out = new PrintWriter(new FileWriter(outPath));

        // 1) byte-pattern search for the magic strings (manual block scan)
        for (String pat : new String[]{"GORTMGMT", "DRINETTM"}) {
            byte[] bs = pat.getBytes("US-ASCII");
            ghidra.program.model.mem.MemoryBlock[] blocks = currentProgram.getMemory().getBlocks();
            for (ghidra.program.model.mem.MemoryBlock b : blocks) {
                if (!b.isInitialized()) continue;
                byte[] data = new byte[(int) b.getSize()];
                b.getBytes(b.getStart(), data);
                for (int i = 0; i + bs.length <= data.length; i++) {
                    boolean hit = true;
                    for (int j = 0; j < bs.length; j++) if (data[i + j] != bs[j]) { hit = false; break; }
                    if (!hit) continue;
                    Address a = b.getStart().add(i);
                    out.println("BYTES " + pat + " @ " + a + " block=" + b.getName());
                    int nref = 0;
                    for (Reference r : getReferencesTo(a)) {
                        Function f = getFunctionContaining(r.getFromAddress());
                        out.println("  ref from " + r.getFromAddress() + " in " +
                            (f != null ? f.getName() + " @ " + f.getEntryPoint() : "<none>"));
                        nref++;
                    }
                    if (nref == 0) out.println("  (no typed references)");
                }
            }
        }

        // 2) keyword-named functions (dynsym C++ names survive stripping)
        String[] kw = {"gort", "mgmt", "discovery", "mode", "esa", "transport", "listener", "session"};
        int total = 0;
        FunctionIterator fi = currentProgram.getFunctionManager().getFunctions(true);
        while (fi.hasNext()) {
            Function f = fi.next();
            total++;
            String n = f.getName().toLowerCase();
            for (String k : kw) {
                if (n.contains(k)) { out.println("FUNC " + f.getEntryPoint() + " " + f.getName()); break; }
            }
        }
        out.println("TOTAL FUNCTIONS " + total);

        // 3) decompile (or disassemble) the discovery listener + any GORT ref target
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        String[] targets = {"00099900"};
        for (String t : targets) {
            Address addr = toAddr(t);
            Function f = getFunctionAt(addr);
            if (f == null) { out.println("no func at " + t); continue; }
            out.println("\n===== " + f.getName() + " @ " + addr + " =====");
            DecompileResults res = decomp.decompileFunction(f, 300, monitor);
            if (res != null && res.getDecompiledFunction() != null) {
                String c = res.getDecompiledFunction().getC();
                out.println(c.length() > 40000 ? c.substring(0, 40000) + "\n...[truncated]" : c);
            } else {
                out.println("<decompile failed, disassembly instead>");
                InstructionIterator ii = currentProgram.getListing().getInstructions(f.getBody(), true);
                int c = 0;
                while (ii.hasNext() && c++ < 600) {
                    Instruction ins = ii.next();
                    out.println(ins.getAddress() + "  " + ins.toString());
                }
            }
        }
        decomp.dispose();
        out.close();
        println("SpikeGort2 wrote " + outPath);
    }
}
