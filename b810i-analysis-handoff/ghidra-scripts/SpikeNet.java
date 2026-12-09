import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import java.io.FileWriter;
import java.io.PrintWriter;

// Spike: decompile the device-side network configuration functions.
public class SpikeNet extends GhidraScript {

    private static final String[] TARGETS = {
        "_Z23updateNetworkSettingsbjj",
        "_Z23setNetworkConfigurationP11NetworkInfob",
        "_Z25setNetworkConfigurationExP18NetworkInfoExIcorebibb",
        "_Z18getNetworkPropertyiPKcRNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE",
        "_Z25processNetworkInfoRequestR19InterCoreCtrlVxToLx"
    };

    @Override
    protected void run() throws Exception {
        String outPath = getScriptArgs().length > 0 ? getScriptArgs()[0] : "/tmp/spikenet_out.txt";
        PrintWriter out = new PrintWriter(new FileWriter(outPath));
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        for (String name : TARGETS) {
            Function f = null;
            // walk the symbol table for an exact name match
            java.util.Iterator<ghidra.program.model.symbol.Symbol> it =
                currentProgram.getSymbolTable().getAllSymbols(true);
            while (it.hasNext()) {
                ghidra.program.model.symbol.Symbol s = it.next();
                if (s.getName().equals(name)) { f = getFunctionAt(s.getAddress()); break; }
            }
            if (f == null) { out.println("NOT FOUND: " + name + "\n"); continue; }
            out.println("===== " + name + " @ " + f.getEntryPoint() + " =====");
            DecompileResults res = decomp.decompileFunction(f, 300, monitor);
            if (res != null && res.getDecompiledFunction() != null) {
                String c = res.getDecompiledFunction().getC();
                out.println(c.length() > 60000 ? c.substring(0, 60000) + "\n...[truncated]" : c);
            } else {
                out.println("<decompile failed (native decompiler missing on darwin/arm64) - disassembly>");
                InstructionIterator ii = currentProgram.getListing().getInstructions(f.getBody(), true);
                int c = 0;
                while (ii.hasNext() && c++ < 1500) {
                    Instruction ins = ii.next();
                    out.println(ins.getAddress() + "  " + ins.toString());
                }
            }
            out.println();
        }
        decomp.dispose();
        out.close();
        println("SpikeNet wrote " + outPath);
    }
}
