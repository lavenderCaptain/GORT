import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.Reference;
import java.io.FileWriter;
import java.io.PrintWriter;

// Dump disassembly for registration-path functions in DDService64d.
public class SpikeReg extends GhidraScript {

    private static final String[] NAMES = {
        "__ZN24IScsiAutoDiscoveryThread16AddDiscoveryInfoEP20_DiscoveryServerInfo",
        "__ZN17NetDiscoveryAgent14DiscoverDeviceERKNSt3__112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEb",
        "__ZN17NetDiscoveryAgent12GetDeviceIPsENSt3__112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE",
        "__ZN17NetDiscoveryAgent19EnableAutoDiscoveryEb",
        "__ZN17NetDiscoveryAgent7RestartEv",
        "__ZN17NetDiscoveryAgent10InitializeEv",
        "__ZN22EMPAutoDiscoveryThread16AddDiscoveryInfoEP18_NetServerInfoGort"
    };

    private void dump(PrintWriter out, Function f) throws Exception {
        out.println("\n===== " + f.getName() + " @ " + f.getEntryPoint() + " (size " + f.getBody().getNumAddresses() + ") =====");
        InstructionIterator ii = currentProgram.getListing().getInstructions(f.getBody(), true);
        int c = 0;
        while (ii.hasNext() && c++ < 1200) {
            Instruction ins = ii.next();
            StringBuilder sb = new StringBuilder();
            sb.append(ins.getAddress()).append("  ").append(ins.toString());
            for (Reference r : ins.getReferencesFrom()) {
                sb.append("   ; -> ").append(r.getToAddress());
                Address ta = r.getToAddress();
                if (ta != null) {
                    Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(ta);
                    if (s != null) sb.append(" ").append(s.getName());
                }
            }
            out.println(sb.toString());
        }
    }

    @Override
    protected void run() throws Exception {
        String outPath = getScriptArgs().length > 0 ? getScriptArgs()[0] : "/tmp/spikereg_out.txt";
        PrintWriter out = new PrintWriter(new FileWriter(outPath));
        java.util.Iterator<Symbol> it = currentProgram.getSymbolTable().getAllSymbols(true);
        java.util.Set<String> wanted = new java.util.HashSet<>(java.util.Arrays.asList(NAMES));
        int n = 0;
        while (it.hasNext()) {
            Symbol s = it.next();
            if (wanted.contains(s.getName())) {
                Function f = getFunctionAt(s.getAddress());
                if (f != null) { dump(out, f); n++; }
                else out.println("SYMBOL WITHOUT FUNCTION: " + s.getName() + " @ " + s.getAddress());
            }
        }
        out.println("\nTOTAL DUMPED " + n);
        out.close();
        println("SpikeReg wrote " + outPath + " n=" + n);
    }
}
