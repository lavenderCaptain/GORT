import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.Reference;
import java.io.FileWriter;
import java.io.PrintWriter;

// Disassemble NetDiscoveryAgent::HandleTimeoutEvent @0x1000b26d0 and
// NetBroadcastThread::HandleTimeoutEvent @0x1000b1482 (decompiler
// unavailable on darwin/arm64; objdump-style output instead).
public class SpikeDisc2 extends GhidraScript {

    @Override
    protected void run() throws Exception {
        String outPath = getScriptArgs().length > 0 ? getScriptArgs()[0] : "/tmp/spikedisc2_out.txt";
        PrintWriter out = new PrintWriter(new FileWriter(outPath));
        String[] targets = {"1000b26d0", "1000b1482", "1000b1998"};
        for (String t : targets) {
            Address base = toAddr(t);
            out.println("===== @ " + t + " =====");
            InstructionIterator ii = currentProgram.getListing().getInstructions(base, true);
            int c = 0;
            while (ii.hasNext() && c++ < 900) {
                Instruction ins = ii.next();
                StringBuilder sb = new StringBuilder();
                sb.append(ins.getAddress()).append("  ").append(ins.toString());
                for (Reference r : ins.getReferencesFrom()) {
                    sb.append("   ; -> ").append(r.getToAddress());
                    if (r.getToAddress() != null) {
                        String lbl = getLabel(r.getToAddress());
                        if (lbl != null) sb.append(" ").append(lbl);
                    }
                }
                out.println(sb.toString());
            }
            out.println();
        }
        out.close();
        println("SpikeDisc2 wrote " + outPath);
    }

    private String getLabel(Address a) {
        try {
            var syms = currentProgram.getSymbolTable().getPrimarySymbol(a);
            return syms != null ? syms.getName() : null;
        } catch (Exception e) { return null; }
    }
}
