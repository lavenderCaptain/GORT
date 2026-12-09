import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.Reference;
import java.io.FileWriter;
import java.io.PrintWriter;

// Disassemble IsManualDiscoveryIP + IsManualDiscoveryIPEnabled + Addlnfo region.
public class SpikeDisc4 extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String outPath = getScriptArgs().length > 0 ? getScriptArgs()[0] : "/tmp/spikedisc4_out.txt";
        PrintWriter out = new PrintWriter(new FileWriter(outPath));
        String[] targets = {"1000b1c68", "1000b1bee"};
        for (String t : targets) {
            Address base = toAddr(t);
            out.println("===== @ " + t + " =====");
            InstructionIterator ii = currentProgram.getListing().getInstructions(base, true);
            int c = 0;
            while (ii.hasNext() && c++ < 220) {
                Instruction ins = ii.next();
                StringBuilder sb = new StringBuilder();
                sb.append(ins.getAddress()).append("  ").append(ins.toString());
                for (Reference r : ins.getReferencesFrom()) {
                    sb.append("   ; -> ").append(r.getToAddress());
                }
                out.println(sb.toString());
                if (ins.toString().startsWith("RET")) break;
            }
            out.println();
        }
        out.close();
        println("SpikeDisc4 wrote " + outPath);
    }
}
