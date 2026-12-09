import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.Reference;
import java.io.FileWriter;
import java.io.PrintWriter;

// Disassemble device-side discovery: ListenForBroadcast aftermath,
// FillServerInfo (GORTMGMT packet builder), QueueWaitingHost.
public class SpikeDisc3 extends GhidraScript {

    @Override
    protected void run() throws Exception {
        String outPath = getScriptArgs().length > 0 ? getScriptArgs()[0] : "/tmp/spikedisc3_out.txt";
        PrintWriter out = new PrintWriter(new FileWriter(outPath));
        // FillServerInfo @0x978b8 (from spike_gort), QueueWaitingHost, ListenForBroadcast @0x99900
        String[] targets = {"000978b8", "00096630"};
        for (String t : targets) {
            Address base = toAddr(t);
            out.println("===== @ " + t + " =====");
            InstructionIterator ii = currentProgram.getListing().getInstructions(base, true);
            int c = 0;
            while (ii.hasNext() && c++ < 700) {
                Instruction ins = ii.next();
                StringBuilder sb = new StringBuilder();
                sb.append(ins.getAddress()).append("  ").append(ins.toString());
                for (Reference r : ins.getReferencesFrom()) {
                    sb.append("   ; -> ").append(r.getToAddress());
                }
                out.println(sb.toString());
            }
            out.println();
        }
        out.close();
        println("SpikeDisc3 wrote " + outPath);
    }
}
