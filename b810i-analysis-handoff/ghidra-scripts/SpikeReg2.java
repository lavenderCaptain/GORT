import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.Reference;
import java.io.FileWriter;
import java.io.PrintWriter;

public class SpikeReg2 extends GhidraScript {
    private void dump(PrintWriter out, Function f, int max) throws Exception {
        out.println("\n===== " + f.getName() + " @ " + f.getEntryPoint() + " =====");
        InstructionIterator ii = currentProgram.getListing().getInstructions(f.getBody(), true);
        int c = 0;
        while (ii.hasNext() && c++ < max) {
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
        String outPath = getScriptArgs().length > 0 ? getScriptArgs()[0] : "/tmp/spikereg2_out.txt";
        PrintWriter out = new PrintWriter(new FileWriter(outPath));
        String[] addrs = {"1000ade40", "1000add80", "1000610ec", "100061148", "100060f70"};
        for (String a : addrs) {
            Function f = getFunctionAt(toAddr(a));
            if (f != null) dump(out, f, 500);
            else out.println("NO FUNCTION AT " + a);
        }
        out.close();
        println("SpikeReg2 wrote " + outPath);
    }
}
