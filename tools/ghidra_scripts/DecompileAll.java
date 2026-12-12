// DecompileAll.java - decompile ALL functions in the program to C, chunked into files.
// Run as a Ghidra headless post-script against the analyzed Generic0.sys program.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.address.Address;
import java.io.*;
import java.util.*;

public class DecompileAll extends GhidraScript {
    @Override
    public void run() throws Exception {
        FunctionManager fm = currentProgram.getFunctionManager();
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        // Collect all functions sorted by entry address
        List<Function> funcs = new ArrayList<>();
        for (FunctionIterator it = fm.getFunctions(true); it.hasNext(); ) {
            funcs.add(it.next());
        }
        funcs.sort(Comparator.comparing(f -> f.getEntryPoint()));
        println("TOTAL_FUNCTIONS " + funcs.size());

        String outDir = "C:/Users/adyba/Desktop/ac-research/analysis/decompiled_all";
        new File(outDir).mkdirs();

        int chunk = 1000;
        PrintWriter w = null;
        int okCount = 0, failCount = 0, fileIdx = 0;

        for (int i = 0; i < funcs.size(); i++) {
            if (i % chunk == 0) {
                if (w != null) w.close();
                String fname = outDir + "/funcs_" + String.format("%04d", i / chunk) + ".c";
                w = new PrintWriter(new FileWriter(fname));
                fileIdx++;
            }
            Function f = funcs.get(i);
            Address ea = f.getEntryPoint();
            String eaHex = Long.toHexString(ea.getOffset());
            w.println("============================================================");
            w.println("// FUNCTION " + f.getName() + "  entry=0x" + eaHex
                      + "  size=" + f.getBody().getNumAddresses());
            w.println("============================================================");
            try {
                DecompileResults res = decomp.decompileFunction(f, 60, monitor);
                if (res != null && res.getDecompiledFunction() != null) {
                    w.print(res.getDecompiledFunction().getC());
                    okCount++;
                } else {
                    w.println("// (decompile returned null)");
                    failCount++;
                }
            } catch (Exception e) {
                w.println("// decompile exception: " + e);
                failCount++;
            }
            w.println();
        }
        if (w != null) w.close();
        decomp.dispose();
        println("DECOMPILE_ALL_DONE ok=" + okCount + " fail=" + failCount + " files=" + fileIdx);
    }
}
