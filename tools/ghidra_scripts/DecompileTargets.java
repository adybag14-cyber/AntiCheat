// DecompileTargets.java — Ghidra headless: decompile key Generic0.sys functions to C
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Program;
import ghidra.util.task.ConsoleTaskMonitor;
import ghidra.util.task.TaskMonitor;
import java.io.*;

public class DecompileTargets extends GhidraScript {
    @Override
    public void run() throws Exception {
        Program program = currentProgram;
        FunctionManager fm = program.getFunctionManager();
        Address base = program.getImageBase();

        String outDir = "C:\\Users\\adyba\\Desktop\\ac-research\\analysis\\decompiled";
        new File(outDir).mkdirs();

        // requested RVA (from deep-xrefs call-site analysis) -> label
        String[][] targets = {
            {"C61000", "entry_point"},
            {"2EE05C", "device_create"},
            {"2BF93D", "crypto_verify_signature"},
            {"2ED23A", "crypto_import_keypair"},
            {"2C2516", "crypto_hash_data"},
            {"428E4E", "crypto_create_hash"},
            {"2D7D22", "process_notify_register"},
            {"AA1128", "thread_process_notify"},
            {"A21020", "ci_validation"},
            {"AB2C18", "object_callbacks"},
            {"2EE513", "process_peb"},
            {"2CCBA4", "open_process"},
            {"350A88", "terminate_process"},
            {"2BD8D6", "open_object_by_name"},
            {"A8C754", "query_virtual_memory"},
            {"A2AC70", "query_info_thread"},
        };

        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(program);
        TaskMonitor monitor = new ConsoleTaskMonitor();

        PrintWriter summary = new PrintWriter(new FileWriter(outDir + "\\_summary.txt"));
        for (String[] t : targets) {
            long rva = Long.parseLong(t[0], 16);
            String name = t[1];
            Address addr = base.add(rva);
            Function func = fm.getFunctionContaining(addr);
            if (func == null) func = fm.getFunctionAt(addr);
            if (func == null) {
                println("NOFUNC " + name + " rva=0x" + t[0]);
                summary.println("NOFUNC " + name + " rva=0x" + t[0]);
                continue;
            }
            DecompileResults res = decomp.decompileFunction(func, 120, monitor);
            if (res == null || res.getDecompiledFunction() == null) {
                println("FAIL " + name + " rva=0x" + t[0]);
                summary.println("FAIL " + name + " rva=0x" + t[0]);
                continue;
            }
            String c = res.getDecompiledFunction().getC();
            long funcRva = func.getEntryPoint().getOffset() - base.getOffset();
            String fname = String.format("%s_%08x.c", name, funcRva);
            PrintWriter w = new PrintWriter(new FileWriter(outDir + "\\" + fname));
            w.println("// target: " + name + "  (requested RVA 0x" + t[0] + ")");
            w.println("// function: " + func.getName() + "  entry=0x"
                      + Long.toHexString(func.getEntryPoint().getOffset())
                      + "  size=" + func.getBody().getNumAddresses());
            w.println();
            w.print(c);
            w.close();
            println("OK " + name + " func=0x" + Long.toHexString(func.getEntryPoint().getOffset())
                    + " size=" + func.getBody().getNumAddresses() + " c=" + c.length());
            summary.println("OK " + name + " func=0x" + Long.toHexString(func.getEntryPoint().getOffset())
                    + " size=" + func.getBody().getNumAddresses() + " file=" + fname);
        }
        summary.close();

        // full function list for reference
        PrintWriter fl = new PrintWriter(new FileWriter(outDir + "\\_function_list.txt"));
        int count = 0;
        for (FunctionIterator it = fm.getFunctions(true); it.hasNext(); ) {
            Function f = it.next();
            fl.println(Long.toHexString(f.getEntryPoint().getOffset()) + " " + f.getName()
                       + " size=" + f.getBody().getNumAddresses());
            count++;
        }
        fl.close();
        println("FUNC_COUNT " + count);
        println("DONE");
    }
}
