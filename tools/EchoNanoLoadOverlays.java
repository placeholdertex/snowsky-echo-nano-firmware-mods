// Loads Echo Nano (RKNanoD) overlay segments into the current program as Ghidra overlay blocks.
// 1. Import extracted/code/seg00_main.elf (language ARM:LE:32:Cortex, auto-detected from ELF).
// 2. Run this script (Script Manager) and pick the extracted/code directory.
// Every segment except 0 shares address ranges with others, so each becomes its own overlay
// block named segNN_code / segNN_data. Cross-overlay references must be fixed up by hand.
//@category EchoNano
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.*;
import java.nio.file.*;
import java.util.*;

public class EchoNanoLoadOverlays extends GhidraScript {
    @Override
    public void run() throws Exception {
        File dir = askDirectory("Select extracted/code directory", "Load");
        List<String> lines = Files.readAllLines(new File(dir, "segments.csv").toPath());
        Memory mem = currentProgram.getMemory();
        for (String line : lines.subList(1, lines.size())) {
            String[] c = line.split(",");
            int idx = Integer.parseInt(c[0]);
            if (idx == 0) continue; // resident segment is in the ELF
            long codeVma = Long.decode(c[1]), codeSz = Long.parseLong(c[2]);
            long dataVma = Long.decode(c[4]), dataSz = Long.parseLong(c[5]);
            if (codeSz > 0) {
                File f = new File(dir, String.format("seg%02d_code_%08x.bin", idx, codeVma));
                MemoryBlock b = load(mem, String.format("seg%02d_code", idx), codeVma, f, codeSz);
                b.setExecute(true);
                disassemble(b.getStart());
                createFunction(b.getStart(), null);
            }
            if (dataSz > 0) {
                File f = new File(dir, String.format("seg%02d_data_%08x.bin", idx, dataVma));
                MemoryBlock b = load(mem, String.format("seg%02d_data", idx), dataVma, f, dataSz);
                b.setWrite(true);
            }
            println("loaded segment " + idx);
        }
    }

    private MemoryBlock load(Memory mem, String name, long vma, File f, long len) throws Exception {
        try (InputStream in = new FileInputStream(f)) {
            return mem.createInitializedBlock(name, toAddr(vma), in, len, monitor, true);
        }
    }
}
