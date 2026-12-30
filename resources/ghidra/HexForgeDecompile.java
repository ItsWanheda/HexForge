// HexForge headless decompilation export. This script only parses and decompiles the
// imported program; it never invokes the program or emulates its instructions.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.io.BufferedWriter;
import java.io.File;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

public class HexForgeDecompile extends ghidra.app.script.GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            throw new IllegalArgumentException("output path argument is required");
        }
        File output = new File(args[0]);
        String requestedAddress = args.length > 1 ? args[1].replace("0x", "").replace("0X", "") : "";
        int maximumFunctions = args.length > 2 ? Integer.parseInt(args[2]) : 512;
        int perFunctionTimeoutSeconds = args.length > 3 ? Integer.parseInt(args[3]) : 60;

        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("Ghidra could not open the imported program: " + decompiler.getLastMessage());
        }

        PrintWriter writer = new PrintWriter(new BufferedWriter(
            new OutputStreamWriter(Files.newOutputStream(output.toPath()), StandardCharsets.UTF_8)));
        int exported = 0;
        long totalWrittenBytes = 0;
        final long maximumOutputBytes = 12L * 1024L * 1024L;
        final int maximumFunctionBytes = 1024 * 1024;
        FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
        while (functions.hasNext() && exported < maximumFunctions && !monitor.isCancelled()) {
            Function function = functions.next();
            String address = Long.toHexString(function.getEntryPoint().getOffset());
            if (!requestedAddress.isEmpty() && !address.equalsIgnoreCase(requestedAddress)) {
                continue;
            }

            DecompileResults result = decompiler.decompileFunction(function, perFunctionTimeoutSeconds, monitor);
            String code;
            if (result != null && result.decompileCompleted() && result.getDecompiledFunction() != null) {
                code = result.getDecompiledFunction().getC();
            } else {
                String message = result == null ? "no decompiler result" : result.getErrorMessage();
                code = "/* HEXFORGE_DECOMPILATION_FAILED: " + message.replace("*/", "* /") + " */";
            }
            int encodedLength = code.getBytes(StandardCharsets.UTF_8).length;
            if (encodedLength > maximumFunctionBytes) {
                code = "/* HEXFORGE_OUTPUT_SKIPPED: function output exceeded the 1 MiB per-function limit */";
                encodedLength = code.getBytes(StandardCharsets.UTF_8).length;
            }
            String functionName = function.getName();
            if (functionName.length() > 160) {
                functionName = functionName.substring(0, 160);
            }
            String header = "HEXFORGE_FUNCTION_BEGIN\t" + address + "\t" + functionName + "\n";
            String codeBegin = "HEXFORGE_CODE_BEGIN\n";
            String codeEnd = "\nHEXFORGE_CODE_END\nHEXFORGE_FUNCTION_END\n";
            long recordBytes = header.getBytes(StandardCharsets.UTF_8).length
                + codeBegin.getBytes(StandardCharsets.UTF_8).length
                + encodedLength
                + codeEnd.getBytes(StandardCharsets.UTF_8).length;
            if (totalWrittenBytes + recordBytes > maximumOutputBytes) {
                break;
            }

            writer.print(header);
            writer.print(codeBegin);
            writer.print(code);
            writer.print(codeEnd);
            writer.flush();
            totalWrittenBytes += recordBytes;
            exported++;
        }
        writer.close();
        decompiler.dispose();
        if (exported == 0) {
            throw new IllegalStateException(requestedAddress.isEmpty()
                ? "Ghidra did not discover any functions"
                : "Ghidra did not discover the requested function address");
        }
    }
}
