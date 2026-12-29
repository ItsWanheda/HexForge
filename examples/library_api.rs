use hexforge::api::{AnalysisRequest, Workbench, WorkbenchReport};
use hexforge::api::model::DisasmArchitecture;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A one-instruction x86-64 RET sample at a caller-selected address.
    let bytes = [0xC3];
    let request = AnalysisRequest::raw(DisasmArchitecture::X86_64, 0x401000);
    let result = Workbench::default().analyze_bytes("example-x64.bin", &bytes, &request)?;

    println!("{}", result.to_text());
    Ok(())
}
