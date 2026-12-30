use crate::pe;

const SRDI_STUB: &[u8] = include_bytes!("srdi_stub_x64.bin");
const STUB_SIZE_MARKER: [u8; 4] = [0xEF, 0xBE, 0xAD, 0xDE]; // 0xDEADBEEF LE

pub fn dll_to_shellcode(dll_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let pe_info = pe::parse_pe(dll_bytes)?;
    if pe_info.optional_magic != 0x20B {
        return Err("sRDI only supports PE32+ (x64) DLLs".into());
    }

    let stub_len = SRDI_STUB.len();
    let mut shellcode = Vec::with_capacity(stub_len + dll_bytes.len());

    shellcode.extend_from_slice(SRDI_STUB);

    let marker_offset = find_marker(&shellcode, &STUB_SIZE_MARKER)
        .ok_or("cannot find stub size marker in sRDI stub")?;
    let total_stub = stub_len as u32;
    shellcode[marker_offset..marker_offset + 4].copy_from_slice(&total_stub.to_le_bytes());

    shellcode.extend_from_slice(dll_bytes);

    Ok(shellcode)
}

fn find_marker(data: &[u8], marker: &[u8]) -> Option<usize> {
    data.windows(marker.len())
        .rposition(|w| w == marker)
}
