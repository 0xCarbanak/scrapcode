pub struct Section {
    pub virtual_address: usize,
    pub virtual_size: usize,
    pub raw_offset: usize,
    pub raw_size: usize,
}

pub struct PeInfo {
    pub pe_offset: usize,
    pub coff_offset: usize,
    pub optional_offset: usize,
    pub optional_magic: u16,
    pub num_sections: usize,
    pub optional_hdr_size: usize,
    pub sections: Vec<Section>,
}

pub fn parse_pe(data: &[u8]) -> Result<PeInfo, String> {
    if data.len() < 64 {
        return Err("file too small for PE".into());
    }
    let dos_magic = u16::from_le_bytes([data[0], data[1]]);
    if dos_magic != 0x5A4D {
        return Err("not a PE file (bad MZ magic)".into());
    }

    let pe_offset = u32::from_le_bytes([data[60], data[61], data[62], data[63]]) as usize;
    if pe_offset + 4 > data.len() {
        return Err("bad PE offset".into());
    }

    let pe_sig = u32::from_le_bytes([
        data[pe_offset], data[pe_offset+1], data[pe_offset+2], data[pe_offset+3]
    ]);
    if pe_sig != 0x00004550 {
        return Err("bad PE signature".into());
    }

    let coff_offset = pe_offset + 4;
    let num_sections = u16::from_le_bytes([data[coff_offset+2], data[coff_offset+3]]) as usize;
    let optional_hdr_size = u16::from_le_bytes([data[coff_offset+16], data[coff_offset+17]]) as usize;

    let optional_offset = coff_offset + 20;
    let optional_magic = u16::from_le_bytes([data[optional_offset], data[optional_offset+1]]);

    let sections_offset = optional_offset + optional_hdr_size;
    let sections = parse_sections(data, sections_offset, num_sections);

    Ok(PeInfo {
        pe_offset,
        coff_offset,
        optional_offset,
        optional_magic,
        num_sections,
        optional_hdr_size,
        sections,
    })
}

pub fn data_directory(data: &[u8], pe: &PeInfo, index: usize) -> Option<(usize, usize)> {
    let dd_base = match pe.optional_magic {
        0x20B => pe.optional_offset + 112, // PE32+
        0x10B => pe.optional_offset + 96,  // PE32
        _ => return None,
    };
    let dd_offset = dd_base + index * 8;
    if dd_offset + 8 > data.len() {
        return None;
    }
    let rva = u32::from_le_bytes([data[dd_offset], data[dd_offset+1], data[dd_offset+2], data[dd_offset+3]]) as usize;
    let size = u32::from_le_bytes([data[dd_offset+4], data[dd_offset+5], data[dd_offset+6], data[dd_offset+7]]) as usize;
    if rva == 0 { None } else { Some((rva, size)) }
}

pub fn parse_sections(data: &[u8], offset: usize, count: usize) -> Vec<Section> {
    let mut sections = Vec::new();
    for i in 0..count {
        let s = offset + i * 40;
        if s + 40 > data.len() { break; }
        sections.push(Section {
            virtual_address: u32::from_le_bytes([data[s+12], data[s+13], data[s+14], data[s+15]]) as usize,
            virtual_size: u32::from_le_bytes([data[s+8], data[s+9], data[s+10], data[s+11]]) as usize,
            raw_offset: u32::from_le_bytes([data[s+20], data[s+21], data[s+22], data[s+23]]) as usize,
            raw_size: u32::from_le_bytes([data[s+16], data[s+17], data[s+18], data[s+19]]) as usize,
        });
    }
    sections
}

pub fn rva_to_offset(rva: usize, sections: &[Section]) -> Option<usize> {
    for s in sections {
        if rva >= s.virtual_address && rva < s.virtual_address + s.virtual_size {
            let delta = rva - s.virtual_address;
            if delta < s.raw_size {
                return Some(s.raw_offset + delta);
            }
        }
    }
    None
}

pub fn read_cstring(data: &[u8], offset: usize) -> String {
    let mut s = String::new();
    let mut i = offset;
    while i < data.len() && data[i] != 0 {
        s.push(data[i] as char);
        i += 1;
    }
    s
}

pub fn image_base(data: &[u8], pe: &PeInfo) -> u64 {
    match pe.optional_magic {
        0x20B => {
            let off = pe.optional_offset + 24;
            u64::from_le_bytes([
                data[off], data[off+1], data[off+2], data[off+3],
                data[off+4], data[off+5], data[off+6], data[off+7],
            ])
        }
        0x10B => {
            let off = pe.optional_offset + 28;
            u32::from_le_bytes([data[off], data[off+1], data[off+2], data[off+3]]) as u64
        }
        _ => 0,
    }
}

pub fn size_of_image(data: &[u8], pe: &PeInfo) -> u32 {
    let off = pe.optional_offset + 56;
    u32::from_le_bytes([data[off], data[off+1], data[off+2], data[off+3]])
}

pub fn size_of_headers(data: &[u8], pe: &PeInfo) -> u32 {
    let off = pe.optional_offset + 60;
    u32::from_le_bytes([data[off], data[off+1], data[off+2], data[off+3]])
}

pub fn entry_point_rva(data: &[u8], pe: &PeInfo) -> u32 {
    let off = pe.optional_offset + 16;
    u32::from_le_bytes([data[off], data[off+1], data[off+2], data[off+3]])
}
