use loam_core::CoreError;
use loam_core::codec::BinaryReader;

pub(crate) fn put_varint(buf: &mut Vec<u8>, mut val: u64) {
    loop {
        let byte = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            buf.push(byte);
            break;
        }
        buf.push(byte | 0x80);
    }
}

pub(crate) fn read_varint(reader: &mut BinaryReader<'_>) -> Result<u64, CoreError> {
    let mut out = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = reader.read_u8()?;
        let low = u64::from(byte & 0x7f);
        if shift == 63 && low > 1 {
            return Err(CoreError::InvalidEncoding(
                "varint overflows u64".to_string(),
            ));
        }
        out |= low << shift;
        if (byte & 0x80) == 0 {
            return Ok(out);
        }
        shift += 7;
    }
    Err(CoreError::InvalidEncoding(
        "varint exceeds 10 bytes".to_string(),
    ))
}

pub(crate) fn read_bool_byte(reader: &mut BinaryReader<'_>) -> Result<bool, CoreError> {
    match reader.read_u8()? {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(CoreError::InvalidEncoding(format!(
            "invalid boolean byte {other}"
        ))),
    }
}

pub(crate) fn encode_bitset(buf: &mut Vec<u8>, indices: &[usize]) {
    let Some(&max_idx) = indices.iter().max() else {
        put_varint(buf, 0);
        return;
    };
    let byte_len = (max_idx / 8) + 1;
    let mut mask = vec![0u8; byte_len];
    for &idx in indices {
        mask[idx / 8] |= 1u8 << (idx % 8);
    }
    put_varint(buf, byte_len as u64);
    buf.extend_from_slice(&mask);
}

pub(crate) fn decode_bitset(
    reader: &mut BinaryReader<'_>,
    base_field_count: usize,
) -> Result<Vec<usize>, CoreError> {
    let byte_len = usize::try_from(read_varint(reader)?)
        .map_err(|_| CoreError::InvalidEncoding("bitset length exceeds usize::MAX".to_string()))?;
    let max_bytes = base_field_count.div_ceil(8);
    if byte_len > max_bytes {
        return Err(CoreError::InvalidEncoding(format!(
            "bitset byte length {byte_len} exceeds max {max_bytes} for {base_field_count} fields"
        )));
    }
    let bytes = reader.read_exact(byte_len)?;
    let mut out = Vec::new();
    for (byte_idx, &b) in bytes.iter().enumerate() {
        for bit in 0..8 {
            if (b & (1u8 << bit)) != 0 {
                let idx = byte_idx * 8 + bit;
                if idx >= base_field_count {
                    return Err(CoreError::InvalidEncoding(format!(
                        "bitset index {idx} out of bounds for base_field_count {base_field_count}"
                    )));
                }
                out.push(idx);
            }
        }
    }
    Ok(out)
}
