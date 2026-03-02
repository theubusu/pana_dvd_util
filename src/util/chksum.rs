pub fn adler32_w_skip(data: &[u8], skip: usize) -> u32 {
    const MOD: u32 = 0xFFF1;

    let mut s1: u32 = 1;
    let mut s2: u32 = 0;

    let mut offset = 0;
    let len = data.len();
    let mut block_size = skip * 0x15B0;

    while offset < len {
        if len - offset < block_size {
            block_size = len - offset;
        }

        let end = offset + block_size;
        let mut i = offset;

        while i < end {
            s1 = s1.wrapping_add(data[i] as u32);
            s2 = s2.wrapping_add(s1);
            i += skip;
        }

        s1 %= MOD;
        s2 %= MOD;

        offset = i;
    }

    (s2 << 16) | s1
}