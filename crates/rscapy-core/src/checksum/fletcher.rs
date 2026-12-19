pub fn fletcher16(data: &[u8]) -> u16 {
    let mut a = 0u32;
    let mut b = 0u32;

    for &byte in data {
        a = (a + u32::from(byte)) % 255;
        b = (b + a) % 255;
    }

    ((b << 8) | a) as u16
}

pub fn fletcher32(words: &[u16]) -> u32 {
    let mut a = 0u32;
    let mut b = 0u32;

    for &word in words {
        a = (a + u32::from(word)) % 65535;
        b = (b + a) % 65535;
    }

    (b << 16) | a
}
