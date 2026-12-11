use std::{env, fs, io, path::PathBuf};

fn word(image: &mut [u8], offset: usize, value: u16) {
    image[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn dword(image: &mut [u8], offset: usize, value: u32) {
    image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn main() -> io::Result<()> {
    let path = env::args_os().nth(1).map(PathBuf::from).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "usage: object_pe OUTPUT.exe")
    })?;
    let caller = [0x8b, 0x01, 0xff, 0x50, 0x04, 0xc3];
    let method = [
        0x8b, 0x41, 0x04, 0x03, 0x44, 0x24, 0x08, 0x89, 0x41, 0x04, 0x50, 0xe8, 0x10, 0x00, 0x00,
        0x00, 0x03, 0x41, 0x04, 0xc3,
    ];
    let helper = [0xb8, 0x20, 0x00, 0x00, 0x00, 0xc2, 0x04, 0x00];

    // Match the repository's minimal PE32 test image layout.
    let mut image = [0; 0x600];
    image[..2].copy_from_slice(b"MZ");
    dword(&mut image, 0x3c, 0x80);
    image[0x80..0x84].copy_from_slice(b"PE\0\0");
    word(&mut image, 0x84, 0x14c);
    word(&mut image, 0x86, 2);
    word(&mut image, 0x94, 224);
    word(&mut image, 0x96, 0x102);

    let optional = 0x98;
    word(&mut image, optional, 0x10b);
    word(&mut image, optional + 68, 3);
    for (offset, value) in [
        (16, 0x1000),
        (28, 0x400000),
        (32, 0x1000),
        (36, 0x200),
        (56, 0x3000),
        (60, 0x200),
        (92, 16),
    ] {
        dword(&mut image, optional + offset, value);
    }

    for (section, name, values) in [
        (
            optional + 224,
            b".text\0\0\0",
            [0x48, 0x1000, 0x200, 0x200, 0x60000020],
        ),
        (
            optional + 264,
            b".data\0\0\0",
            [0x300, 0x2000, 0x200, 0x400, 0xc0000040],
        ),
    ] {
        image[section..section + 8].copy_from_slice(name);
        for (offset, value) in [8, 12, 16, 20, 36].into_iter().zip(values) {
            dword(&mut image, section + offset, value);
        }
    }
    image[0x200..0x240].fill(0xcc);
    image[0x200..0x200 + caller.len()].copy_from_slice(&caller);
    image[0x220..0x220 + method.len()].copy_from_slice(&method);
    image[0x240..0x240 + helper.len()].copy_from_slice(&helper);
    fs::write(path, image)
}
