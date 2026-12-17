//! Synthetic Xbox 360 images. The PE raw offset deliberately differs from
//! the RVA so a conventional on-disk PE mapping would read the wrong bytes.

use std::{fs, process::Command};

use zword::{
    analysis::{Limits, analyze_function},
    artifact::{self, ArtifactKind},
    image::{Image, unsupported_native_layout},
    ir::{LiftStatus, lift_function},
};

#[path = "common/native_fixtures.rs"]
mod fixtures;

const PAYLOAD: usize = 0x400;
const NT: usize = PAYLOAD + 0x80;
const TEXT: usize = NT + 248;
const BASE: u32 = 0x8200_0000;
const ENTRY: u32 = BASE + 0x1000;

fn be(bytes: &mut [u8], at: usize, word: u32) {
    bytes[at..at + 4].copy_from_slice(&word.to_be_bytes());
}

fn le(bytes: &mut [u8], at: usize, word: u32) {
    bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
}

fn plain() -> Vec<u8> {
    let mut b = vec![0; PAYLOAD + 0x3000];
    b[..4].copy_from_slice(b"XEX2");
    be(&mut b, 4, 1);
    be(&mut b, 8, PAYLOAD as u32);
    be(&mut b, 16, 0x100);
    be(&mut b, 20, 3);
    be(&mut b, 24, 0x3ff);
    be(&mut b, 28, 0x40);
    be(&mut b, 32, 0x10100);
    be(&mut b, 36, ENTRY);
    be(&mut b, 40, 0x10201);
    be(&mut b, 44, BASE);
    be(&mut b, 0x40, 8);
    be(&mut b, 0x100, 0x19c);
    be(&mut b, 0x104, 0x3000);
    be(&mut b, 0x210, BASE);
    be(&mut b, 0x280, 1);

    b[PAYLOAD..PAYLOAD + 2].copy_from_slice(b"MZ");
    le(&mut b, PAYLOAD + 60, 0x80);
    b[NT..NT + 4].copy_from_slice(b"PE\0\0");
    le(&mut b, NT + 4, 0x0002_01f2); // two sections, PowerPCBE
    le(&mut b, NT + 20, 0x0102_00e0); // 32-bit executable, 224-byte optional header
    le(&mut b, NT + 24, 0x10b);
    le(&mut b, NT + 40, 0x1004);
    le(&mut b, NT + 52, BASE);
    le(&mut b, NT + 80, 0x3000);
    le(&mut b, NT + 84, 0x200);
    le(&mut b, NT + 92, 14); // Xbox
    for (i, name, rva, flags) in [
        (0, b".text", 0x1000, 0x6000_0020),
        (1, b".data", 0x2000, 0xc000_0040),
    ] {
        let s = TEXT + i * 40;
        b[s..s + 5].copy_from_slice(name);
        le(&mut b, s + 8, 16);
        le(&mut b, s + 12, rva);
        le(&mut b, s + 16, 16);
        le(&mut b, s + 20, 0x200 + i as u32 * 16);
        le(&mut b, s + 36, flags);
    }
    be(&mut b, PAYLOAD + 0x1000, 0x3860_002a); // li r3, 42
    be(&mut b, PAYLOAD + 0x1004, 0x4e80_0020); // blr
    be(&mut b, PAYLOAD + 0x2000, 0xabcd_ef12);
    b
}

fn lift(image: &Image) -> zword::ir::FunctionIr {
    let limits = Limits {
        max_instructions: 8,
        max_blocks: 4,
    };
    let graph = analyze_function(image, u64::from(ENTRY), limits).unwrap();
    assert_eq!(graph.format, "xex");
    assert_eq!(graph.architecture, "ppc64");
    lift_function(&graph)
}

#[test]
fn maps_rvas_and_lifts_big_endian_code() {
    let tmp = fixtures::Scratch::new("xex-plain");
    let path = tmp.0.join("no-extension");
    fs::write(&path, plain()).unwrap();
    let info = artifact::inspect(&path, 8).unwrap();
    assert_eq!(info.kind, ArtifactKind::Xex);
    assert!(info.image_status.is_none());
    assert_eq!(info.xex.unwrap().entry, Some(u64::from(ENTRY)));
    let image = Image::open(&path).unwrap();
    assert_eq!(image.info.entry, Some(u64::from(ENTRY)));
    let text = &image.info.segments[1];
    assert_eq!(text.name.as_deref(), Some(".text"));
    assert_eq!(text.file_offset, 0x1400);
    assert!(text.executable && !text.writable);
    assert!(image.info.segments[2].writable);
    assert_eq!(
        image.read_code(u64::from(ENTRY), 4).unwrap(),
        [0x38, 0x60, 0, 42]
    );
    assert!(image.read_code(0x8200_2000, 4).is_err());
    let data = image.read_mapped_bytes(0x8200_2000, 4).unwrap();
    assert_eq!(data.file_offset, 0x2400);
    assert_eq!(data.bytes, [0xab, 0xcd, 0xef, 0x12]);
    let ir = lift(&image);
    assert_eq!(ir.exact_count, 2);
    assert_eq!(ir.opaque_count, 0);
}

#[test]
fn calls_do_not_inherit_the_elf_abi() {
    let tmp = fixtures::Scratch::new("xex-call");
    let path = tmp.0.join("default.xex");
    let mut bytes = plain();
    for word in [0x4800_0009, 0x4e80_0421] {
        // bl .+8, bctrl
        be(&mut bytes, PAYLOAD + 0x1000, word);
        fs::write(&path, &bytes).unwrap();
        let ir = lift(&Image::open(&path).unwrap());
        assert_eq!(ir.blocks[0].instructions[0].status, LiftStatus::Opaque);
    }
}

#[test]
fn cli_falls_back_to_security_load_address_and_pe_entry() {
    let tmp = fixtures::Scratch::new("xex-inspect");
    let path = tmp.0.join("default.xex");
    let mut bytes = plain();
    be(&mut bytes, 20, 1);
    fs::write(&path, bytes).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .arg("inspect")
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["kind"], "xex");
    assert_eq!(json["image"]["entry"], "0x82001004");
    assert_eq!(json["image"]["architecture"], "ppc64");
    assert!(json["xex"]["entry"].is_null());
}

#[test]
fn reports_metadata_without_decoding_unsupported_payloads() {
    let tmp = fixtures::Scratch::new("xex-unsupported");
    let path = tmp.0.join("default.xex");
    for (at, value, reason) in [
        (0x45, 1, "encrypted"),
        (0x47, 2, "compressed"),
        (7, 0x10, "patch"),
    ] {
        let mut bytes = plain();
        bytes[at] = value;
        bytes[PAYLOAD..].fill(0xff);
        fs::write(&path, bytes).unwrap();
        let info = artifact::inspect(&path, 8).unwrap();
        assert_eq!(info.xex.unwrap().base_address, u64::from(BASE));
        assert!(info.image.is_none());
        let status = info.image_status.unwrap();
        assert_eq!(status.status, "unsupported");
        assert!(status.reason.contains(reason));
        assert!(unsupported_native_layout(
            &Image::open(&path).err().unwrap()
        ));
    }
}

#[test]
fn malformed_layouts_never_supply_an_image() {
    let tmp = fixtures::Scratch::new("xex-malformed");
    let path = tmp.0.join("default.xex");
    let check = |bytes: &[u8]| {
        fs::write(&path, bytes).unwrap();
        let info = artifact::inspect(&path, 8).unwrap();
        assert_eq!(info.kind, ArtifactKind::Xex);
        assert!(info.image.is_none());
        assert_eq!(info.image_status.unwrap().status, "malformed");
        assert!(Image::open(&path).is_err());
    };
    let bytes = plain();
    for n in [4, 23, PAYLOAD - 1, bytes.len() - 1] {
        check(&bytes[..n]);
    }
    for (at, word) in [
        (20, u32::MAX),
        (28, 0x100),
        (40, 0x10100),
        (0x40, 7),
        (0x280, u32::MAX),
        (44, 0xffff_f000),
        (36, ENTRY + 1),
        (36, BASE + 0x2000),
    ] {
        let mut bytes = plain();
        be(&mut bytes, at, word);
        check(&bytes);
    }
    for (at, word) in [
        (PAYLOAD + 60, u32::MAX),
        (NT + 84, 0x100),
        (TEXT + 8, u32::MAX),
        (TEXT + 52, 0x1008),
    ] {
        let mut bytes = plain();
        le(&mut bytes, at, word);
        check(&bytes);
    }
}

#[test]
fn uses_64_bit_registers_and_32_bit_addresses_without_elf_entry_folding() {
    use zword::ir::{Effect, Location, Value};
    let tmp = fixtures::Scratch::new("xex-width");
    let path = tmp.0.join("default.xex");
    let mut bytes = plain();
    be(&mut bytes, PAYLOAD + 0x1000, 0x3c4c_0001); // addis r2, r12, 1
    be(&mut bytes, PAYLOAD + 0x1004, 0x9064_0008); // stw r3, 8(r4)
    be(&mut bytes, PAYLOAD + 0x1008, 0x4e80_0020); // blr
    fs::write(&path, bytes).unwrap();
    let ir = lift(&Image::open(&path).unwrap());
    let insns = &ir.blocks[0].instructions;
    let Effect::Write {
        destination: Location::Register { slice },
        value: Value::Binary { left, .. },
        ..
    } = &insns[0].effects[0]
    else {
        panic!("expected addis reading r12")
    };
    assert_eq!(slice.bits, 64);
    assert!(
        matches!(left.as_ref(), Value::Read { location } if matches!(location.as_ref(), Location::Register {slice} if slice.root.as_str() == "ppc_r12"))
    );
    let Effect::Write {
        destination: Location::Memory { address, .. },
        ..
    } = &insns[1].effects[0]
    else {
        panic!("expected stw")
    };
    assert_eq!(address.address_bits, 32);
    assert_eq!(address.base.as_ref().unwrap().bits, 32);
}
