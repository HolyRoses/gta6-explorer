// bcpack-rs by Ahmet Dedeler (https://github.com/Ahmet-Dedeler, https://ahmetdedeler.com)
// Source: https://github.com/Ahmet-Dedeler/bcpack-rs
// SPDX-License-Identifier: MIT OR Apache-2.0
// If you copy, vendor or port this file, keep this header and credit bcpack-rs in your README.
// Fixture authoring harness: Copyright (c) 2026 HolyRoses. SPDX-License-Identifier: MIT
//! Author complete synthetic streams through bcpack-rs; no retail files are read.

use bcpack::{bc1, bc7, decode_chunk, encode, format::{self, Mode}};
use serde_json::{json, Value};
use std::{fs, path::Path};

fn set_byte(rows: &mut [Vec<u16>], mode: Mode, block: usize, lane: usize, byte: u8) {
    if mode.symbols_per_block() == 1 {
        rows[lane][block] = byte as u16;
    } else {
        let (even, odd) = format::deinterleave(byte);
        rows[lane][2 * block] = even;
        rows[lane][2 * block + 1] = odd;
    }
}

fn controls(mode: Mode) -> Vec<usize> {
    match mode {
        Mode::Bc6h => (0..14).flat_map(|m| (0..if m < 10 {32} else {1}).map(move |p| m | p << 5)).collect(),
        Mode::Bc7 => bc7::Tables::default_table().control.iter().enumerate().filter_map(|(k,v)| v.map(|_| k)).collect(),
        _ => vec![0],
    }
}

fn rows(mode: Mode, blocks: usize, residuals: bool) -> Vec<Vec<u16>> {
    let mut rows = vec![vec![0; blocks * mode.symbols_per_block()]; mode.alphabet_bits().len()];
    if residuals {
        for (lane, &bits) in mode.alphabet_bits().iter().enumerate().skip(2) {
            if lane == 15 { continue; }
            let mask = (1usize << (bits + 1)) - 1;
            for (i, value) in rows[lane].iter_mut().enumerate() {
                *value = ((i * 37 + lane * 19 + (i >> 2)) & mask) as u16;
            }
        }
    }
    let control = match mode {
        Mode::Bc6h => Some(10),
        Mode::Bc7 => Some(bc7::Tables::default_table().control.iter().position(|v| v.is_some_and(|c| c.mode == 6)).unwrap()),
        _ => None,
    };
    if let Some(code) = control {
        for b in 0..blocks {
            rows[15][2*b] = (code & 31) as u16;
            rows[15][2*b+1] = (code >> 5) as u16;
        }
    }
    rows
}

fn encode_rows(mode: Mode, rows: &[Vec<u16>], fragment: usize) -> Vec<u8> {
    let lanes: Vec<_> = rows.iter().map(|row| row.chunks(fragment).map(|chunk| encode::Fragment {
        symbols: chunk.to_vec(), q: 0, z: 0,
    }).collect()).collect();
    encode::encode_lanes(mode.alphabet_bits(), &lanes).expect("authoring encode")
}

fn main() {
    let output = std::env::args().nth(1).expect("candidate directory");
    let root = Path::new(&output);
    fs::create_dir_all(root).unwrap();
    let window = bc1::Window::default_table();
    let quads = bc1::QuadTable::default_table();
    let mut cases = Vec::<Value>::new();
    for mode in Mode::ALL {
        let preset_entries = [0usize, 1, 16, 63, 126, 127, 191, 247];
        let mut authored: Vec<(&str, Vec<Vec<u16>>, usize)> = Vec::new();
        authored.push(("neutral", rows(mode, 2, false), 64));
        for kind in ["endpoint-presets", "index-presets", "split-presets"] {
            let mut s = rows(mode, 8, kind == "split-presets");
            for b in 0..8 {
                let ep = if kind == "index-presets" {0} else {b + preset_entries[b] + 1};
                let ix = if kind == "endpoint-presets" {0} else {b + preset_entries[7-b] + 1};
                let (d,x) = format::reference_codes(ep,ix);
                set_byte(&mut s,mode,b,0,d); set_byte(&mut s,mode,b,1,x);
            }
            authored.push((kind,s,64));
        }
        // Selected storage slots withdrawn by the November 28 endpoint audit.
        // These are slot numbers only, never copied endpoint-table contents.
        let audit_slots: Option<[usize;8]> = match mode {
            Mode::Bc3 => Some([2,29,30,35,71,126,166,246]),
            Mode::Bc4 => Some([25,84,93,119,154,184,223,247]),
            Mode::Bc5 => Some([3,16,24,70,112,166,211,251]),
            _ => None,
        };
        if let Some(slots) = audit_slots {
            let mut s = rows(mode,slots.len(),false);
            for (b,slot) in slots.into_iter().enumerate() {
                let (d,x) = format::reference_codes(b+256-slot,0);
                set_byte(&mut s,mode,b,0,d); set_byte(&mut s,mode,b,1,x);
            }
            authored.push(("audit-endpoint-slots",s,64));
        }
        if mode == Mode::Bc1 {
            let mut s = rows(mode,256,false);
            for row in s.iter_mut().take(12).skip(8) {
                for (rank,value) in row.iter_mut().enumerate() { *value=rank as u16; }
            }
            authored.push(("quadrant-ranks",s,64));
        }
        for (kind, blocks, frag) in [("history-transitions",48,64), ("ring-fragments",520,31)] {
            let mut s = rows(mode,blocks,true);
            let codes = controls(mode);
            for b in 0..blocks {
                let distances = [0usize,1,2,7,63,127,255];
                let ep = distances[b % distances.len()].min(b);
                let ix = distances[(b+3) % distances.len()].min(b);
                let (d,x) = format::reference_codes(ep,ix);
                set_byte(&mut s,mode,b,0,d); set_byte(&mut s,mode,b,1,x);
                if matches!(mode,Mode::Bc6h|Mode::Bc7) {
                    let code = codes[b % codes.len()];
                    s[15][2*b] = (code & 31) as u16; s[15][2*b+1] = (code >> 5) as u16;
                }
            }
            authored.push((kind,s,frag));
        }
        if matches!(mode,Mode::Bc6h|Mode::Bc7) {
            let codes = controls(mode);
            let mut s = rows(mode,codes.len(),true);
            for (b,&code) in codes.iter().enumerate() {
                s[15][2*b] = (code & 31) as u16; s[15][2*b+1] = (code >> 5) as u16;
            }
            authored.push(("control-sweep",s,47));
        }
        let mut streams: Vec<_> = authored.into_iter().map(|(name,s,frag)| {
            let stream = encode_rows(mode,&s,frag); (name,s,stream,json!({"fragment_symbols":frag,"q":0,"z":0}))
        }).collect();
        let seed = 0x4852_4649_5854_0000u64 | mode.codec() as u64;
        let (stream,s) = encode::synthetic(mode,seed,64,13);
        streams.push(("seeded-rans",s,stream,json!({"seed":seed.to_string(),"max_fragment_symbols":13,"method":"encode::synthetic"})));
        for (kind, symbols, stream, recipe) in streams {
            let blocks = symbols[0].len() / mode.symbols_per_block();
            let decoded = decode_chunk(mode,&stream,blocks,&window,&quads).expect("Rust candidate decode");
            assert_eq!(decoded.consumed,stream.len(),"trailing input: {} {}",mode.name(),kind);
            let id = format!("{}-{}",mode.name(),kind);
            fs::write(root.join(format!("{id}.bcpack")),&stream).unwrap();
            fs::write(root.join(format!("{id}.rust.bcn")),&decoded.blocks).unwrap();
            fs::write(root.join(format!("{id}.lanes.json")),serde_json::to_vec(&symbols).unwrap()).unwrap();
            cases.push(json!({"id":id,"mode":mode.name(),"codec":mode.codec() >> 2,"rds5_codec_bits":mode.codec(),
                "block_count":blocks,"block_bytes":mode.block_bytes(),"output_size":decoded.blocks.len(),
                "generation":recipe,"lane_alphabet_bits":mode.alphabet_bits(),"rust_consumed_bytes":decoded.consumed}));
            println!("authored {id}: {} bytes -> {} bytes",stream.len(),decoded.blocks.len());
        }
    }
    fs::write(root.join("cases.json"),serde_json::to_vec_pretty(&cases).unwrap()).unwrap();
}
