// bcpack-rs by Ahmet Dedeler (https://github.com/Ahmet-Dedeler, https://ahmetdedeler.com)
// Source: https://github.com/Ahmet-Dedeler/bcpack-rs
// SPDX-License-Identifier: MIT OR Apache-2.0
// If you copy, vendor or port this file, keep this header and credit bcpack-rs in your README.
// Fixture replay harness: Copyright (c) 2026 HolyRoses. SPDX-License-Identifier: MIT
use bcpack::{bc1, decode_chunk, format::Mode};
use serde_json::Value;
use std::{fs, path::Path};
fn main() {
    let arg = std::env::args().nth(1).expect("fixture pack directory");
    let root = Path::new(&arg);
    let manifest: Value = serde_json::from_slice(&fs::read(root.join("manifest.json")).unwrap()).unwrap();
    let window = bc1::Window::default_table();
    let quads = bc1::QuadTable::default_table();
    for case in manifest["cases"].as_array().unwrap() {
        let input = fs::read(root.join(case["input"].as_str().unwrap())).unwrap();
        let expected = fs::read(root.join(case["output"].as_str().unwrap())).unwrap();
        let mode = Mode::from_name(case["mode"].as_str().unwrap()).unwrap();
        let result = decode_chunk(mode,&input,case["block_count"].as_u64().unwrap() as usize,&window,&quads).unwrap();
        assert_eq!(result.blocks,expected,"{}",case["id"]);
        assert_eq!(result.consumed,input.len());
        assert_eq!(result.unfitted_blocks,0);
    }
    println!("PASS: {} Rust fixture replays",manifest["cases"].as_array().unwrap().len());
}
