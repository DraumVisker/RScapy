//! Select complete frames from one bounded capture, retaining interface IDs.
//! Run with `cargo run -p rscapy-sdk --example offline_replay -- INPUT OUTPUT.pcapng`.
use rscapy::prelude::CaptureCollection;
use std::{env, path::Path};

fn main() -> Result<(), String> {
    let mut args = env::args_os().skip(1);
    let (Some(input), Some(output), None) = (args.next(), args.next(), args.next()) else {
        return Err("Usage: offline_replay INPUT OUTPUT.pcapng".into());
    };
    let source = CaptureCollection::read(Path::new(&input))?;
    let mut complete = CaptureCollection::default();
    for (index, record) in source.records().iter().enumerate() {
        if record.captured_length == record.original_length {
            complete.push_from(&source, index)?;
        }
    }
    if complete.is_empty() {
        return Err("No complete frames to export".into());
    }
    complete.write_pcapng(Path::new(&output))?;
    println!("Exported {} of {} frames", complete.len(), source.len());
    Ok(())
}
