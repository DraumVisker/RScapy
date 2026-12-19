use std::path::Path;

pub fn convert_to_pcap(source: &Path, destination: &Path) -> Result<usize, String> {
    if destination.exists() {
        return Err("Destination already exists".into());
    }

    let mut capture = pcap::Capture::from_file(source).map_err(|error| error.to_string())?;

    let mut output = capture
        .savefile(destination)
        .map_err(|error| error.to_string())?;

    let mut count = 0usize;

    loop {
        match capture.next_packet() {
            Ok(packet) => {
                output.write(&packet);
                count = count.saturating_add(1);
            }

            Err(pcap::Error::NoMorePackets) => break,

            Err(error) => return Err(error.to_string()),
        }
    }

    output.flush().map_err(|error| error.to_string())?;

    Ok(count)
}
