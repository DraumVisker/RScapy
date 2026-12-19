pub fn render(data: &[u8]) -> String {
    const MAX_DISPLAY: usize = 4096;

    let mut output = String::new();

    for (index, chunk) in data
        .iter()
        .take(MAX_DISPLAY)
        .copied()
        .collect::<Vec<_>>()
        .chunks(16)
        .enumerate()
    {
        output.push_str(&format!("{:08x}  ", index * 16));

        for byte in chunk {
            output.push_str(&format!("{byte:02x} "));
        }

        for _ in chunk.len()..16 {
            output.push_str("   ");
        }

        output.push_str(" |");

        for byte in chunk {
            let character = if byte.is_ascii_graphic() {
                char::from(*byte)
            } else {
                char::from(46)
            };

            output.push(character);
        }

        output.push_str(
            "|
",
        );
    }

    if data.len() > MAX_DISPLAY {
        output.push_str(&format!(
            "
Display limited to {MAX_DISPLAY} bytes."
        ));
    }

    output
}
