use rscapy_packet::standard::options;

#[test]
fn parse_tcp_mss() {
    let parsed = options::parse(&[2, 4, 5, 180]).unwrap();

    assert_eq!(parsed.len(), 1);

    assert!(options::describe_tcp(&parsed[0]).contains("1460 bytes"));
}

#[test]
fn parse_window_scale() {
    let parsed = options::parse(&[3, 3, 7, 1]).unwrap();

    assert_eq!(parsed.len(), 2);

    assert!(options::describe_tcp(&parsed[0]).contains("Window scale: 7"));
}

#[test]
fn parse_sack_permitted() {
    let parsed = options::parse(&[4, 2, 1, 1]).unwrap();

    assert_eq!(options::describe_tcp(&parsed[0]), "SACK permitted",);
}

#[test]
fn parse_timestamps() {
    let parsed = options::parse(&[8, 10, 0, 0, 0, 1, 0, 0, 0, 2]).unwrap();

    let description = options::describe_tcp(&parsed[0]);

    assert!(description.contains("TSval=1"));
    assert!(description.contains("TSecr=2"));
}

#[test]
fn parse_sack_blocks() {
    let parsed = options::parse(&[5, 10, 0, 0, 0, 100, 0, 0, 0, 200]).unwrap();

    assert!(options::describe_tcp(&parsed[0]).contains("[100, 200)"));
}

#[test]
fn end_of_list_stops_parsing() {
    let parsed = options::parse(&[1, 0, 255, 255]).unwrap();

    assert_eq!(parsed.len(), 2);
}

#[test]
fn unknown_option_preserved() {
    let parsed = options::parse(&[99, 4, 1, 2]).unwrap();

    assert_eq!(parsed[0].kind, 99);
    assert_eq!(parsed[0].data, vec![1, 2]);
}

#[test]
fn truncated_option_rejected() {
    assert!(options::parse(&[2, 4, 1]).is_err());
}

#[test]
fn zero_option_length_rejected() {
    assert!(options::parse(&[2, 0]).is_err());
}

#[test]
fn missing_option_length_rejected() {
    assert!(options::parse(&[2]).is_err());
}

#[test]
fn oversized_options_rejected() {
    assert!(options::parse(&[1; 41]).is_err());
}

#[test]
fn invalid_mss_length_reported() {
    let parsed = options::parse(&[2, 3, 1]).unwrap();

    assert!(options::describe_tcp(&parsed[0]).contains("invalid option length"));
}

#[test]
fn ipv4_router_alert() {
    let rendered = options::render("ipv4", &[148, 4, 0, 0]).unwrap();

    assert!(rendered.contains("Router alert"));
}

#[test]
fn invalid_window_scale_reported() {
    let parsed = options::parse(&[3, 3, 15]).unwrap();

    assert!(options::describe_tcp(&parsed[0]).contains("out of range"));
}
