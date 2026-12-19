use rscapy_packet::standard::{dns, workbench};

const QUERY: &[u8] = &[
    0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 7, 101, 120, 97, 109, 112, 108, 101, 3, 99,
    111, 109, 0, 0, 1, 0, 1,
];

#[test]
fn dns_query_decodes() {
    let message = dns::parse(QUERY).unwrap();

    assert_eq!(message.id, 0x1234);
    assert!(!message.is_response());
    assert_eq!(message.questions.len(), 1);
    assert_eq!(message.questions[0].name, "example.com.");
}

#[test]
fn dns_query_type() {
    let message = dns::parse(QUERY).unwrap();

    assert_eq!(message.questions[0].qtype, 1);
    assert_eq!(dns::type_name(message.questions[0].qtype), "A");
}

#[test]
fn dns_response_with_compression() {
    let mut response = QUERY.to_vec();

    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 1;

    response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);

    let message = dns::parse(&response).unwrap();

    assert!(message.is_response());
    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.answers[0].ttl, 60);
    assert_eq!(message.answers[0].name, "example.com.");
    assert!(dns::render(&message).contains("192.0.2.1"));
}

#[test]
fn dns_pointer_cycle_rejected() {
    let mut offset = 0;

    assert!(dns::read_name(&[0xc0, 0], &mut offset).is_err());
}

#[test]
fn dns_truncated_header() {
    assert!(dns::parse(&[0; 11]).is_err());
}

#[test]
fn dns_truncated_question() {
    assert!(dns::parse(&QUERY[..QUERY.len() - 1]).is_err());
}

#[test]
fn dns_item_limit() {
    let mut packet = vec![0; 12];

    packet[4] = 255;
    packet[5] = 255;

    assert!(dns::parse(&packet).is_err());
}

#[test]
fn dns_all_query_truncations() {
    for length in 0..QUERY.len() {
        assert!(dns::parse(&QUERY[..length]).is_err());
    }
}

#[test]
fn dns_workbench() {
    let result = workbench::inspect("dns", QUERY).unwrap();

    assert!(result.contains("example.com."));
    assert!(result.contains("DNS Query"));
}

#[test]
fn dns_root_name() {
    let mut offset = 0;

    assert_eq!(dns::read_name(&[0], &mut offset).unwrap(), ".",);
}

#[test]
fn dns_binary_label_is_escaped() {
    let mut offset = 0;

    let name = dns::read_name(&[1, 0xff, 0], &mut offset).unwrap();

    let expected = format!("{}255.", char::from(92));

    assert_eq!(name, expected);
}

#[test]
fn dns_trailing_data_rejected() {
    let mut data = QUERY.to_vec();
    data.push(0xff);

    assert!(dns::parse(&data).is_err());
}
