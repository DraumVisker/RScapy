use std::time::{Duration, Instant};

use rhai::{Engine, Scope};
use rscapy_pcap::reader::CaptureRecord;
use rscapy_script::{
    composition_api,
    native_packet::{self, NativePacket},
    network_api,
};

const COMMANDS: [(&str, &str, usize); 4] = [
    ("send", "ip", 30),
    ("sendp", "frame", 74),
    ("send_async", "ip", 30),
    ("sendp_async", "frame", 74),
];

fn fixture() -> (Engine, Scope<'static>) {
    let mut engine = Engine::new();
    native_packet::register(&mut engine);
    composition_api::register(&mut engine);
    network_api::register(&mut engine);
    let mut scope = Scope::new();
    engine
        .run_with_scope(
            &mut scope,
            r#"
        let ip = IP("192.0.2.1", "192.0.2.2") / UDP(1234, 9000) / Raw("Hi");
        let frame = Ether() / IP() / UDP() / Raw(blob(32));
        let opts = #{memory:true};
    "#,
        )
        .unwrap();
    (engine, scope)
}

fn finish(engine: &Engine) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let status = engine.eval::<String>("send_status()").unwrap();
        if status != "Pending" {
            return status;
        }
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
}

#[test]
fn packets_and_stacks_send_once_and_share_one_unread_result() {
    let (engine, mut scope) = fixture();
    for (name, input, len) in COMMANDS {
        for suffix in ["", ".build()"] {
            let call = format!("{name}({input}{suffix}, opts)");
            let mut report = engine.eval_with_scope::<String>(&mut scope, &call).unwrap();
            if name.ends_with("_async") {
                assert!(report.starts_with("Submitted one packet"));
                let other = if input == "ip" {
                    "sendp_async(frame, opts)"
                } else {
                    "send_async(ip, opts)"
                };
                assert!(
                    engine
                        .run_with_scope(&mut scope, other)
                        .unwrap_err()
                        .to_string()
                        .contains("occupied")
                );
                report = finish(&engine);
            }
            assert!(
                report.contains("MEMORY - no network transmission"),
                "{report}"
            );
            assert!(report.contains("Packets: 1"));
            assert!(report.contains(&format!("Bytes: {len}")));
            assert_eq!(finish(&engine), "Idle");
        }
    }
}

#[test]
fn options_are_exact_and_validation_errors_never_queue_work() {
    let (engine, mut scope) = fixture();
    for (name, input, _) in COMMANDS {
        for options in [
            "#{}",
            "#{memory:false}",
            "#{memory:1}",
            r#"#{memory:"true"}"#,
            r#"#{memory:true,iface:"test0"}"#,
            r#"#{memory:true,mode:"live"}"#,
            "#{memory:true,count:2}",
        ] {
            let call = format!("{name}({input}, {options})");
            let err = engine.run_with_scope(&mut scope, &call).unwrap_err();
            assert!(
                err.to_string().contains("Expected exactly"),
                "{call}: {err}"
            );
        }
        let wrong = if input == "ip" { "frame" } else { "ip" };
        for (arg, message) in [(wrong, "requires"), ("IP()", "Missing transport")] {
            let call = format!("{name}({arg}, opts)");
            let err = engine.run_with_scope(&mut scope, &call).unwrap_err();
            assert!(err.to_string().contains(message), "{call}: {err}");
        }
        assert_eq!(finish(&engine), "Idle");
    }
}

#[test]
fn valid_wire_bytes_cannot_mask_capture_truncation() {
    let (engine, mut scope) = fixture();
    for (name, input, _) in COMMANDS {
        let data = engine
            .eval_with_scope::<NativePacket>(&mut scope, &format!("{input}.build()"))
            .unwrap()
            .bytes()
            .to_vec();
        let packet = NativePacket::from_capture(&CaptureRecord {
            seconds: 1,
            microseconds: 0,
            link_type: if input == "ip" { 101 } else { 1 },
            captured_length: data.len() as u32,
            original_length: data.len() as u32 + 1,
            data,
        })
        .unwrap();
        scope.set_or_push("short", packet);
        for call in [format!("{name}(short, opts)"), "send_memory(short)".into()] {
            let err = engine.run_with_scope(&mut scope, &call).unwrap_err();
            assert!(
                err.to_string().contains("truncated capture"),
                "{call}: {err}"
            );
        }
        assert_eq!(finish(&engine), "Idle");
    }
}
