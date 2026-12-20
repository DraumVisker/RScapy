use rscapy_script::interactive_runtime::InteractiveRuntime;

#[test]
fn capture_job_is_initially_idle() {
    let mut runtime = InteractiveRuntime::new();

    let result = runtime.submit("print(sniff_status());");

    assert!(result.success);

    assert_eq!(result.output.trim(), "Idle");
}

#[test]
fn background_capture_requires_permission() {
    let mut runtime = InteractiveRuntime::new();

    let result = runtime.submit(r#"sniff_start("lo","",1,100)"#);

    assert!(!result.success);

    assert_eq!(runtime.capture_job_status(), "Idle");
}

#[test]
fn invalid_capture_consumes_permission() {
    let mut runtime = InteractiveRuntime::new();

    runtime.arm_network();

    let result = runtime.submit(r#"sniff_start("lo","",0,100)"#);

    assert!(!result.success);

    assert!(!runtime.network_armed());

    assert_eq!(runtime.capture_job_status(), "Idle");
}

#[test]
fn idle_cancel_does_not_start_capture() {
    let mut runtime = InteractiveRuntime::new();

    let result = runtime.submit("print(sniff_cancel());");

    assert!(result.success);

    assert_eq!(result.output.trim(), "false");
}

#[test]
fn collect_without_job_fails() {
    let mut runtime = InteractiveRuntime::new();

    assert!(!runtime.submit("sniff_collect()").success);
}
