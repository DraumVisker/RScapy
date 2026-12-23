use rscapy_script::api_inventory;

#[test]
fn registry_status_matches_public_help_and_completion() {
    let runtime = rscapy_script::interactive_runtime::InteractiveRuntime::new();
    let completions = runtime.complete("");
    let registry = api_inventory::registry().unwrap();
    let catalog = rscapy_packet::standard::catalog::Catalog::standard().unwrap();
    for entry in registry.list() {
        let name = &entry.name;
        let callable = entry.status.callable();
        assert_eq!(completions.contains(name), callable, "completion: {name}");
        assert_eq!(api_inventory::help(name).is_ok(), callable, "help: {name}");
        // Protocol help can exist independently of a constructor (e.g. ARP).
        let topic = api_inventory::user_help_topic(name);
        if let Ok(meta) = catalog.protocol_metadata(&rscapy_packet::payload::protocol_id(name)) {
            assert!(
                topic
                    .unwrap()
                    .starts_with(&format!("Protocol: {} ({})", meta.name, meta.id)),
                "{name}"
            );
        } else {
            assert_eq!(topic, api_inventory::help(name), "topic: {name}");
        }
    }
}

#[test]
fn visualization_methods_have_help_and_completion() {
    let runtime = rscapy_script::interactive_runtime::InteractiveRuntime::new();
    for name in [
        "Packet.pdfdump",
        "Packet.psdump",
        "PacketList.plot",
        "PacketList.multiplot",
        "PacketList.diffplot",
        "PacketList.afterglow",
        "PacketList.timeline",
        "PacketList.sequence",
        "PacketList.protocols",
        "PacketList.histogram",
        "PacketList.bandwidth",
    ] {
        assert!(api_inventory::user_help_topic(name).is_ok(), "{name}");
        assert!(runtime.complete(name).iter().any(|s| s == name), "{name}");
    }
}

#[test]
fn public_help_lists_registered_protocols() {
    let output = api_inventory::user_help().unwrap();

    for name in [
        "ethernet",
        "arp",
        "rarp",
        "vlan",
        "ipv4",
        "ipv6",
        "icmp",
        "icmpv6",
        "tcp",
        "udp",
        "dns",
        "bootp",
        "dhcp",
        "dhcpv6",
        "ipv6_hop",
        "ipv6_routing",
        "ipv6_fragment",
        "ipv6_destination",
    ] {
        assert!(output.contains(name), "{name}");
    }
}

#[test]
fn unavailable_commands_are_hidden() {
    let output = api_inventory::user_help().unwrap();

    for name in ["sendpfast(", "srp1(", "srloop(", "sr1(", "load_contrib("] {
        assert!(!output.contains(name), "{name}");
    }
}

#[test]
fn public_inventory_excludes_planned_entries() {
    let output = api_inventory::inventory().unwrap();

    assert!(!output.contains(" | planned | "));
}

#[test]
fn planned_command_help_is_rejected() {
    assert!(api_inventory::user_help_topic("sendpfast").is_err());
}

#[test]
fn partial_callable_commands_remain_visible() {
    let output = api_inventory::user_help().unwrap();

    assert!(output.contains("send(packet)"));
    assert!(output.contains("sniff("));
    assert!(output.contains("AsyncSniffer("));
}

#[test]
fn protocol_help_shows_fields() {
    let output = api_inventory::user_help_topic("ipv4").unwrap();

    assert!(output.contains("ttl"));
    assert!(output.contains("Fields:"));
}

#[test]
fn scapy_protocol_aliases_are_supported() {
    assert_eq!(
        api_inventory::user_help_topic("IP").unwrap(),
        api_inventory::user_help_topic("ipv4").unwrap(),
    );

    assert_eq!(
        api_inventory::user_help_topic("Ether").unwrap(),
        api_inventory::user_help_topic("ethernet").unwrap(),
    );
}

#[test]
fn unknown_topic_is_rejected() {
    assert!(api_inventory::user_help_topic("not_a_real_protocol").is_err());
}

#[test]
fn help_does_not_remove_internal_roadmap() {
    let registry = api_inventory::registry().unwrap();

    assert!(registry.counts().planned > 0);
}
