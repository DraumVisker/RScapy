use super::*;

#[test]
fn rejects_elevated_or_unknown_identity() {
    let normal = "Uid: 1000 1000 1000 1000\nGid: 1000 1000 1000 1000\nGroups: 1000\nCapPrm: 0\nCapEff: 0\nCapInh: 0\nCapAmb: 0";
    assert!(unprivileged(normal));
    assert!(!unprivileged(""));
    assert!(!unprivileged(&normal.replace("1000", "0")));
    assert!(!unprivileged(&normal.replace("CapEff: 0", "CapEff: 2000")));
}

#[test]
fn validates_and_pins_input() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("-i any.pcap");
    let name = path.to_str().unwrap();
    let header = [
        212, 195, 178, 161, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0,
    ];
    fs::write(&path, header)?;
    let link = dir.path().join("link.pcap");
    std::os::unix::fs::symlink(&path, &link)?;
    assert!(snapshot(link.to_str().unwrap()).is_err());
    let mut pinned = snapshot(name)?;
    assert!(pinned.set_len(0).is_err());
    fs::write(&path, [0; 24])?;
    assert!(snapshot(name).is_err());
    let mut data = Vec::new();
    pinned.read_to_end(&mut data)?;
    assert_eq!(data, header);
    fs::write(&path, [header.as_slice(), &[1]].concat())?;
    assert!(snapshot(name).is_err());
    File::create(&path)?.set_len(MAX_BYTES + 1)?;
    assert!(snapshot(name).is_err());
    let ng = dir.path().join("test.pcapng");
    fs::write(
        &ng,
        [
            10, 13, 13, 10, 28, 0, 0, 0, 77, 60, 43, 26, 1, 0, 0, 0, 255, 255, 255, 255, 255, 255,
            255, 255, 28, 0, 0, 0, 1, 0, 0, 0, 20, 0, 0, 0, 1, 0, 0, 0, 255, 255, 0, 0, 20, 0, 0,
            0,
        ],
    )?;
    snapshot(ng.to_str().unwrap())?;
    Ok(())
}
