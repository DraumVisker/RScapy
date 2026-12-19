
# Unified TUI Runtime

Version: 0.7.0-alpha.5

RScapy is a native Rust packet crafting and
packet manipulation framework.

The primary interactive entrypoint is:

    rscapy

No subcommand is required.

Existing CLI subcommands remain available
for automation and regression testing.

## Editor

F1: Editor
F2: Console
F3: History
F4: API Help
F5: Execute
F6: Inspector
F7: Hex
F8 or Tab: API completion
F9: Clear console
F10: Exit

Alt+Up and Alt+Down recall submitted scripts
and restore the unfinished draft.

Enter inserts a newline.

## Native scripting

    let pkt = (
        IP("192.0.2.1","192.0.2.2")
        / UDP(49152,9000)
        / Raw("Hello")
    ).build();

    println(pkt);

    pkt.set(0,"ttl",32);

    print(pkt.show());

The scope survives subsequent submissions.

Print and supported println overloads are
captured in the embedded console.

The inspector and hex viewer read the native
packet variable named pkt without evaluating
additional user scripts.

## Limits

Source: 65536 bytes.
Output per submission: 262144 bytes plus marker.
History: 64 submitted blocks.
Operations per evaluation: 100000.

## Current limitations

This milestone provides an initial unified TUI.

History is in-memory only.
The console displays the latest submission.
History browsing preserves source blocks but
does not yet provide a complete output browser.
The inspector currently targets pkt.
Runtime execution is synchronous.
Persistent function definitions across independent
evaluations are not guaranteed.
Failed scripts may leave modified variables.
Full aggregate custom-object memory limits
remain pending.

Persistent searchable history, Zed integration,
variable browser, capture tabs, responsive job
cancellation, configurable shortcuts and full
terminal acceptance tests remain pending.

Network transmission is not introduced here.

Future live network operations must be explicit
and use the shared runtime without requiring
additional startup subcommands.

## Inspector selection

Set inspect_target to a packet variable name from the editor.

For example:

    let inspect_target = "reply";

Both Packet Inspector and Hex Glance follow that variable.

Invalid identifier syntax falls back to pkt.

The target is displayed in the header.
