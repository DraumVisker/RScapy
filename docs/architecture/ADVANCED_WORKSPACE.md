
# Advanced Dracula Workspace

Version: 0.7.0-alpha.10

The workspace uses the shared packet decoder and
existing interactive runtime.

## Protocol tree

Ctrl+T switches between detailed inspection and
an expandable protocol tree.

Up and Down select a decoded layer.

Enter expands or collapses the selected layer.

## Hex inspection

Protocol colors follow actual decoded byte ranges.

Ctrl+H toggles protocol colors.

Ctrl+G toggles selected-layer hex.

Unrecognized bytes and payload use neutral color.

## Searchable command palette

Ctrl+P opens the command popup.

Type a query to filter available workspace actions.

Up and Down select an action.

Enter accepts.

Escape closes the popup.

The palette does not execute scripts, arm network
permissions or transmit packets.

## API completion

F8 and Tab access callable API candidates.

Multiple candidates open a selectable popup.

Enter or Tab accepts the selected candidate.

Escape closes the popup.

## Background capture

The existing single-worker capture controller is
preserved.

Cancellation is cooperative.

F10 remains available while popups are open.

Ctrl+X remains available for capture cancellation.

## Remaining work

Live request-response, complete asynchronous script
execution, live capture acceptance, mouse-driven
panel resizing and advanced completion parsing are
not complete.

The current version is a workspace and capture
milestone rather than full Scapy compatibility.
