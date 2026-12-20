
# Background Capture Engine

Alpha.10 development stage A.

The existing capture backend runs in a worker thread.

Only one background capture is permitted per controller.

Capture remains bounded by the existing packet count,
byte capacity and capture timeout.

The runtime consumes existing one-shot permission
before starting a worker.

Status polling and result collection do not wait
for unfinished network operations.

Cancellation is cooperative.

Capture device initialization is not covered by
a strict end-to-end deadline.

The worker is not forcibly terminated.

Dropping a controller requests cancellation.

## Interactive API

- sniff_start
- sniff_status
- sniff_cancel
- sniff_collect

Ctrl+X requests cancellation in the TUI.

F10 requests cancellation before exiting.

Offline worker tests do not require a capture device.

Live capture acceptance remains pending.

General asynchronous scripting, asynchronous
transmission and live request-response remain pending.
