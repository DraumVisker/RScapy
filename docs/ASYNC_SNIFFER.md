# AsyncSniffer in Rhai

`AsyncSniffer` processes a bounded capture and returns a `CaptureCollection`. **Offline `start()` finishes synchronously by default.** In 1.2.0, `interval_ms` selects a cancellable offline worker. Live acquisition also runs in a background worker. Rhai packet callbacks always run on the script thread.

## Offline examples

Run each block as a separate Rhai submission from the repository root using a build that includes `AsyncSniffer`. The fixture `fixtures/pcap/analysis-arp.pcap` contains one ARP frame. Neither example opens an interface or requires network authorization.

### Read a file and join

```rhai
let s = AsyncSniffer(#{offline: "fixtures/pcap/analysis-arp.pcap"});
print(s.status());
s.start();
let capture = s.join();
print(s.status());
print(s.running);
print(capture.length);
capture[0].haslayer("ARP")
```

Expected output, including the final expression:

```text
Idle
Completed
false
1
true
```

`capture[0]` decodes the first stored record. After `start()` returns, `s.results`, `s.join(0)` and `s.stop()` all give the completed offline result. None of them reads the file again. Call `s.start()` again to replay it.

### Filter a collection, run callbacks and stop

```rhai
let input = rdpcap("fixtures/pcap/analysis-arp.pcap", 1);
let s = AsyncSniffer(#{
    offline: input,
    store: false,
    started_callback: || print("started"),
    lfilter: |p| p.haslayer("ARP"),
    prn: |p| p.wirelen,
    stop_filter: |p| p.haslayer("ARP")
});
s.start();
let records = s.stop();
print(s.count);
print(records.length);
s.join().length
```

Expected output:

```text
started
42
1
0
0
```

`prn` returns the frame's wire length, which the runtime prints. The ARP frame triggers `stop_filter` and counts as accepted. `store: false` leaves the result empty, not pending. The final `join()` returns the cached result without printing the frame length a second time. Here `stop()` retrieves a finished run; it cannot interrupt synchronous file processing.

### Replay synthetic packets

The standalone evaluator and interactive runtime each have an independent job slot. The map form requires `offline`; an invalid source never starts live capture.

```rhai
let packet = (IP()/UDP(9000)/Raw("Hi")).build();
let batch = sniff(#{offline: [packet, packet], count: 1});
sniff_start(#{offline: batch});
let result = sniff_collect(0);
result.length == 1 && raw(result[0]) == raw(packet)
```

Map-based offline `sniff_start` completes synchronously. Collect the result once before starting another job. `sniff_collect()` polls, `sniff_collect(ms)` waits up to 2,000 ms, and collecting an idle slot is an error. A pending worker returns `()`.

### Cancellable replay

```rhai
let packet = (IP()/UDP(9000)/Raw("Hi")).build();
let input = sniff(PacketList([packet, packet]), 2);
let s = AsyncSniffer(#{offline: input, interval_ms: 10});
s.start();
let batch = s.join(2000);
batch.length == 2 && s.count == 2
```

`sniff(source [, count])` copies a packet, packet list or capture into a bounded collection. Use the `offline` map for file paths, arrays or callbacks. For an existing collection, `sniff_start(input, 10)` followed by `sniff_collect(2000)` uses the same worker without a handle. Map-based `sniff` and `sniff_start` stay synchronous and reject `interval_ms`.

The worker waits the specified number of milliseconds **before each record**, including the first; zero still selects a worker. Both the interval and the total requested delay must fit in 2,000 ms. Scheduler overhead can extend elapsed time. Files are loaded synchronously at start. Without a filter, `count` limits the input prefix; with a filter, the worker can replay up to 32 records before callback evaluation. `started_callback` runs on submission; packet callbacks run on collection. `stop` requests cancellation and returns the completed prefix after processing. An empty collection is distinct from a pending `()` result. Collect using the handle to apply its callbacks; `sniff_collect` drains the raw worker batch instead.

## Callback order

1. `started_callback: || ...` runs once after offline input is available or after the live job is submitted. Its return value is ignored. For live capture this is not confirmation that the interface opened successfully.
2. `lfilter: |p| ...` must return a Boolean. A rejected packet skips `prn`, `stop_filter`, counting and storage. Offline, `filter` is an alias for `lfilter`; use only one. Offline BPF strings are not supported.
3. `prn: |p| ...` runs for each accepted packet. A non-unit return value is printed automatically. Use `prn: |p| print(p.wirelen)` for explicit output; `print` returns `()` so the value is not printed twice.
4. `stop_filter: |p| ...` must return a Boolean. A true result ends processing **after** counting the current packet and storing it if `store` is true (the default).

Packet callbacks receive decoded packets. Stored records retain their original bytes and capture metadata; editing a callback argument does not rewrite the capture. A decode error or packet callback error fails processing rather than returning a partial collection. The interactive runtime and standalone evaluator share a 100,000-operation budget across each submission and all its callbacks, including callbacks stored in earlier submissions. The budget resets on the next submission. Nested sniffer callbacks are not supported. Define callbacks with the constructor so they remain available to later submissions.

For PCAPNG paths and `CaptureCollection` inputs, retained records keep their interface numbers through filtering, worker replay and cancellation. Export with `wrpcapng` when any retained interface number is nonzero. Classic PCAP cannot represent these numbers. Individual packets and packet lists do not carry the collection's interface mapping.

The SDK provides `CaptureCollection::push_from(&source, index)` for the same selection operation. The `offline_replay` example selects complete frames from one bounded input and writes a new PCAPNG file:

```sh
cargo run -p rscapy-sdk --example offline_replay -- fixtures/pcap/analysis-arp.pcap selected.pcapng
```

## Lifecycle and results

| Rhai expression | Behavior |
| --- | --- |
| `s.start()` | Start a run. Collect an outstanding worker job before restarting. |
| `s.status()` | Poll without collecting: `Idle`, `Running`, `Cancelling`, `Completed`, `Failed` or `Collected`. |
| `s.running` | True while running or cancelling. False does not mean a live result has been collected. |
| `s.join()` | Wait up to 2,000 ms for the worker and process its result. Does not request cancellation. |
| `s.join(ms)` | Wait 0–2,000 ms. `s.join(0)` polls without waiting. |
| `s.stop()` or `s.stop(true)` | Request cancellation of the worker and join it. |
| `s.stop(false)` | Request cancellation and poll once without waiting. |
| `s.results` | `()` until processing succeeds, then the cached `CaptureCollection`. |
| `s.count` | Accepted count during callbacks and after processing, independent of storage. Not a live progress counter. |

If `join` or `stop` returns `()`, the worker is still pending. Call `join` again. The wait limit covers waiting for the worker, not callback execution. Even a nonblocking poll runs callbacks if the batch is ready. Calling `join` or `stop` before `start` is an error. Assigning `let other = s;` shares the same handle, not a second capture.

## Authorization and current limits

- **Offline input:** `offline` accepts a path, a `CaptureCollection`, a packet, a `PacketList` or an array of packets. Paths must point to regular capture files no larger than 64 MiB. A collection holds at most 32 records and 2,097,120 captured bytes. With a predicate, the reader examines at most the first 32 records, even if too few match. Without a predicate, a smaller `count` limits the file prefix read.
- **Count:** `count` is 1–32, default 32. Zero does not mean unlimited. Offline it limits accepted packets. Live it also caps the worker's batch **before** Rhai filtering, so the accepted count can be smaller.
- **Live configuration:** The forms are `AsyncSniffer(#{iface: name, filter: bpf, count: n, timeout_ms: ms})` and `AsyncSniffer(name, bpf, n, ms)`. The map requires `iface` and `timeout_ms` (1–2,000 ms). Live `filter` is an optional BPF string (default empty, at most 1,024 bytes, no NUL). Interface names are 1–15 ASCII letters, digits, dots, underscores or hyphens; `any`, `.` and `..` are rejected. Do not mix live options with `offline`.
- **Permission:** Construction does not authorize or start capture. In the TUI, press F12 immediately before submitting a live `s.start()`. Authorization is single-use, is consumed even if the live job fails validation, and expires at the end of the submission. Restarting requires fresh authorization. OS permissions still apply. The offline script evaluator cannot grant live access.
- **Live processing:** The worker applies BPF. Rhai `lfilter`, `prn` and `stop_filter` run only when `join` or `stop` collects the batch. `stop_filter` shortens the processed result; it cannot stop the worker early. Use `stop()` to request cancellation.
- **Shared controls:** One live or offline background capture job is available per controller, shared with `sniff_start()`. The existing status and cancellation controls still apply. Use the handle to collect its job: if `sniff_collect()` drains it first, the handle reports `Collected` and cannot retrieve that batch or cancel a newer job.
