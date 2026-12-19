# RScapy — Interactive Shell Specification

Status: partially implemented; acceptance criteria remain open. History and glance are user requirements.
Editor: Zed (supersedes Neovim for RScapy).

## Required experience
- Persistent, searchable history stores complete submitted multiline blocks, not merely individual lines. Failed submissions remain recoverable with status. Do not execute recalled commands automatically.
- Multiline buffer supports editing, selection, clipboard, undo/redo, cursor movement, and explicit submission. Up/down navigate lines within a multiline buffer; at its boundary they recall previous/next history entries. Explicit history shortcuts remain available regardless of cursor location. Preserve unfinished draft on history navigation.
- Scrollback/output browser is distinct from input history: browse and search previous commands and outputs, expand/collapse, export, and copy. Bounded memory and optional bounded on-disk retention; indicate truncation. Never silently rerun a command to recover its output.
- Glance dashboard: variables, packet summaries, layer tree, interfaces, capture state, recent commands, and errors; on-demand hex view and field inspection. Toggleable side panel or compact alternative for narrow terminals. Read-only inspection must not send packets or execute user expressions with side effects.
- Completion and hints use protocol registry metadata: protocol names, fields, accepted types, enum values, functions and signatures; distinguish proposed values from defaults. Inline errors include source spans.
- Zed integration: export/open a script using user-configured editor (default Zed); explicit reload and execute. Do not run saved files automatically.
- Long-running jobs: responsive input, cancellable captures, job list, bounded event queues, visible dropped-event counts. Ctrl+C cancels foreground job or clears draft; not an unconditional process exit.

## Proposed default keymap (configurable)
Up/Down: line navigation or history at boundaries; Ctrl+R: history search; Ctrl+S: optional forward search (terminal flow-control compatibility required); Alt+Enter: newline; Enter: submit complete input, continue incomplete input; Ctrl+Enter: optional explicit submit if supported; Tab: completion; Ctrl+Space: completion menu; F2: history; F3: glance; F4: workspace; F6: editor; PageUp/PageDown: scrollback; Ctrl+Z: undo inside editor where supported; Ctrl+Shift+Z: redo where supported. Provide alternative bindings for unsupported terminal sequences and job-control conflicts. Esc dismisses popup. Keymap must work across common terminal sizes and be documented.

## Boundaries
- Shell renderer and terminal input are independent of script evaluation and packet engine.
- Model: editable buffer, history store, output event store, workspace snapshot, job registry, command metadata.
- Evaluator returns structured results/events; renderers choose text, tree, table, hex or JSON. No protocol parsing in the UI.
- Native Rust API, CLI, REPL and TUI share engine and metadata. No dependency from engine to UI.
- Candidate libraries: reedline for line editing prototype; ratatui/crossterm for full-screen TUI; Rhai for scripting prototype. Validate multiline/history/key handling and rendering integration before locking choices. One owner of terminal raw mode at a time.
- Offline mode is default; live operations are explicit. No need for root to inspect packets. History persistence configurable; private/no-history mode; redact secrets where possible, restrict history file permissions, no silent persistence of packet payloads.
- Linux first, fallback plain-text mode for noninteractive terminals, configurable colors and no-color option.

## Acceptance tests before Shell milestone
1. Submit a 50-line block, recall it with all whitespace intact, edit, submit explicitly.
2. Navigate a multiline draft, recall history, then recover original draft unchanged.
3. Restart and recover history; search by substring; recall failed submissions; handle corrupted history safely.
4. Review old output without executing any operation; demonstrate retention and truncation.
5. Create offline packet; glance displays variable, layers, length and hex; resize terminal without losing draft.
6. Completion reflects newly registered protocols without shell-specific code.
7. Cancel a long-running job without losing shell or draft; recover terminal state after error.
8. Test private mode, restrictive permissions, noninteractive output and narrow terminal fallback.
9. Verify keymap in actual target terminal, including Ctrl+S/Ctrl+Z/Ctrl+Enter compatibility.
10. Open script in Zed, edit, explicitly reload and execute.

## Delivery
Foundation: document interfaces and acceptance criteria; prototype editing/history before implementing hundreds of protocols. First working REPL: buffer, history, completion, offline evaluation. Next: glance and structured output, jobs and optional full-screen workspace. No library/API stability claim until prototype tests pass.
