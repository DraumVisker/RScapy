
# Dracula Syntax Highlighting

Version: 0.7.0-alpha.6.1

The current unified TUI uses `ratatui-textarea` (local crate alias `tui_textarea`) for editing,
cursor movement, selection and multiline input.

The syntax module classifies Rhai source tokens
and applies Dracula foreground colors to matched
Ratatui buffer cells after editor rendering.

Colors update during rendering and do not require
executing the current script.

## Palette

Keywords: Pink
Protocol constructors: Cyan
Functions and methods: Green
Strings: Yellow
Numbers: Purple
Line comments: Comment blue-gray
Operators: Pink

The existing Dracula background remains unchanged.

Runtime error and transmission messages receive
semantic console colors.

## Current limitations

This is an initial lexical highlighter rather than
a complete Rhai parser.

Multiline block comments and complex interpolated
strings do not receive complete syntax analysis.

The editor overlay only styles matching printable
ASCII rows with visible line numbers.

Unicode, literal tabs and horizontally scrolled
rows may retain their original editor colors.

The original editor remains responsible for all
text editing operations.

No network behavior is modified by this release.

## Independent panel scrolling

The unified TUI provides independent scroll
positions for console, history, API help,
packet inspector and hex output.

The editor retains native textarea scrolling.

Mouse wheel scrolls the panel under the pointer.

Shift plus mouse wheel scrolls horizontally.

Click selects keyboard focus.

Ctrl+Tab cycles physical panels.

PageUp and PageDown scroll the focused panel.

Alt+Left and Alt+Right scroll horizontally.

Read-only panels support arrow navigation.

F1 selects the editor.
F2 selects console.
F3 selects history.
F4 selects API help.
F6 selects inspector.
F7 selects hex.

Read-only panels render vertical and horizontal
scrollbars when content exceeds the viewport.

The editor has a vertical scrollbar based on its
first visible line.

Scrollbar dragging remains pending.

## Professional Dracula interface

The terminal UI separates workspace surfaces
from the application chrome.

The navigation bar supports mouse selection.

Focused panels retain their semantic colors.

The header distinguishes OFFLINE from LIVE ARMED
using explicit text and color.

The footer presents a dedicated status row
and color-coded keyboard shortcuts.

Inspector fields and hexadecimal columns
receive semantic styling.

All previous independent scroll states remain.

The Capture tab is available when the Capture
Framework is installed.

Interactive packet trees, draggable separators,
autocomplete popups and protocol-offset hex
coloring remain pending.
