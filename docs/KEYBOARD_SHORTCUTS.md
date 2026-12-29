
# Dracula Keyboard Shortcuts

| Shortcut | Action |
|---|---|
| F1 | Editor |
| F2 | Console |
| F3 | History |
| F4 | API help |
| F5 | Execute script |
| F6 | Inspector |
| F7 | Hex |
| F8 / Tab | Complete an API name in the script editor |
| F9 | Clear console |
| F10 | Exit |
| F11 | Toggle Vim-style editing in the focused script editor (1.2.0) |
| F12 | One-shot network authorization |
| Ctrl+Shift+S | Live capture configuration |
| Ctrl+Shift+C | Toggle live dashboard |
| Ctrl+Shift+B | Foreground / Background |
| Ctrl+X | Stop capture |
| Ctrl+P | Command palette |
| Ctrl+T | Protocol tree |
| Ctrl+H | Protocol colors |
| Ctrl+G | Selected-layer hex |
| Alt+G | Open or close the graph panel |
| Ctrl+R | Reset panel layout |
| Ctrl+Left / Right | Resize columns |
| Ctrl+Up / Down | Resize rows |
| Space | Pause live display |
| Enter | Inspect selected live record |
| Escape | Back or hide dashboard |

Capture continues when the dashboard is hidden.

Ctrl+Shift+B is an alternative when the terminal
intercepts Ctrl+Shift+C for clipboard copying.

In the plain script editor, completion inside an identifier uses the text up to the cursor and replaces only the rest of that identifier. For example, pressing **Left** twice after `conf.snaplen` and then **Tab** leaves `conf.snaplen` intact and moves to its end. For multiple matches, select with **Up/Down**, accept with **Enter** or **Tab**, or cancel with **Esc**.

## Workspace settings and numbered keys

On Unix, the development build requests the Kitty keyboard protocol when entering the Dracula workspace and restores the previous keyboard mode on exit. Hold **Ctrl** and press **1** settings, **2** graphs, **3** fields, **4** live dashboard, **5** run, **6** inspector, **7** hex, **8** complete or **9** clear. Plain digits remain available for typing and panel navigation.

Some terminals or multiplexers intercept these chords or send plain digits. Use **Alt+C** for settings, **Alt+G** for graphs, **Alt+D** for fields, **Ctrl+Shift+C** or **Ctrl+Shift+B** for the dashboard, and **F5–F9** for the other actions. Opening the dashboard does not authorize capture. **F12** remains separate.

In settings, use arrows or **j/k**, **/** to search, **Enter** to edit, **p** for profiles and **n** there for a new profile. **s/l/r** request save, reload or reset; confirm with **y** or cancel with **n**. **Esc** backs out.

## Graph panel

Run a script with **F5**, then press **Alt+G**. This read-only panel uses the [workspace packet or list](VISUALIZATION.md#dracula-graph-panel), not a continuously updating capture.

| Shortcut | Action |
|---|---|
| Tab / Shift+Tab | Next / previous view, wrapping at either end |
| 1 / 2 / 3 | Layers / conversations / timeline |
| 4 / 5 / 6 | Sequence / Afterglow / protocols |
| 7 / 8 / 9 | Histogram / bandwidth / length |
| Up / Down, left click | Move one row or select a visible row |
| Page Up / Page Down, Home / End | Move one page or jump to first / last row |
| Vertical wheel | Move three rows |
| Left / Right, horizontal wheel | Pan four columns |
| + or = / - | Zoom in / out (1×–8×); reset horizontal pan |
| 0 | Reset zoom and pan, keeping the selected row |
| x | [Export the current graph](VISUALIZATION.md#save-from-dracula) |
| Esc or Alt+G | Return to the workspace |

Changing views resets navigation and zoom. **Ctrl+X** still stops an active capture; **F10** exits.

## Packet Dissection

| Shortcut | Action |
|---|---|
| Alt+D | Open or close packet dissection |
| Left-click field | Highlight its captured bytes in hex and ASCII |
| Left-click hex or ASCII byte | Select the mapped field; click again to cycle through shared fields |
| Up / Down | Select a visible field or collapsed layer |
| Enter | Collapse or expand the selected layer |
| e | Enter a supported unsigned raw IP field value in decimal; Enter validates, Esc cancels |
| u / r | Undo or redo in the working copy |
| d | Compare original and current bytes; Up/Down move one change, PageUp/PageDown move by the visible difference rows, Home/End jump to the first/last change |
| w | Apply the working copy to the workspace, never to the capture archive |
| Left / Right | Scroll hex rows |
| PageUp / PageDown | Navigate fields |
| Home / End | First or last field |
| + / - | Change hex zoom |
| x | Choose a new SVG or PNG destination |
| s | Export SVG |
| p | Export PNG |
| Esc | Leave input or comparison, then close and discard unapplied edits |

Graphical exports contain captured packet bytes.

## Vim-style editing

In 1.2.0, press **F1** to focus the script editor, then **F11** to enter `[NORMAL]`. Press `i`, type `print(42);`, press **Esc** and run it with **F5**. Press **F11** again to restore plain editing. The choice lasts only for this session. If the terminal captures F11 for fullscreen, change its shortcut first.

| Normal mode | Action |
|---|---|
| `h` `j` `k` `l` or arrows | Left, down, up, right |
| `w` / `b` | Next / previous word |
| `0` / `$` | Line start / end insertion position |
| `i` / `a` | Enter `[INSERT]` before / after the character |
| `I` / `A` | Insert at line start / end |
| `x` / `u` | Delete current character / undo |

Insert mode uses the native editor. Esc returns to Normal. Workspace shortcuts still take priority. This is not a Vim subprocess: Visual mode, counts, compound commands, registers, macros and Ex commands are not supported. Cursor movement uses Unicode scalar positions, not grapheme clusters.
