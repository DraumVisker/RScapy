#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkspaceLayout {
    horizontal: u16,
    vertical: u16,
}

impl Default for WorkspaceLayout {
    fn default() -> Self {
        Self {
            horizontal: 65,
            vertical: 60,
        }
    }
}

impl WorkspaceLayout {
    pub fn horizontal(&self) -> u16 {
        self.horizontal
    }

    pub fn vertical(&self) -> u16 {
        self.vertical
    }

    pub fn resize_horizontal(&mut self, delta: i16) {
        self.horizontal = self.horizontal.saturating_add_signed(delta).clamp(30, 80);
    }

    pub fn resize_vertical(&mut self, delta: i16) {
        self.vertical = self.vertical.saturating_add_signed(delta).clamp(25, 75);
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

pub fn command_palette() -> String {
    [
        "RSCAPY COMMAND PALETTE",
        "",
        "F1       Editor",
        "F2       Console",
        "F3       History",
        "F4       API help",
        "F5       Execute script",
        "F6       Inspector",
        "F7       Hex glance",
        "F8       Completion",
        "F9       Clear console",
        "F10      Exit",
        "C-S-C    Live capture dashboard",
        "F12      One-shot network permission",
        "",
        "Ctrl+X   Cancel capture",
        "Ctrl+P   Command reference",
        "Ctrl+Left / Right   Resize columns",
        "Ctrl+Up / Down     Resize rows",
        "Ctrl+R             Reset layout",
        "",
        "Alt+Left / Right   Horizontal scroll",
        "PageUp / PageDown  Vertical scroll",
        "",
        "Capture view:",
        "Enter      Inspect selected packet",
        "Up / Down  Move through capture",
        "",
        "Inspector:",
        "Ctrl+N     Select next layer",
        "Ctrl+B     Select previous layer",
        "Ctrl+G     Toggle selected-layer hex",
        "",
        "Mouse:",
        "Wheel      Scroll panel",
        "Drag       Scroll read-only panel border",
    ]
    .join(&char::from(10).to_string())
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn default_layout_matches_dracula() {
        let layout = WorkspaceLayout::default();

        assert_eq!(layout.horizontal(), 65);
        assert_eq!(layout.vertical(), 60);
    }

    #[test]
    fn horizontal_layout_is_bounded() {
        let mut layout = WorkspaceLayout::default();

        layout.resize_horizontal(-100);

        assert_eq!(layout.horizontal(), 30);

        layout.resize_horizontal(100);

        assert_eq!(layout.horizontal(), 80);
    }

    #[test]
    fn vertical_layout_is_bounded() {
        let mut layout = WorkspaceLayout::default();

        layout.resize_vertical(-100);

        assert_eq!(layout.vertical(), 25);

        layout.resize_vertical(100);

        assert_eq!(layout.vertical(), 75);
    }

    #[test]
    fn reset_restores_original_layout() {
        let mut layout = WorkspaceLayout::default();

        layout.resize_horizontal(-20);

        layout.resize_vertical(10);

        layout.reset();

        assert_eq!(layout, WorkspaceLayout::default());
    }

    #[test]
    fn command_reference_contains_capture_controls() {
        let palette = command_palette();

        assert!(palette.contains("Ctrl+X"));

        assert!(palette.contains("Ctrl+G"));
    }
}
