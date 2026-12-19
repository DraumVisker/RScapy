#[derive(Debug, Clone)]
pub struct CapturedFrame {
    pub data: Vec<u8>,
    pub link_type: i32,
    pub original_length: u32,
}

pub trait CaptureBackend {
    fn next_frame(&mut self) -> Result<Option<CapturedFrame>, String>;
}
