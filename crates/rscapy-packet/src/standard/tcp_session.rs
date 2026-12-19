use std::{collections::BTreeMap, net::SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpFlags {
    pub syn: bool,
    pub fin: bool,
    pub rst: bool,
    pub ack: bool,
}

impl TcpFlags {
    pub fn from_bits(bits: u8) -> Self {
        Self {
            fin: bits & 0x01 != 0,
            syn: bits & 0x02 != 0,
            rst: bits & 0x04 != 0,
            ack: bits & 0x10 != 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReassemblyEvent {
    pub added_bytes: usize,
    pub duplicate_bytes: usize,
    pub contiguous: Vec<u8>,
    pub fin_complete: bool,
}

#[derive(Debug)]
pub struct DirectionStream {
    origin: Option<u32>,
    syn_seen: bool,
    bytes: BTreeMap<usize, u8>,
    delivered: usize,
    fin_offset: Option<usize>,
    limit: usize,
}

impl DirectionStream {
    pub fn new(limit: usize) -> Result<Self, String> {
        if limit == 0 || limit > 1024 * 1024 {
            return Err("Invalid direction memory limit".into());
        }

        Ok(Self {
            origin: None,
            syn_seen: false,
            bytes: BTreeMap::new(),
            delivered: 0,
            fin_offset: None,
            limit,
        })
    }

    pub fn stored_bytes(&self) -> usize {
        self.bytes.len()
    }

    pub fn delivered_bytes(&self) -> usize {
        self.delivered
    }

    pub fn syn_seen(&self) -> bool {
        self.syn_seen
    }

    pub fn fin_complete(&self) -> bool {
        self.fin_offset
            .is_some_and(|offset| self.delivered == offset)
    }

    pub fn has_gap(&self) -> bool {
        self.bytes
            .last_key_value()
            .is_some_and(|(position, _)| *position >= self.delivered)
            || self
                .fin_offset
                .is_some_and(|position| position > self.delivered)
    }

    pub fn ingest(
        &mut self,
        sequence: u32,
        flags: TcpFlags,
        payload: &[u8],
    ) -> Result<ReassemblyEvent, String> {
        if flags.syn && flags.fin {
            return Err("Combined SYN and FIN unsupported".into());
        }

        if flags.rst {
            return Err("RST must be handled by session manager".into());
        }

        if payload.len() > self.limit {
            return Err("Segment exceeds direction limit".into());
        }

        if payload.is_empty() && !flags.syn && !flags.fin {
            return Ok(ReassemblyEvent {
                added_bytes: 0,
                duplicate_bytes: 0,
                contiguous: Vec::new(),
                fin_complete: self.fin_complete(),
            });
        }

        let data_sequence = sequence.wrapping_add(u32::from(flags.syn));

        let origin = self.origin.unwrap_or(data_sequence);

        if flags.syn && self.origin.is_some() && (!self.syn_seen || data_sequence != origin) {
            return Err("Unexpected SYN for existing direction".into());
        }

        let distance = data_sequence.wrapping_sub(origin) as i32;

        if distance < 0 {
            return Err("Sequence precedes tracked origin".into());
        }

        let start = usize::try_from(distance).map_err(|_| "Invalid sequence distance")?;

        let end = start
            .checked_add(payload.len())
            .ok_or("Stream range overflow")?;

        if end > self.limit {
            return Err("Direction history limit exceeded".into());
        }

        if let Some(fin) = self.fin_offset {
            if end > fin {
                return Err("Data exceeds FIN boundary".into());
            }

            if flags.fin && end != fin {
                return Err("Conflicting FIN boundary".into());
            }
        }

        if flags.fin
            && self
                .bytes
                .last_key_value()
                .is_some_and(|(offset, _)| *offset >= end)
        {
            return Err("FIN precedes stored data".into());
        }

        let mut added = 0usize;
        let mut duplicate = 0usize;

        for (index, byte) in payload.iter().copied().enumerate() {
            let position = start + index;

            match self.bytes.get(&position) {
                Some(existing) if *existing != byte => {
                    return Err("Conflicting TCP overlap".into());
                }

                Some(_) => duplicate += 1,

                None => added += 1,
            }
        }

        if self
            .bytes
            .len()
            .checked_add(added)
            .ok_or("Memory accounting overflow")?
            > self.limit
        {
            return Err("Direction memory limit exceeded".into());
        }

        self.origin = Some(origin);
        self.syn_seen |= flags.syn;

        for (index, byte) in payload.iter().copied().enumerate() {
            self.bytes.insert(start + index, byte);
        }

        if flags.fin {
            self.fin_offset = Some(end);
        }

        let mut contiguous = Vec::new();

        while let Some(byte) = self.bytes.get(&self.delivered) {
            contiguous.push(*byte);
            self.delivered += 1;
        }

        Ok(ReassemblyEvent {
            added_bytes: added,
            duplicate_bytes: duplicate,
            contiguous,
            fin_complete: self.fin_complete(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    AtoB,
    BtoA,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FlowKey {
    pub endpoint_a: SocketAddr,
    pub endpoint_b: SocketAddr,
}

impl FlowKey {
    pub fn from_endpoints(source: SocketAddr, destination: SocketAddr) -> (Self, Direction) {
        if source <= destination {
            (
                Self {
                    endpoint_a: source,
                    endpoint_b: destination,
                },
                Direction::AtoB,
            )
        } else {
            (
                Self {
                    endpoint_a: destination,
                    endpoint_b: source,
                },
                Direction::BtoA,
            )
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Observed,
    SynObserved,
    BothSynObserved,
    HalfClosed,
    Closed,
    Reset,
}

#[derive(Debug)]
pub struct TcpSession {
    a_to_b: DirectionStream,
    b_to_a: DirectionStream,
    reset: bool,
    last_seen: u64,
}

impl TcpSession {
    pub fn new(limit: usize, timestamp: u64) -> Result<Self, String> {
        Ok(Self {
            a_to_b: DirectionStream::new(limit)?,
            b_to_a: DirectionStream::new(limit)?,
            reset: false,
            last_seen: timestamp,
        })
    }

    pub fn last_seen(&self) -> u64 {
        self.last_seen
    }

    pub fn state(&self) -> SessionState {
        if self.reset {
            return SessionState::Reset;
        }

        let a = self.a_to_b.fin_complete();
        let b = self.b_to_a.fin_complete();

        if a && b {
            SessionState::Closed
        } else if a || b {
            SessionState::HalfClosed
        } else if self.a_to_b.syn_seen() && self.b_to_a.syn_seen() {
            SessionState::BothSynObserved
        } else if self.a_to_b.syn_seen() || self.b_to_a.syn_seen() {
            SessionState::SynObserved
        } else {
            SessionState::Observed
        }
    }

    pub fn stored_bytes(&self) -> usize {
        self.a_to_b.stored_bytes() + self.b_to_a.stored_bytes()
    }

    pub fn ingest(
        &mut self,
        direction: Direction,
        sequence: u32,
        flags: TcpFlags,
        payload: &[u8],
        timestamp: u64,
    ) -> Result<ReassemblyEvent, String> {
        if timestamp < self.last_seen {
            return Err("Nonmonotonic session timestamp".into());
        }

        if self.reset {
            return Err("Session has been reset".into());
        }

        if flags.rst {
            self.reset = true;
            self.last_seen = timestamp;

            return Ok(ReassemblyEvent {
                added_bytes: 0,
                duplicate_bytes: 0,
                contiguous: Vec::new(),
                fin_complete: false,
            });
        }

        let stream = match direction {
            Direction::AtoB => &mut self.a_to_b,
            Direction::BtoA => &mut self.b_to_a,
        };

        let result = stream.ingest(sequence, flags, payload)?;

        self.last_seen = timestamp;

        Ok(result)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SessionLimits {
    pub max_sessions: usize,
    pub max_direction_bytes: usize,
    pub idle_timeout: u64,
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            max_sessions: 128,
            max_direction_bytes: 32768,
            idle_timeout: 120,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TcpSegment {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub sequence: u32,
    pub flags: TcpFlags,
    pub payload: Vec<u8>,
}

#[derive(Debug)]
pub struct SessionEvent {
    pub flow: FlowKey,
    pub direction: Direction,
    pub state: SessionState,
    pub reassembly: ReassemblyEvent,
}

#[derive(Debug)]
pub struct SessionTable {
    sessions: BTreeMap<FlowKey, TcpSession>,
    limits: SessionLimits,
    clock: u64,
}

impl SessionTable {
    pub fn new(limits: SessionLimits) -> Result<Self, String> {
        if limits.max_sessions == 0
            || limits.max_sessions > 4096
            || limits.max_direction_bytes == 0
            || limits.max_direction_bytes > 1024 * 1024
            || limits.idle_timeout == 0
        {
            return Err("Invalid session limits".into());
        }

        let capacity = limits
            .max_sessions
            .checked_mul(limits.max_direction_bytes)
            .and_then(|size| size.checked_mul(2))
            .ok_or("Session capacity overflow")?;

        if capacity > 16 * 1024 * 1024 {
            return Err("Aggregate payload capacity too large".into());
        }

        Ok(Self {
            sessions: BTreeMap::new(),
            limits,
            clock: 0,
        })
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    pub fn expire(&mut self, now: u64) -> Result<usize, String> {
        if now < self.clock {
            return Err("Nonmonotonic session clock".into());
        }

        self.clock = now;

        let previous = self.sessions.len();
        let timeout = self.limits.idle_timeout;

        self.sessions
            .retain(|_, session| now - session.last_seen() < timeout);

        Ok(previous - self.sessions.len())
    }

    pub fn ingest(&mut self, segment: &TcpSegment, timestamp: u64) -> Result<SessionEvent, String> {
        self.expire(timestamp)?;

        let (flow, direction) = FlowKey::from_endpoints(segment.source, segment.destination);

        let (state, reassembly) = if let Some(session) = self.sessions.get_mut(&flow) {
            let result = session.ingest(
                direction,
                segment.sequence,
                segment.flags,
                &segment.payload,
                timestamp,
            )?;

            (session.state(), result)
        } else {
            if self.sessions.len() >= self.limits.max_sessions {
                return Err("Session table capacity exceeded".into());
            }

            let mut session = TcpSession::new(self.limits.max_direction_bytes, timestamp)?;

            let result = session.ingest(
                direction,
                segment.sequence,
                segment.flags,
                &segment.payload,
                timestamp,
            )?;

            let state = session.state();

            self.sessions.insert(flow.clone(), session);

            (state, result)
        };

        Ok(SessionEvent {
            flow,
            direction,
            state,
            reassembly,
        })
    }
}
