use rhai::{Dynamic, Engine, EvalAltResult, INT};

use rscapy_io::{response::udp_flow, transmit::validated::WireKind};

use crate::{native_packet::NativePacket, packet_list::NativePacketList};

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

fn error(message: String) -> Box<EvalAltResult> {
    message.into()
}

#[derive(Debug, Clone)]
pub struct ResponseSet {
    responses: NativePacketList,
    unmatched: usize,
    invalid: usize,
}

impl ResponseSet {
    pub fn answered(&self) -> usize {
        self.responses.len()
    }

    pub fn unmatched(&self) -> usize {
        self.unmatched
    }

    pub fn invalid(&self) -> usize {
        self.invalid
    }

    pub fn responses(&self) -> NativePacketList {
        self.responses.clone()
    }

    pub fn summary(&self) -> String {
        format!(
            "MEMORY RESPONSE SET | Matched: {} | Unmatched: {} | Invalid: {} | Network transmissions: 0",
            self.answered(),
            self.unmatched,
            self.invalid,
        )
    }
}

pub fn answers(response: &NativePacket, request: &NativePacket) -> Result<bool, String> {
    let request_kind = WireKind::from_protocol(request.protocol())?;

    let response_kind = WireKind::from_protocol(response.protocol())?;

    rscapy_io::response::matches_response(
        request_kind,
        request.bytes(),
        response_kind,
        response.bytes(),
    )
}

pub fn match_candidates(
    request: &NativePacket,
    candidates: &NativePacketList,
) -> Result<ResponseSet, String> {
    let request_flow = udp_flow(
        WireKind::from_protocol(request.protocol())?,
        request.bytes(),
    )?;

    let mut result = ResponseSet {
        responses: NativePacketList::default(),
        unmatched: 0,
        invalid: 0,
    };

    for index in 0..candidates.len() {
        let candidate = candidates.get(index)?;

        let flow = WireKind::from_protocol(candidate.protocol())
            .and_then(|kind| udp_flow(kind, candidate.bytes()));

        match flow {
            Ok(flow) if request_flow.reversed(&flow) => {
                result.responses.push(candidate)?;
            }

            Ok(_) => {
                result.unmatched += 1;
            }

            Err(_) => {
                result.invalid += 1;
            }
        }
    }

    Ok(result)
}

pub fn register(engine: &mut Engine) {
    engine.register_type_with_name::<ResponseSet>("ResponseSet");

    engine.register_fn(
        "answers",
        |response: &mut NativePacket, request: NativePacket| -> ScriptResult<bool> {
            answers(response, &request).map_err(error)
        },
    );

    engine.register_fn(
        "sr_memory",
        |request: &mut NativePacket, candidates: NativePacketList| -> ScriptResult<ResponseSet> {
            match_candidates(request, &candidates).map_err(error)
        },
    );

    engine.register_fn(
        "sr1_memory",
        |request: &mut NativePacket, candidates: NativePacketList| -> ScriptResult<Dynamic> {
            let result = match_candidates(request, &candidates).map_err(error)?;

            if result.answered() == 0 {
                Ok(Dynamic::UNIT)
            } else {
                Ok(Dynamic::from(result.responses.get(0).map_err(error)?))
            }
        },
    );

    engine.register_get("answered", |result: &mut ResponseSet| -> INT {
        result.answered() as INT
    });

    engine.register_get("unmatched", |result: &mut ResponseSet| -> INT {
        result.unmatched() as INT
    });

    engine.register_get("invalid", |result: &mut ResponseSet| -> INT {
        result.invalid() as INT
    });

    engine.register_fn("responses", |result: &mut ResponseSet| result.responses());

    engine.register_fn("summary", |result: &mut ResponseSet| result.summary());

    engine.register_fn("to_string", |result: &mut ResponseSet| result.summary());

    engine.register_fn("to_debug", |result: &mut ResponseSet| result.summary());
}
