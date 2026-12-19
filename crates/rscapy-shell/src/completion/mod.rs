use rustyline::completion::{Completer, Pair};
use rustyline::highlight::Highlighter;
use rustyline::hint::Hinter;
use rustyline::validate::{
    MatchingBracketValidator, ValidationContext, ValidationResult, Validator,
};
use rustyline::{Context, Helper};

pub const COMMANDS: &[&str] = &[
    "help",
    "version",
    "protocols",
    "let",
    "hex",
    "checksum",
    "glance",
    "history",
    "save",
    "restore",
    "vars",
    "unset",
    "session",
    "interfaces",
    "pcap",
    "eval",
    "run",
    "autosave",
    "clear",
    "exit",
];

#[derive(Default)]
pub struct ShellHelper {
    validator: MatchingBracketValidator,
}

impl Helper for ShellHelper {}

impl Highlighter for ShellHelper {}

impl Hinter for ShellHelper {
    type Hint = String;
}

impl Validator for ShellHelper {
    fn validate(&self, context: &mut ValidationContext) -> rustyline::Result<ValidationResult> {
        self.validator.validate(context)
    }
}

impl Completer for ShellHelper {
    type Candidate = Pair;

    fn complete(
        &self,
        line: &str,
        position: usize,
        _context: &Context,
    ) -> rustyline::Result<(usize, Vec<Pair>)> {
        let prefix = line.get(..position).unwrap_or_default();

        if prefix.contains(char::is_whitespace) {
            return Ok((position, Vec::new()));
        }

        let candidates = COMMANDS
            .iter()
            .filter(|command| command.starts_with(prefix))
            .map(|command| Pair {
                display: (*command).into(),
                replacement: (*command).into(),
            })
            .collect();

        Ok((0, candidates))
    }
}
