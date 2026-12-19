use rscapy_core::error::{Error, Result};

#[test]
fn unexpected_eof_message() {
    let error = Error::UnexpectedEof {
        offset: 10,
        expected: 4,
        remaining: 2,
    };

    assert_eq!(
        error.to_string(),
        "unexpected end of input at offset 10: \
         expected 4 bytes, remaining 2"
    );
}

#[test]
fn invalid_field_message() {
    let error = Error::InvalidField {
        field: String::from("length"),
        reason: String::from("out of range"),
    };

    assert_eq!(error.to_string(), "invalid field 'length': out of range");
}

#[test]
fn result_success() {
    let result: Result<u32> = Ok(42);

    assert_eq!(result, Ok(42));
}

#[test]
fn result_failure() {
    let result: Result<u32> = Err(Error::ArithmeticOverflow);

    assert_eq!(result, Err(Error::ArithmeticOverflow));
}

#[test]
fn io_error_conversion() {
    let source = std::io::Error::other("test failure");

    let error = Error::from(source);

    assert_eq!(
        error,
        Error::Io {
            reason: String::from("test failure"),
        }
    );
}

#[test]
fn error_implements_std_error() {
    fn assert_error<T: std::error::Error>() {}

    assert_error::<Error>();
}
