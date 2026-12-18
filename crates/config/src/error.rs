use thiserror::Error;

/// Error reading a `.conf`, with the line (starting at 1) where it happened.
#[derive(Debug, Error)]
#[error("line {line}: {kind}")]
pub struct ParseError {
    pub line: usize,
    pub kind: ConfigError,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("line outside any section")]
    OutsideSection,
    #[error("unknown section: [{0}]")]
    UnknownSection(String),
    #[error("expected `Key = Value`")]
    MissingEquals,
    #[error("duplicate key: {0}")]
    DuplicateKey(String),
    #[error("invalid value for {key}: {value}")]
    InvalidValue { key: String, value: String },
    #[error("invalid key in {key}: {source}")]
    InvalidKey {
        key: String,
        #[source]
        source: crate::KeyError,
    },
    #[error("missing [Interface] section")]
    MissingInterface,
    #[error("more than one [Interface] section")]
    DuplicateInterface,
    #[error("missing {0}")]
    MissingField(&'static str),
}
