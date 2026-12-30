use std::path::{Path, PathBuf};

use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("{}: {source}", path.display())]
    File { path: PathBuf, source: std::io::Error },
    #[error("line {line}: {message}")]
    Conf { line: usize, message: String },
    /// A system command (`wg`, `ip`) failed.
    #[error("{command}: {message}")]
    Command { command: String, message: String },
    /// The live change failed; the file and the interface were put back.
    #[error("could not apply the change, so nothing was changed: {0}")]
    RolledBack(Box<Error>),
    /// The live change failed and so did putting the interface back.
    #[error(
        "could not apply the change: {cause}. The file is back as it was, but the running interface \
         may not match it: {rollback}"
    )]
    HalfApplied { cause: Box<Error>, rollback: Box<Error> },
    #[error("no device matches `{0}`")]
    NoSuchDevice(String),
    #[error("`{0}` matches several devices; use the start of the public key instead")]
    Ambiguous(String),
    /// Undoing would lose what was written in the file after the last change.
    #[error("{} was edited after the last change (`{action}`), and undoing would lose that edit too", path.display())]
    EditedSince { path: PathBuf, action: String },
    /// Anything the user has to fix or decide first.
    #[error("{0}")]
    Refused(String),
}

impl Error {
    pub(crate) fn file(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
        |source| Error::File {
            path: path.to_owned(),
            source,
        }
    }

    pub(crate) fn refused(message: impl Into<String>) -> Error {
        Error::Refused(message.into())
    }
}
