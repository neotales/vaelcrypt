use std::io::{self, Read};

/// Synchronous observations of a streaming operation. These events carry no
/// paths, credentials, or stream contents. They are not completion signals:
/// always check the operation's result (and, if separate, publication's result).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProgressEvent {
    /// Preparing the operation, including input checks or reading the age header.
    Preparing,
    /// Deriving the passphrase key for encryption.
    DerivingKey,
    /// Unlocking a parsed age header, possibly with a passphrase or SSH prompt.
    Unlocking,
    /// Starting payload streaming.
    Streaming,
    /// Cumulative payload bytes, excluding format overhead. Counts source bytes
    /// read for encryption and packing, authenticated plaintext read for file
    /// decryption, and regular-file payload written to staging for extraction.
    /// May be delivered on each chunk; observers should return quickly.
    Bytes(u64),
    /// Payload streaming ended. Closing or verifying the stream, flushing,
    /// and/or publishing can still fail.
    Finalizing,
}

pub(crate) struct Progress<'a> {
    observer: Option<&'a mut dyn FnMut(ProgressEvent)>,
    bytes: u64,
}

impl<'a> Progress<'a> {
    pub(crate) fn new(observer: Option<&'a mut dyn FnMut(ProgressEvent)>) -> Self {
        Self { observer, bytes: 0 }
    }

    pub(crate) fn phase(&mut self, event: ProgressEvent) {
        if let Some(observer) = &mut self.observer {
            observer(event);
        }
    }

    pub(crate) fn advance(&mut self, bytes: usize) {
        if let Some(observer) = &mut self.observer
            && bytes != 0
        {
            self.bytes = self.bytes.saturating_add(bytes as u64);
            observer(ProgressEvent::Bytes(self.bytes));
        }
    }

    pub(crate) fn reader<R: Read>(&mut self, input: R) -> impl Read {
        ObservedReader {
            input,
            progress: self,
        }
    }
}

struct ObservedReader<'a, 'b, R> {
    input: R,
    progress: &'a mut Progress<'b>,
}

impl<R: Read> Read for ObservedReader<'_, '_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let bytes = self.input.read(buf)?;
        self.progress.advance(bytes);
        Ok(bytes)
    }
}
