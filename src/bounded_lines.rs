//! Line reader with a hard cap on the length of a single line.
//!
//! `BufReader::lines()` keeps buffering until it sees `\n`, so a container
//! that prints endlessly without a newline grows the (root) daemon's memory
//! until it is killed. [`BoundedLines`] never holds more than
//! [`MAX_LINE_BYTES`] of a line: the first chunk is returned with a marker and
//! the rest of that line is read and dropped.

use std::io;

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};

/// Longest line kept from process output. Anything beyond is discarded.
pub const MAX_LINE_BYTES: usize = 8 * 1024;

/// Appended to a line that was cut at [`MAX_LINE_BYTES`].
pub const TRUNCATED_MARKER: &str = " [line truncated]";

pub struct BoundedLines<R> {
    reader: BufReader<R>,
    buf: Vec<u8>,
    max: usize,
    /// The current line already exceeded `max`; drop bytes until `\n`.
    discarding: bool,
    truncated: bool,
}

impl<R: AsyncRead + Unpin> BoundedLines<R> {
    pub fn new(reader: R) -> Self {
        Self::with_max(reader, MAX_LINE_BYTES)
    }

    pub fn with_max(reader: R, max: usize) -> Self {
        Self {
            reader: BufReader::new(reader),
            buf: Vec::new(),
            max: max.max(1),
            discarding: false,
            truncated: false,
        }
    }

    /// Returns the next line without its `\n` / `\r\n` terminator, or `None`
    /// at end of stream. A line that is not valid UTF-8 yields an
    /// `InvalidData` error (like `Lines::next_line`); the stream can still be
    /// read afterwards.
    ///
    /// Cancel safe: all progress is kept in `self`, so it can be used as a
    /// `select!` branch.
    pub async fn next_line(&mut self) -> io::Result<Option<String>> {
        loop {
            let available = self.reader.fill_buf().await?;

            if available.is_empty() {
                if self.buf.is_empty() && !self.truncated {
                    return Ok(None);
                }

                return self.finish_line();
            }

            let newline = available.iter().position(|byte| *byte == b'\n');
            let chunk_end = newline.unwrap_or(available.len());

            if !self.discarding {
                let room = self.max - self.buf.len();
                let take = chunk_end.min(room);
                self.buf.extend_from_slice(&available[..take]);

                if take < chunk_end {
                    self.discarding = true;
                    self.truncated = true;
                }
            }

            let consumed = newline.map_or(available.len(), |index| index + 1);
            self.reader.consume(consumed);

            if newline.is_some() {
                return self.finish_line();
            }
        }
    }

    fn finish_line(&mut self) -> io::Result<Option<String>> {
        let mut bytes = std::mem::take(&mut self.buf);
        let truncated = std::mem::replace(&mut self.truncated, false);
        self.discarding = false;

        if !truncated && bytes.last() == Some(&b'\r') {
            bytes.pop();
        }

        if truncated {
            // The cut may split a multi-byte character.
            let mut line = String::from_utf8_lossy(&bytes).into_owned();
            line.push_str(TRUNCATED_MARKER);
            return Ok(Some(line));
        }

        String::from_utf8(bytes)
            .map(Some)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn collect(input: &[u8], max: usize) -> Vec<io::Result<Option<String>>> {
        let mut lines = BoundedLines::with_max(input, max);
        let mut out = Vec::new();

        loop {
            let line = lines.next_line().await;
            let done = matches!(line, Ok(None));
            out.push(line);

            if done {
                return out;
            }
        }
    }

    fn ok(lines: Vec<io::Result<Option<String>>>) -> Vec<Option<String>> {
        lines.into_iter().map(|line| line.unwrap()).collect()
    }

    #[tokio::test]
    async fn splits_lines_and_strips_terminators() {
        assert_eq!(
            ok(collect(b"one\r\ntwo\n\nthree", 64).await),
            vec![
                Some("one".to_string()),
                Some("two".to_string()),
                Some(String::new()),
                Some("three".to_string()),
                None,
            ]
        );
    }

    #[tokio::test]
    async fn overlong_lines_are_truncated_and_the_rest_discarded() {
        let mut input = vec![b'a'; 100];
        input.extend_from_slice(b"\nnext\n");

        assert_eq!(
            ok(collect(&input, 10).await),
            vec![
                Some(format!("{}{TRUNCATED_MARKER}", "a".repeat(10))),
                Some("next".to_string()),
                None,
            ]
        );
    }

    #[tokio::test]
    async fn endless_output_without_newline_stays_bounded() {
        // A writer that prints 1 MiB without a newline and keeps the pipe open.
        let (reader, mut writer) = tokio::io::duplex(4096);
        let writer_task = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            writer.write_all(&vec![b'x'; 1024 * 1024]).await.unwrap();
            writer
        });
        let mut lines = BoundedLines::with_max(reader, 16);

        let result =
            tokio::time::timeout(std::time::Duration::from_millis(300), lines.next_line()).await;
        assert!(result.is_err(), "no line is ever completed");
        let _writer = writer_task.await.unwrap();
        assert!(lines.buf.len() <= 16);
        assert!(lines.discarding);
    }

    #[tokio::test]
    async fn invalid_utf8_is_reported_and_reading_continues() {
        let lines = collect(b"\xff\xfe\nok\n", 64).await;

        assert_eq!(
            lines[0].as_ref().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(lines[1].as_ref().unwrap().as_deref(), Some("ok"));
    }
}
