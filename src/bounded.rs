//! The limits on what a mail server may send, below the IMAP library.
//!
//! The library reserves memory for a value as soon as the server announces its size, up to 512 MiB, and keeps at least one
//! block of 4 KiB for every answer. So the bytes are counted before the library sees them, an announced size counts before
//! it is passed on, and each answer that is kept has a price of its own. What goes beyond the allowance of a command ends
//! the connection.

use std::{fmt, io, pin::Pin, sync::{Arc, atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed}}, task::{Context, Poll, ready}};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// What the library keeps for one answer, however short it is.
const BLOCK: usize = 4096;

/// What one command may bring.
#[derive(Clone, Copy, Debug)]
pub struct Allowance {
    /// All its bytes.
    pub bytes: usize,
    /// One answer without its literals. The library reads it from the start again whenever more of it arrives.
    pub line: usize,
    /// Whether the answers are kept until the command ends.
    pub kept: bool,
}

#[derive(Debug, Default)]
struct Shared { bytes: AtomicUsize, line: AtomicUsize, kept: AtomicBool, refused: AtomicBool }

/// Sets the allowance of the connection's next command.
#[derive(Clone, Debug)]
pub struct Limit(Arc<Shared>);

impl Limit {
    pub fn allow(&self, allowance: Allowance) {
        self.0.bytes.store(allowance.bytes, Relaxed);
        self.0.line.store(allowance.line, Relaxed);
        self.0.kept.store(allowance.kept, Relaxed);
    }

    /// Whether an answer was refused. The connection is of no use then.
    pub fn refused(&self) -> bool { self.0.refused.load(Relaxed) }
}

/// The end of a line that may announce a literal: `{123}`, carriage return, line feed.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Mark { None, Digits(Option<usize>), Closed(usize), Return(usize) }

/// Follows the answers as the library reads them, as far as this is needed to know which size it will reserve memory for.
#[derive(Debug)]
struct Scanner { head: Vec<u8>, line: usize, literal: usize, quoted: bool, escaped: bool, mark: Mark }

impl Default for Scanner {
    fn default() -> Self { Scanner { head: Vec::with_capacity(HEAD), line: 0, literal: 0, quoted: false, escaped: false, mark: Mark::None } }
}

/// The longest start of a line that tells a status from data: `* PREAUTH `.
const HEAD: usize = 10;

impl Scanner {
    /// Whether the line is a status, whose text is free and holds no literal.
    fn status(&self) -> bool {
        let Some(rest) = self.head.strip_prefix(b"* ") else { return true };
        let word = rest.split(|b| b.is_ascii_whitespace()).next().unwrap_or_default();
        [&b"OK"[..], b"NO", b"BAD", b"BYE", b"PREAUTH"].iter().any(|status| word.eq_ignore_ascii_case(status))
    }

    /// Whether these bytes may be passed on.
    fn accept(&mut self, mut data: &[u8], limit: &Shared) -> bool {
        let Some(mut left) = limit.bytes.load(Relaxed).checked_sub(data.len()) else { return false };
        while !data.is_empty() {
            if self.literal > 0 {
                let skipped = self.literal.min(data.len());
                self.literal -= skipped;
                data = &data[skipped..];
                continue;
            }
            let byte = data[0];
            data = &data[1..];
            self.line += 1;
            if self.line > limit.line.load(Relaxed) { return false }
            if self.head.len() < HEAD { self.head.push(byte) }
            if self.quoted {
                match byte {
                    // The library reads no such string, and would go on with another meaning of what follows.
                    b'\r' | b'\n' => return false,
                    b'\\' | b'"' if self.escaped => self.escaped = false,
                    _ if self.escaped => return false,
                    b'\\' => self.escaped = true,
                    b'"' => self.quoted = false,
                    _ => {}
                }
                continue;
            }
            self.mark = match (byte, self.mark) {
                (b'{', _) => Mark::Digits(None),
                (b'0'..=b'9', Mark::Digits(size)) => match size.unwrap_or(0).checked_mul(10).and_then(|n| n.checked_add((byte - b'0') as usize)) {
                    Some(size) => Mark::Digits(Some(size)),
                    None => return false,
                },
                (b'}', Mark::Digits(Some(size))) => Mark::Closed(size),
                (b'\r', Mark::Closed(size)) => Mark::Return(size),
                (b'\n', Mark::Return(size)) => {
                    // What arrived with the announcement is counted already.
                    if self.status() || size > left.saturating_add(data.len()) { return false }
                    self.literal = size;
                    Mark::None
                }
                (b'\n', _) => {
                    if limit.kept.load(Relaxed) {
                        match left.checked_sub(BLOCK) { Some(rest) => left = rest, None => return false }
                    }
                    self.head.clear();
                    self.line = 0;
                    Mark::None
                }
                (b'"', _) => { self.quoted = !self.status(); Mark::None }
                _ => Mark::None,
            };
        }
        limit.bytes.store(left, Relaxed);
        true
    }
}

pub struct Bounded<S> { inner: S, limit: Limit, scanner: Scanner }

impl<S> Bounded<S> {
    pub fn new(inner: S, first: Allowance) -> Self {
        let limit = Limit(Arc::default());
        limit.allow(first);
        Bounded { inner, limit, scanner: Scanner::default() }
    }
    pub fn limit(&self) -> Limit { self.limit.clone() }
    pub fn into_inner(self) -> S { self.inner }
}

impl<S> fmt::Debug for Bounded<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_struct("Bounded").field("limit", &self.limit).finish_non_exhaustive() }
}

impl<S: AsyncRead + Unpin> AsyncRead for Bounded<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let refused = || io::Error::other("the answer is larger than Mail accepts, or malformed");
        if this.limit.refused() { return Poll::Ready(Err(refused())) }
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        if this.scanner.accept(&buf.filled()[before..], &this.limit.0) { return Poll::Ready(Ok(())) }
        this.limit.0.refused.store(true, Relaxed);
        buf.set_filled(before);
        Poll::Ready(Err(refused()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Bounded<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> { Pin::new(&mut self.inner).poll_write(cx, buf) }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { Pin::new(&mut self.inner).poll_flush(cx) }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { Pin::new(&mut self.inner).poll_shutdown(cx) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether the answer passes, whole and one byte at a time: where the reads fall must not matter.
    fn passes(answer: &[u8], bytes: usize, line: usize, kept: bool) -> bool {
        let run = |size: usize| {
            let shared = Shared::default();
            shared.bytes.store(bytes, Relaxed); shared.line.store(line, Relaxed); shared.kept.store(kept, Relaxed);
            let mut scanner = Scanner::default();
            answer.chunks(size).all(|part| scanner.accept(part, &shared))
        };
        let (whole, single) = (run(answer.len()), run(1));
        assert_eq!(whole, single, "{}", String::from_utf8_lossy(answer));
        whole
    }

    #[test]
    fn an_announced_size_counts_before_any_of_it_arrives() {
        assert!(!passes(b"* 1 FETCH (UID 1 BODY[] {500000000}\r\n", 1 << 20, 1 << 20, false));
        assert!(!passes(b"* 1 FETCH (UID 1 BODY[] {99999999999999999999999}\r\n", 1 << 20, 1 << 20, false), "a number without an end");
        assert!(passes(b"* 1 FETCH (UID 1 BODY[] {5}\r\nHello)\r\nA1 OK done\r\n", 1 << 20, 1 << 20, false));
        assert!(!passes(b"* 1 FETCH (UID 1 BODY[] {40}\r\n", 60, 60, false), "it does not fit into what is left");
    }

    #[test]
    fn text_that_looks_like_an_announcement_is_no_announcement() {
        // In the content of a message, in a quoted name, and in the middle of a status.
        assert!(passes(b"* 1 FETCH (BODY[] {17}\r\nx {900000000}\r\ny)\r\n", 1 << 20, 1 << 20, false));
        assert!(passes(b"* LIST () \"/\" \"a {900000000}\"\r\n", 1 << 20, 1 << 20, false));
        assert!(passes(b"* OK {900000000} is \"open\r\nA1 NO {900000000} \"\r\n", 1 << 20, 1 << 20, false));
    }

    #[test]
    fn nothing_hides_an_announcement() {
        for hidden in [
            // A status has no literal, so nothing behind it is skipped.
            &b"* OK x {40}\r\n* 1 FETCH (BODY[] {900000000}\r\n"[..],
            b"A1 OK x {40}\r\n* 1 FETCH (BODY[] {900000000}\r\n",
            // A quoted string ends where the library sees its end.
            b"* LIST () \"/\" \"a\\\" {40}\r\n* 1 FETCH (BODY[] {900000000}\r\n",
            b"* LIST () \"/\" \"a\\\\\" {900000000}\r\n",
            b"* LIST () \"/\" \"a\\x\" b\r\n",
            b"* LIST () \"/\" \"a\r\n",
            b"* 1 FETCH (BODY[] {3}\r\nabc FLAGS {900000000}\r\n",
        ] {
            assert!(!passes(hidden, 1 << 20, 1 << 20, false), "{}", String::from_utf8_lossy(hidden));
        }
    }

    #[test]
    fn many_small_answers_have_a_price_when_they_are_kept() {
        let many = b"* 1 FETCH (UID 1)\r\n".repeat(1000);
        assert!(passes(&many, 1 << 20, 1 << 20, false));
        assert!(!passes(&many, 1 << 20, 1 << 20, true));
        assert!(passes(&many, 5 << 20, 1 << 20, true));
    }

    #[test]
    fn a_line_without_an_end_is_refused() {
        assert!(!passes(&b"* SEARCH 1".repeat(1000), 1 << 20, 4096, false));
        assert!(passes(&b"* SEARCH 1 2 3\r\n".repeat(1000), 1 << 20, 4096, false), "each line counts for itself");
    }
}
