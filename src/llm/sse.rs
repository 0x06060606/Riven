//! Incremental server-sent events parsing.

#[derive(Default)]
pub struct Parser {
    buf: Vec<u8>,
    data: String,
}

impl Parser {
    /// Feed bytes; returns the `data` payload of every event completed by them.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<String> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        let mut at = 0;
        while let Some(n) = memchr::memchr(b'\n', &self.buf[at..]) {
            let line = &self.buf[at..at + n];
            at += n + 1;
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                if !self.data.is_empty() {
                    out.push(std::mem::take(&mut self.data));
                }
            } else if let Some(d) = line.strip_prefix(b"data:") {
                let d = String::from_utf8_lossy(d.strip_prefix(b" ").unwrap_or(d));
                // Some servers leave out the blank line between events.
                if !self.data.is_empty() && serde_json::from_str::<serde::de::IgnoredAny>(&self.data).is_ok() {
                    out.push(std::mem::take(&mut self.data));
                }
                if !self.data.is_empty() {
                    self.data.push('\n');
                }
                self.data.push_str(&d);
                if d == "[DONE]" {
                    out.push(std::mem::take(&mut self.data));
                }
            }
        }
        self.buf.drain(..at);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_split_gives_the_same_events() {
        let s =
            "data: {\"a\":\"é漢\"}\r\n\r\n: ping\n\nevent: x\ndata: {\"b\":2}\n\ndata: {\"c\":3}\ndata: [DONE]\n\n".as_bytes();
        let want = vec!["{\"a\":\"é漢\"}", "{\"b\":2}", "{\"c\":3}", "[DONE]"];
        for n in 1..s.len() {
            let mut p = Parser::default();
            let got: Vec<String> = s.chunks(n).flat_map(|c| p.push(c)).collect();
            assert_eq!(got, want, "chunk size {n}");
        }
    }
}
