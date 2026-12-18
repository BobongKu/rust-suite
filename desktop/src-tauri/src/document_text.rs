//! Plain-text transformations shared by the document editor's line operations.
use encoding_rs::{Encoding, UTF_16BE, UTF_16LE};

#[derive(Clone, Copy)]
enum Ending {
    Lf,
    CrLf,
    Cr,
    None,
}

fn split_lines(mut input: &str) -> impl Iterator<Item = (&str, Ending)> {
    std::iter::from_fn(move || {
        if input.is_empty() {
            return None;
        }
        let index = input.find(['\r', '\n']).unwrap_or(input.len());
        let (row, rest) = input.split_at(index);
        let (ending, width) = match rest.as_bytes() {
            [b'\r', b'\n', ..] => (Ending::CrLf, 2),
            [b'\r', ..] => (Ending::Cr, 1),
            [b'\n', ..] => (Ending::Lf, 1),
            _ => (Ending::None, 0),
        };
        input = &rest[width..];
        Some((row, ending))
    })
}

pub(super) fn line_count(input: &str) -> usize {
    split_lines(input).count()
}

pub(super) struct Lines<'a> {
    pub rows: Vec<&'a str>,
    // Keep separators in place when row contents are rearranged.
    endings: Vec<Ending>,
}

impl<'a> Lines<'a> {
    pub fn new(input: &'a str) -> Self {
        let (rows, endings) = split_lines(input).unzip();
        Self { rows, endings }
    }

    pub fn select(&mut self, start: usize, length: Option<usize>) {
        let start = start.min(self.rows.len());
        let end = length.map_or(self.rows.len(), |n| {
            start.saturating_add(n).min(self.rows.len())
        });
        if end < self.rows.len() && end > start {
            self.endings[end - 1] = Ending::None;
        }
        self.rows.truncate(end);
        self.endings.truncate(end);
        self.rows.drain(..start);
        self.endings.drain(..start);
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        for (index, row) in self.rows.iter().enumerate() {
            out.push_str(row);
            // Deduplication may shorten the list. Retain the original final ending.
            let pos = if index + 1 == self.rows.len() {
                self.endings.len() - 1
            } else {
                index
            };
            out.push_str(match self.endings[pos] {
                Ending::Lf => "\n",
                Ending::CrLf => "\r\n",
                Ending::Cr => "\r",
                Ending::None => "",
            });
        }
        out
    }
}

/// The web encoding API emits UTF-8 for UTF-16 targets. Document export needs
/// explicit byte order with no implicit byte-order mark.
pub(super) fn encode(text: &str, encoding: &'static Encoding) -> Vec<u8> {
    if encoding == UTF_16LE {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    } else if encoding == UTF_16BE {
        text.encode_utf16().flat_map(u16::to_be_bytes).collect()
    } else {
        encoding.encode(text).0.into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_preserve_endings_without_sorting_the_final_newline() {
        for (source, expected) in [
            ("b\r\na\r\n", "a\r\nb\r\n"),
            ("b\n\na", "\na\nb"),
            ("", ""),
            ("\n", "\n"),
        ] {
            let mut lines = Lines::new(source);
            lines.rows.sort();
            assert_eq!(lines.render(), expected);
        }
        let mut lines = Lines::new("봄\r\n가을\r\n");
        lines.select(0, Some(1));
        assert_eq!(lines.render(), "봄");
    }

    #[test]
    fn mixed_endings_survive_reordering_and_slicing() {
        let text = "하나\r\n둘🙂\n셋\r넷\r";
        assert_eq!(line_count(text), 4);
        let mut lines = Lines::new(text);
        assert_eq!(lines.render(), text);
        lines.rows.reverse();
        assert_eq!(lines.render(), "넷\r\n셋\n둘🙂\r하나\r");
        lines.select(1, Some(2));
        assert_eq!(lines.render(), "셋\n둘🙂");
        lines.select(usize::MAX, Some(usize::MAX));
        assert_eq!(lines.render(), "");
    }

    #[test]
    fn deduplicating_preserves_the_last_ending() {
        for ending in ["", "\r", "\n", "\r\n"] {
            let text = format!("가\r가\r\n나{ending}");
            let mut lines = Lines::new(&text);
            lines.rows.dedup();
            assert_eq!(lines.render(), format!("가\r나{ending}"));
        }
    }

    #[test]
    fn utf16_export_preserves_endianness_and_surrogate_pairs() {
        assert_eq!(encode("가A", UTF_16LE), [0, 0xac, 65, 0]);
        assert_eq!(encode("가A", UTF_16BE), [0xac, 0, 0, 65]);
        assert_eq!(encode("🙂", UTF_16BE), [0xd8, 0x3d, 0xde, 0x42]);
    }
}
