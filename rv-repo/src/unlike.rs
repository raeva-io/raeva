//! What a repository answered in place of a POM or jar, when the body is
//! plainly not one: a login page, a bot wall or a captive portal answers
//! 200 with a page. A body no checksum vouches for is refused for it, and
//! messages name it; otherwise the checksum or the pin decides.

/// A body that is plainly not the file a path names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unlike {
    /// An HTML page where a POM was asked for.
    HtmlForPom,
    /// An HTML page where a jar was asked for.
    HtmlForJar,
    /// A body that cannot be XML where a POM was asked for.
    NotXmlForPom,
    /// An XML document whose root is not `project` where a POM was asked
    /// for.
    OtherXmlForPom,
    /// A body that is no zip archive where a jar was asked for.
    NotZipForJar,
    /// An empty body where a POM was asked for.
    EmptyForPom,
    /// An empty body where a jar was asked for.
    EmptyForJar,
    /// A whole body that ends before the name of its first element does,
    /// where a POM was asked for.
    EndsBeforePom,
    /// A body the POM reader refuses, where a POM was asked for.
    UnreadablePom,
}

/// How much of the start of a body [`Unlike::of`] reads.
pub(crate) const HEAD: usize = 64 * 1024;
/// How much of the end of a body [`Unlike::of`] reads: a zip archive's end
/// record and the longest comment it may carry.
pub(crate) const TAIL: usize = 22 + 0xffff;

impl Unlike {
    /// What the body whose first [`HEAD`] bytes are `head` and whose last
    /// [`TAIL`] bytes are `tail` is in place of the POM or jar at `path`,
    /// when it is plainly not one. A gzip body the server sent compressed
    /// unasked is read inflated for a page or a POM.
    ///
    /// An empty body is neither. A jar is a zip archive: it starts with
    /// `PK` or, behind a launcher script, ends with a zip end record. A POM
    /// starts with `<` past a byte order mark and whitespace and has the
    /// root `project`, whatever declaration, comments or doctype come
    /// first. A `head` shorter than [`HEAD`] is the whole body, so one that
    /// is not gzip and ends before the name of its first element does has
    /// no POM in it. A POM that cannot be judged, such as UTF-16, EBCDIC,
    /// gzip whose first KiB does not show its root, or one whose root lies
    /// past a full `head`, is not told. Nor is the content type, which
    /// servers set wrong on real files.
    pub(crate) fn of(path: &str, head: &[u8], tail: &[u8]) -> Option<Self> {
        let pom = path.ends_with(".pom");
        if !pom && !path.ends_with(".jar") {
            return None;
        }
        if head.is_empty() {
            return Some(if pom {
                Self::EmptyForPom
            } else {
                Self::EmptyForJar
            });
        }
        let inflated = gunzipped(head);
        let body = inflated.as_deref().unwrap_or(head);
        if is_html(body) {
            return Some(if pom {
                Self::HtmlForPom
            } else {
                Self::HtmlForJar
            });
        }
        if !pom {
            let zip =
                head.starts_with(b"PK") || tail.windows(4).any(|window| window == b"PK\x05\x06");
            return (!zip).then_some(Self::NotZipForJar);
        }
        let unread = body.starts_with(&[0xfe, 0xff])
            || body.starts_with(&[0xff, 0xfe])
            || body.iter().take(2).any(|byte| *byte == 0)
            || body.starts_with(b"\x4c\x6f\xa7\x94")
            || (inflated.is_none() && body.starts_with(&GZIP));
        if unread {
            return None;
        }
        let whole = inflated.is_none() && head.len() < HEAD;
        let text = trimmed(body);
        let root = (!text.is_empty()).then(|| root_element(text)).flatten();
        let Some(root) = root else {
            return whole.then_some(Self::EndsBeforePom);
        };
        match root {
            Root::Element(root) => {
                let local = root.rsplit(|byte| *byte == b':').next().unwrap_or(root);
                (local != b"project").then_some(Self::OtherXmlForPom)
            }
            Root::Text => Some(Self::NotXmlForPom),
        }
    }

    /// What `body`, held whole, is in place of the POM or jar at `path`,
    /// when it is plainly not one.
    pub fn of_bytes(path: &str, body: &[u8]) -> Option<Self> {
        let head = &body[..body.len().min(HEAD)];
        Self::of(path, head, &body[body.len().saturating_sub(TAIL)..])
    }

    /// What `body`, held whole, is in place of the POM or jar at `path`
    /// when no checksum vouches for it: [`Self::of_bytes`], else a jar
    /// without a zip end record Java opens it by ([`has_zip_end`]) or a
    /// POM the POM reader refuses.
    pub(crate) fn of_unvouched(path: &str, body: &[u8]) -> Option<Self> {
        Self::of_bytes(path, body).or_else(|| {
            if path.ends_with(".jar") {
                let head = &body[..body.len().min(HEAD)];
                let tail = &body[body.len().saturating_sub(TAIL)..];
                return (!has_zip_end(head, tail, body.len() as u64)).then_some(Self::NotZipForJar);
            }
            (path.ends_with(".pom") && !reads_as_pom(body)).then_some(Self::UnreadablePom)
        })
    }

    /// Whether the body was empty: its digest tells nothing more.
    pub fn is_empty(self) -> bool {
        matches!(self, Self::EmptyForPom | Self::EmptyForJar)
    }

    /// The answer, after "answered with".
    pub fn describe(self) -> &'static str {
        match self {
            Self::HtmlForPom => "an HTML page, not a POM",
            Self::HtmlForJar => "an HTML page, not a jar",
            Self::NotXmlForPom => "a body that is not XML, not a POM",
            Self::OtherXmlForPom => "an XML document that is not a POM",
            Self::NotZipForJar => "a body that is not a zip archive, not a jar",
            Self::EmptyForPom => "an empty body, not a POM",
            Self::EmptyForJar => "an empty body, not a jar",
            Self::EndsBeforePom => "a body that ends before any POM content",
            Self::UnreadablePom => "a body the POM reader refuses, not a POM",
        }
    }
}

/// [`Unlike::of`] the bytes `staged` holds.
pub(crate) async fn of_staged(path: &str, staged: &rv_store::Staged) -> Option<Unlike> {
    let (head, tail) = staged.ends(HEAD as u64, TAIL as u64).await.ok()?;
    Unlike::of(path, &head, &tail)
}

/// [`Unlike::of_unvouched`] the bytes `staged` holds, reading a jar's ends
/// only, and a POM whole when the POM reader takes one that large.
pub(crate) async fn of_unvouched_staged(path: &str, staged: &rv_store::Staged) -> Option<Unlike> {
    let unread = || {
        if path.ends_with(".jar") {
            Some(Unlike::NotZipForJar)
        } else {
            path.ends_with(".pom").then_some(Unlike::UnreadablePom)
        }
    };
    let Ok((head, tail)) = staged.ends(HEAD as u64, TAIL as u64).await else {
        return unread();
    };
    if let Some(unlike) = Unlike::of(path, &head, &tail) {
        return Some(unlike);
    }
    if path.ends_with(".jar") {
        return (!has_zip_end(&head, &tail, staged.size())).then_some(Unlike::NotZipForJar);
    }
    if !path.ends_with(".pom") {
        return None;
    }
    // A POM in UTF-16, two bytes a character after a byte order mark, is
    // read up to the POM reader's limit once decoded.
    if staged.size() > 2 * rv_maven_model::Pom::MAX_SIZE as u64 + 2 {
        return Some(Unlike::UnreadablePom);
    }
    let Ok((body, _)) = staged.ends(staged.size(), 0).await else {
        return unread();
    };
    (!reads_as_pom(&body)).then_some(Unlike::UnreadablePom)
}

/// Whether the POM reader takes `body`, as a resolution reads it, with the
/// root `project` [`Unlike::of`] looks for in its head.
fn reads_as_pom(body: &[u8]) -> bool {
    let Ok(text) = rv_maven_model::decode_pom(body) else {
        return false;
    };
    let project = match root_element(trimmed(text.as_bytes())) {
        Some(Root::Element(root)) => root.rsplit(|byte| *byte == b':').next() == Some(b"project"),
        _ => false,
    };
    project && rv_maven_model::Pom::parse(&text).is_ok()
}

/// Whether the body of `size` bytes that starts with `head` and ends with
/// `tail` has a zip end record Java's `ZipFile` opens it by, as far as
/// `head` and `tail` show. As OpenJDK's `ZipFile.Source.findEND`, that is
/// the last end record whose comment runs to the end of the body, or
/// failing that one whose central directory and first local header start
/// where it says; its central directory must fit before it, room for the
/// entries it counts, and start with a stored or deflated entry where the
/// ends show it. A
/// ZIP64 end record its locator points at stands in for the sizes it
/// agrees with, and an end record at the start of the body is an empty
/// archive, as `ZipFile.Source.initCEN` reads them.
fn has_zip_end(head: &[u8], tail: &[u8], size: u64) -> bool {
    let tail_start = size.saturating_sub(tail.len() as u64);
    let bytes_at = |at: u64, len: usize| {
        let shown = |bytes: &'_ [u8], at: Option<u64>| -> Option<Vec<u8>> {
            let at = usize::try_from(at?).ok()?;
            Some(bytes.get(at..at.checked_add(len)?)?.to_vec())
        };
        shown(tail, at.checked_sub(tail_start)).or_else(|| shown(head, Some(at)))
    };
    let signature_at = |at: u64, signature: &[u8; 4]| Some(bytes_at(at, 4)? == signature);
    let u64_at = |bytes: &[u8], i: usize| {
        u64::from_le_bytes(bytes[i..i + 8].try_into().expect("eight bytes"))
    };
    for at in (0..tail.len().saturating_sub(21)).rev() {
        let record = &tail[at..at + 22];
        if !record.starts_with(b"PK\x05\x06") {
            continue;
        }
        let u16_at = |i: usize| u64::from(u16::from_le_bytes([record[i], record[i + 1]]));
        let u32_at = |i: usize| {
            u64::from(u32::from_le_bytes([
                record[i],
                record[i + 1],
                record[i + 2],
                record[i + 3],
            ]))
        };
        let (count, directory_size, directory_offset) = (u16_at(10), u32_at(12), u32_at(16));
        let end = tail_start + at as u64;
        let directory_start = end.checked_sub(directory_size);
        let base = directory_start.and_then(|start| start.checked_sub(directory_offset));
        if end + 22 + u16_at(20) != size {
            // Unless the ends show them elsewhere.
            let found = directory_start.zip(base).is_some_and(|(start, base)| {
                signature_at(start, b"PK\x01\x02") != Some(false)
                    && signature_at(base, b"PK\x03\x04") != Some(false)
            });
            if !found {
                continue;
            }
        }
        if end + 22 + u16_at(20) > size {
            return false;
        }
        let (mut count, mut directory_size, mut directory_offset, mut end) =
            (count, directory_size, directory_offset, end);
        let locator = match end.checked_sub(20) {
            Some(at) => match bytes_at(at, 20) {
                Some(locator) => Some(locator),
                // Where the ends do not show a locator, as far as they show:
                // a ZIP64 record stands in only for the sizes it agrees
                // with or that hold their largest value.
                None => {
                    return count == 0xFFFF
                        || directory_size == 0xFFFF_FFFF
                        || count
                            .checked_mul(46)
                            .is_some_and(|least| least <= directory_size);
                }
            },
            None => None,
        };
        if let Some(locator) = locator.filter(|locator| locator.starts_with(b"PK\x06\x07")) {
            let at = u64_at(&locator, 8);
            match bytes_at(at, 56) {
                Some(record) if record.starts_with(b"PK\x06\x06") => {
                    let (total, size64, offset64) = (
                        u64_at(&record, 32),
                        u64_at(&record, 40),
                        u64_at(&record, 48),
                    );
                    if (size64 == directory_size || directory_size == 0xFFFF_FFFF)
                        && (offset64 == directory_offset || directory_offset == 0xFFFF_FFFF)
                        && (total == count || count == 0xFFFF)
                    {
                        (count, directory_size, directory_offset, end) =
                            (total, size64, offset64, at);
                    }
                }
                // Where the ends do not show it, as far as they show; Java
                // reads the end record alone past the end of the body.
                None if at.checked_add(56).is_some_and(|end| end <= size) => return true,
                _ => {}
            }
        }
        if end == 0 {
            return true;
        }
        let start = end.checked_sub(directory_size);
        let (Some(start), Some(_)) = (
            start,
            start.and_then(|start| start.checked_sub(directory_offset)),
        ) else {
            return false;
        };
        // Java opens only stored and deflated entries.
        let method =
            bytes_at(start + 10, 2).map(|method| u16::from_le_bytes([method[0], method[1]]));
        return count
            .checked_mul(46)
            .is_some_and(|least| least <= directory_size)
            && (count == 0
                || signature_at(start, b"PK\x01\x02") != Some(false)
                    && method.is_none_or(|method| matches!(method, 0 | 8)));
    }
    false
}

/// What an XML document starts with past its declaration, processing
/// instructions, comments and doctype.
enum Root<'a> {
    /// The root element, by its name.
    Element(&'a [u8]),
    /// Text where the root element would be.
    Text,
}

/// The [`Root`] of the document `text` starts; `None` when `text`, which
/// may be the head of a longer body, ends before it.
fn root_element(text: &[u8]) -> Option<Root<'_>> {
    let mut text = text;
    loop {
        let skip = if text.starts_with(b"<?") {
            after(text, b"?>")?
        } else if text.starts_with(b"<!--") {
            after(text, b"-->")?
        } else if text.starts_with(b"<!") {
            doctype_end(text)?
        } else if text.is_empty() {
            return None;
        } else if let Some(name) = text.strip_prefix(b"<") {
            let end = name
                .iter()
                .position(|byte| byte.is_ascii_whitespace() || matches!(byte, b'>' | b'/'))?;
            return Some(Root::Element(&name[..end]));
        } else {
            return Some(Root::Text);
        };
        text = trimmed(&text[skip..]);
    }
}

/// The length of `text` up to and with the first `end`.
fn after(text: &[u8], end: &[u8]) -> Option<usize> {
    (text.windows(end.len()).position(|window| window == end)).map(|at| at + end.len())
}

/// The length of the doctype `text` starts with, past quoted literals and
/// an internal subset with its comments and processing instructions, where
/// `>` and `]` do not end it.
fn doctype_end(text: &[u8]) -> Option<usize> {
    let (mut at, mut subset) = (2, false);
    while let Some(&byte) = text.get(at) {
        at += match byte {
            b'"' | b'\'' => 2 + text.get(at + 1..)?.iter().position(|b| *b == byte)?,
            b'<' if text[at..].starts_with(b"<!--") => after(&text[at..], b"-->")?,
            b'<' if text[at..].starts_with(b"<?") => after(&text[at..], b"?>")?,
            b'[' => {
                subset = true;
                1
            }
            b']' => {
                subset = false;
                1
            }
            b'>' if !subset => return Some(at + 1),
            _ => 1,
        };
    }
    None
}

use miniz_oxide::inflate::TINFLStatus;

const GZIP: [u8; 2] = [0x1f, 0x8b];

/// The start of `body` past a UTF-8 byte order mark and whitespace.
fn trimmed(body: &[u8]) -> &[u8] {
    let body = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
    let start = (body.iter()).position(|byte| !byte.is_ascii_whitespace());
    &body[start.unwrap_or(body.len())..]
}

/// Whether `body` opens as an HTML page: `<!DOCTYPE html` or `<html`, also
/// past an XML declaration, as XHTML pages start.
fn is_html(body: &[u8]) -> bool {
    let mut text = trimmed(body);
    if text.starts_with(b"<?xml")
        && let Some(end) = text.windows(2).position(|pair| pair == b"?>")
    {
        text = trimmed(&text[end + 2..]);
    }
    let opens = |tag: &[u8]| {
        text.len() > tag.len()
            && text[..tag.len()].eq_ignore_ascii_case(tag)
            && matches!(text[tag.len()], b' ' | b'>' | b'\t' | b'\r' | b'\n')
    };
    opens(b"<!doctype html") || opens(b"<html")
}

/// The first bytes of the gzip member `body` opens with, inflated.
fn gunzipped(body: &[u8]) -> Option<Vec<u8>> {
    const FHCRC: u8 = 2;
    const FEXTRA: u8 = 4;
    const FNAME: u8 = 8;
    const FCOMMENT: u8 = 16;
    if !body.starts_with(&GZIP) || body.get(2) != Some(&8) {
        return None;
    }
    let flags = *body.get(3)?;
    let mut at = 10;
    if flags & FEXTRA != 0 {
        let len = u16::from_le_bytes([*body.get(at)?, *body.get(at + 1)?]);
        at += 2 + usize::from(len);
    }
    for flag in [FNAME, FCOMMENT] {
        if flags & flag != 0 {
            at += body.get(at..)?.iter().position(|byte| *byte == 0)? + 1;
        }
    }
    if flags & FHCRC != 0 {
        at += 2;
    }
    // The first KiB tells a page. A failed inflate leaves its output
    // padded with zeros, which would read as UTF-16.
    let inflated = match miniz_oxide::inflate::decompress_to_vec_with_limit(body.get(at..)?, 1024) {
        Ok(text) => text,
        Err(partial) if partial.status == TINFLStatus::HasMoreOutput => partial.output,
        Err(_) => return None,
    };
    (!inflated.is_empty()).then_some(inflated)
}

#[cfg(test)]
mod tests {
    use super::Unlike;

    fn gzip(text: &[u8]) -> Vec<u8> {
        let mut body = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
        body.extend(miniz_oxide::deflate::compress_to_vec(text, 6));
        body
    }

    #[test]
    fn a_page_in_place_of_a_pom_or_jar_is_told() {
        let page = b"\n<!DOCTYPE html><html><head><title>Just a moment...</title></head></html>";
        assert_eq!(
            Unlike::of_bytes("a/b/1/b-1.pom", page),
            Some(Unlike::HtmlForPom)
        );
        assert_eq!(
            Unlike::of_bytes("a/b/1/b-1.jar", page),
            Some(Unlike::HtmlForJar)
        );
        assert_eq!(
            Unlike::of_bytes("a/b/1/b-1.jar", &gzip(page)),
            Some(Unlike::HtmlForJar)
        );
        // Only the head of a large body is read.
        let mut large = gzip(page);
        large.resize(1 << 20, 0);
        assert_eq!(
            Unlike::of_bytes("a/b/1/b-1.pom", &large),
            Some(Unlike::HtmlForPom)
        );
        assert_eq!(
            Unlike::of_bytes("a/b/1/b-1.pom", b"<HTML>\n<body>Login</body></HTML>"),
            Some(Unlike::HtmlForPom)
        );
        let xhtml =
            b"<?xml version=\"1.0\"?>\n<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0//EN\">";
        assert_eq!(
            Unlike::of_bytes("a/b/1/b-1.pom", xhtml),
            Some(Unlike::HtmlForPom)
        );
        assert_eq!(
            Unlike::of_bytes("a/b/1/b-1.pom", b"{\"error\": \"forbidden\"}"),
            Some(Unlike::NotXmlForPom)
        );
        assert_eq!(
            Unlike::of_bytes(
                "a/b/1/b-1.pom",
                b"<?xml version=\"1.0\"?><Error><Code>AccessDenied</Code></Error>"
            ),
            Some(Unlike::OtherXmlForPom)
        );
        assert_eq!(
            Unlike::of_bytes("a/b/1/b-1.pom", b"<?xml version=\"1.0\"?>Not authorized"),
            Some(Unlike::NotXmlForPom)
        );
        let broken = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 0xff];
        assert_eq!(
            Unlike::of_bytes("a/b/1/b-1.pom", b""),
            Some(Unlike::EmptyForPom)
        );
        assert_eq!(
            Unlike::of_bytes("a/b/1/b-1.jar", b""),
            Some(Unlike::EmptyForJar)
        );

        for jar in [&broken[..], b"Access denied"] {
            assert_eq!(
                Unlike::of_bytes("a/b/1/b-1.jar", jar),
                Some(Unlike::NotZipForJar)
            );
        }
    }

    /// A whole body that ends before the name of its first element does
    /// holds no POM; one past that name is left to the POM parser.
    #[test]
    fn a_body_that_ends_before_its_root_is_told() {
        for pom in [
            &b"<"[..],
            b"<?xml",
            b"<?xml version=\"1.0\"?>",
            b"<?xml version=\"1.0\"?>\n<!-- licensed -->\n",
            b"<proj",
            b"<project",
            b" \n",
            b"\xef\xbb\xbf",
            b"<!-- a comment that does not end",
            b"<!DOCTYPE project [",
        ] {
            assert_eq!(
                Unlike::of_bytes("a/b/1/b-1.pom", pom),
                Some(Unlike::EndsBeforePom),
                "{pom:?}"
            );
        }
        for pom in [
            &b"<project>"[..],
            b"<project><modelVersion>4.0",
            b"<project/",
            b"<project ",
            b"<project xmlns=\"http://maven.apache.org/POM/4.0.0\"",
        ] {
            assert_eq!(Unlike::of_bytes("a/b/1/b-1.pom", pom), None, "{pom:?}");
        }
    }

    /// A real POM or jar, however unusual, and any other file, is not told.
    #[test]
    fn a_real_or_unusual_file_is_not_told() {
        for pom in [
            &b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<project/>"[..],
            b"\xef\xbb\xbf  <!-- licensed --><project/>",
            b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<!-- \xe9t\xe9 -->\n<project>",
            b"<!DOCTYPE project>\n<project>",
            b"<!DOCTYPE project [\n  <!ENTITY v \"1.0\">\n]>\n<?pi x?><project>",
            b"<!DOCTYPE project PUBLIC \"-//A//B><x>//EN\" 'p>'><project>",
            b"<!DOCTYPE project [ <!ENTITY x \"]><b>\"> <!-- ]><c/> --> ]><project>",
            b"\x4c\x6f\xa7\x94\x93\x40",
            b"<!DOCTYPE project [ <?pi ]><x/> don't ?> ]><project>",
            &[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 0xff],
            &gzip(b""),
            b"<pom:project xmlns:pom=\"http://maven.apache.org/POM/4.0.0\">",
            b"<project xmlns=\"http://maven.apache.org/POM/4.0.0\"><name>html</name></project>",
            b"\xff\xfe<\0p\0",
            b"\0<\0p",
        ] {
            assert_eq!(Unlike::of_bytes("a/b/1/b-1.pom", pom), None, "{pom:?}");
        }
        // A head cut inside the prolog is not told from a body that ends
        // there.
        let long = format!("<!--{}-->\n<project/>", " ".repeat(super::HEAD));
        assert_eq!(Unlike::of_bytes("a/b/1/b-1.pom", long.as_bytes()), None);
        let head = format!("<?xml version=\"1.0\"?>{}", " ".repeat(super::HEAD));
        assert_eq!(
            Unlike::of("a/b/1/b-1.pom", &head.as_bytes()[..super::HEAD], b""),
            None
        );
        // Only the first KiB of a gzip body is inflated.
        let licensed = format!(
            "<?xml version=\"1.0\"?><!--{}-->{}<project/>",
            " ".repeat(900),
            "\n".repeat(200)
        );
        for pom in [&b"<project/>"[..], licensed.as_bytes()] {
            assert_eq!(Unlike::of_bytes("a/b/1/b-1.pom", &gzip(pom)), None);
        }
        // A launcher script before the archive, as executable jars carry.
        let mut script = b"#!/bin/sh\nexec java -jar \"$0\" \"$@\"\n".to_vec();
        script.extend(b"PK\x03\x04 entries PK\x01\x02 PK\x05\x06\0\0\0\0");
        for jar in [&b"PK\x03\x04"[..], b"PK\x05\x06", &script] {
            assert_eq!(Unlike::of_bytes("a/b/1/b-1.jar", jar), None, "{jar:?}");
        }
        // The end record is read from the tail of a large body.
        let mut large = script.clone();
        large.splice(10..10, vec![b'x'; 1 << 20]);
        assert_eq!(Unlike::of_bytes("a/b/1/b-1.jar", &large), None);
        assert_eq!(Unlike::of_bytes("a/b/1/b-1.zip", b"<!DOCTYPE html>"), None);
    }

    /// The zip archive `prefix` and then one stored entry `name` holding
    /// `data`, with the archive comment `comment`.
    fn zip(prefix: &[u8], name: &[u8], data: &[u8], comment: &[u8]) -> Vec<u8> {
        let short = |value: usize| u16::try_from(value).unwrap().to_le_bytes();
        let long = |value: usize| u32::try_from(value).unwrap().to_le_bytes();
        let mut body = prefix.to_vec();
        body.extend(b"PK\x03\x04\x14\0\0\0\0\0\0\0\0\0\0\0\0\0");
        body.extend(long(data.len()));
        body.extend(long(data.len()));
        body.extend(short(name.len()));
        body.extend([0, 0]);
        body.extend(name);
        body.extend(data);
        let directory_offset = body.len() - prefix.len();
        body.extend(b"PK\x01\x02\x14\0\x14\0\0\0\0\0\0\0\0\0\0\0\0\0");
        body.extend(long(data.len()));
        body.extend(long(data.len()));
        body.extend(short(name.len()));
        body.extend([0; 12]);
        body.extend(long(0));
        body.extend(name);
        let directory_size = body.len() - prefix.len() - directory_offset;
        body.extend(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
        body.extend(long(directory_size));
        body.extend(long(directory_offset));
        body.extend(short(comment.len()));
        body.extend(comment);
        body
    }

    /// A jar no checksum vouches for needs an end record Java opens a zip
    /// archive by, read from the tail of the body; a `PK` start is not
    /// enough.
    #[test]
    fn an_unvouched_jar_needs_a_zip_end_record() {
        let jar = zip(
            b"",
            b"META-INF/MANIFEST.MF",
            b"Manifest-Version: 1.0\n",
            b"",
        );
        let end = jar.len() - 22;
        let mut short_comment = jar.clone();
        short_comment[end + 20] = 1;
        let mut too_large = jar.clone();
        too_large[end + 12..end + 16].copy_from_slice(&u32::MAX.to_le_bytes()[..]);
        let mut misplaced = jar.clone();
        misplaced[end + 16] += 1;
        // ZIP64 sizes whose ZIP64 end record is not where its locator says.
        let mut lost_zip64 = vec![0; 56];
        lost_zip64.extend(b"PK\x06\x07\0\0\0\0");
        lost_zip64.extend([0; 8]);
        lost_zip64.extend(b"\x01\0\0\0PK\x05\x06\0\0\0\0\xff\xff\xff\xff");
        lost_zip64.extend([0xff; 8]);
        lost_zip64.extend([0; 2]);
        // An entry compressed with bzip2, which Java does not open.
        let mut bzip2 = jar.clone();
        let directory = (bzip2.windows(4))
            .position(|bytes| bytes == b"PK\x01\x02")
            .unwrap();
        bzip2[directory + 10] = 12;
        // A locator pointing past the end of the body.
        let mut far_zip64 = lost_zip64.clone();
        far_zip64[64..72].copy_from_slice(&1000u64.to_le_bytes());
        let mut zip64 = lost_zip64.clone();
        zip64[..4].copy_from_slice(b"PK\x06\x06");
        for body in [
            &b"PK"[..],
            b"PK\x03\x04",
            b"PK\x05\x06\0\0\0\0",
            &jar[..jar.len() - 1],
            &short_comment,
            &too_large,
            &misplaced,
            &lost_zip64,
            &far_zip64,
            &bzip2,
        ] {
            assert_eq!(
                Unlike::of_unvouched("a/b/1/b-1.jar", body),
                Some(Unlike::NotZipForJar),
                "{body:?}"
            );
        }
        // Behind a launcher script, as executable jars carry, with a
        // comment, empty, larger than the tail, and with bytes after the end
        // record where the directory and first entry are where it says; an
        // end record at the start, which Java opens as an empty archive
        // whatever it counts, and an empty ZIP64 archive.
        let mut bare_end = b"PK\x05\x06".to_vec();
        bare_end.extend([0, 0, 0, 0, 1, 0, 1, 0, 46, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let script = b"#!/bin/sh\nexec java -jar \"$0\" \"$@\"\n";
        let mut empty = b"PK\x05\x06".to_vec();
        empty.extend([0; 18]);
        // A ZIP64 archive whose locator lies between the head and the tail,
        // as Python's zipfile writes one with long comments: Java opens it
        // by the ZIP64 record.
        let mut hidden_locator = b"PK\x03\x04".to_vec();
        hidden_locator.extend([0; 22]);
        hidden_locator.extend(b"\x01\0\0\0x");
        hidden_locator.extend(b"PK\x01\x02");
        hidden_locator.extend([0; 24]);
        hidden_locator.extend(b"\x01\0\0\0");
        hidden_locator.extend(65_500u16.to_le_bytes());
        hidden_locator.extend([0; 12]);
        hidden_locator.push(b'x');
        hidden_locator.extend(vec![b'a'; 65_500]);
        hidden_locator.extend(b"PK\x06\x06");
        hidden_locator.extend(44u64.to_le_bytes());
        hidden_locator.extend(b"\x2d\0\x2d\0\0\0\0\0\0\0\0\0");
        for field in [1u64, 1, 65_547, 31] {
            hidden_locator.extend(field.to_le_bytes());
        }
        hidden_locator.extend(b"PK\x06\x07\0\0\0\0");
        hidden_locator.extend(65_578u64.to_le_bytes());
        hidden_locator.extend(b"\x01\0\0\0PK\x05\x06\0\0\0\0\x01\0\x01\0");
        hidden_locator.extend(65_547u32.to_le_bytes());
        hidden_locator.extend(31u32.to_le_bytes());
        hidden_locator.extend(u16::MAX.to_le_bytes());
        hidden_locator.extend(vec![b'b'; 65_535]);
        assert_eq!(hidden_locator.len(), 131_211);
        // One entry in an empty directory is no archive Java opens, ZIP64
        // or not.
        let mut miscounted = hidden_locator.clone();
        let end = miscounted.len() - 22 - 65_535;
        miscounted[end + 12..end + 16].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            Unlike::of_unvouched("a/b/1/b-1.jar", &miscounted),
            Some(Unlike::NotZipForJar)
        );
        // A byte past the end record, with the directory and first entry
        // where neither end shows them: Java finds them there.
        let mut trailing = b"PK\x03\x04".to_vec();
        trailing.extend([0; 14]);
        trailing.extend(70_000u32.to_le_bytes());
        trailing.extend(70_000u32.to_le_bytes());
        trailing.extend(b"\x01\0\0\0x");
        trailing.extend(vec![b'd'; 70_000]);
        trailing.extend(b"PK\x01\x02");
        trailing.extend([0; 16]);
        trailing.extend(70_000u32.to_le_bytes());
        trailing.extend(70_000u32.to_le_bytes());
        trailing.extend(b"\x01\0\0\0");
        trailing.extend(65_500u16.to_le_bytes());
        trailing.extend([0; 12]);
        trailing.push(b'x');
        trailing.extend(vec![b'c'; 65_500]);
        trailing.extend(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
        trailing.extend(65_547u32.to_le_bytes());
        trailing.extend(70_031u32.to_le_bytes());
        trailing.extend([0; 3]);
        assert_eq!(trailing.len(), 135_601);
        let mut padded = jar.clone();
        padded.extend(b"\0\0\0\0");
        for body in [
            jar,
            zip(script, b"a", b"x", b""),
            zip(b"", b"a", b"x", b"built by hand"),
            empty,
            zip(script, b"a", &vec![b'x'; 1 << 20], b""),
            padded,
            bare_end,
            zip64,
            hidden_locator,
            trailing,
        ] {
            assert_eq!(
                Unlike::of_unvouched("a/b/1/b-1.jar", &body),
                None,
                "{body:?}"
            );
        }
    }

    /// A staged POM no checksum vouches for is read whole while it may
    /// decode to one the POM reader takes: a UTF-16 one at the reader's
    /// limit is, and one byte more than that limit in UTF-16 is not.
    #[tokio::test]
    async fn an_unvouched_staged_pom_is_read_to_the_readers_limit() {
        let pom = "<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId>\
<artifactId>a</artifactId><version>1</version></project>";
        let dir = tempfile::TempDir::new().unwrap();
        let store = rv_store::Store::open(dir.path()).unwrap();
        for (padding, unlike) in [(0, None), (1, Some(Unlike::UnreadablePom))] {
            let text = format!(
                "{pom}{}",
                " ".repeat(rv_maven_model::Pom::MAX_SIZE - pom.len() + padding)
            );
            let mut body = vec![0xff, 0xfe];
            body.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
            let stream = futures::stream::iter([Ok::<_, std::io::Error>(bytes::Bytes::from(body))]);
            let staged = store.stage_stream(stream, false).await.unwrap();
            assert_eq!(
                super::of_unvouched_staged("a/b/1/b-1.pom", &staged).await,
                unlike,
                "{padding}"
            );
        }
    }

    /// A staged body that cannot be read back is not taken for the POM or
    /// jar asked for.
    #[tokio::test]
    async fn an_unvouched_staged_body_that_cannot_be_read_is_refused() {
        let pom = b"<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId>\
<artifactId>a</artifactId><version>1</version></project>";
        let mut jar = b"PK\x05\x06".to_vec();
        jar.extend([0; 18]);
        let dir = tempfile::TempDir::new().unwrap();
        let store = rv_store::Store::open(dir.path()).unwrap();
        for (path, body, unlike) in [
            ("a/b/1/b-1.pom", pom.to_vec(), Unlike::UnreadablePom),
            ("a/b/1/b-1.jar", jar, Unlike::NotZipForJar),
        ] {
            let stream = futures::stream::iter([Ok::<_, std::io::Error>(bytes::Bytes::from(body))]);
            let staged = store.stage_stream(stream, false).await.unwrap();
            assert_eq!(
                super::of_unvouched_staged(path, &staged).await,
                None,
                "{path}"
            );
            let mut dirs = vec![dir.path().to_path_buf()];
            while let Some(at) = dirs.pop() {
                for entry in std::fs::read_dir(at).unwrap() {
                    let entry = entry.unwrap().path();
                    if entry.is_dir() {
                        dirs.push(entry);
                    } else if entry.metadata().unwrap().len() == staged.size() {
                        std::fs::remove_file(entry).unwrap();
                    }
                }
            }
            assert_eq!(
                super::of_unvouched_staged(path, &staged).await,
                Some(unlike),
                "{path}"
            );
        }
    }

    /// A POM no checksum vouches for must be one the POM reader takes,
    /// whatever its encoding; a cut one or a page in UTF-16 is not.
    #[test]
    fn an_unvouched_pom_must_read_as_one() {
        let utf16 = |text: &str| {
            let mut body = vec![0xff, 0xfe];
            body.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
            body
        };
        let pom = b"<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId>\
<artifactId>a</artifactId><version>1</version></project>";
        for body in [
            &pom[..60],
            b"<project>",
            b"<project><dependencies></project>",
            &utf16("<html><body>Sign in</body></html>"),
            &gzip(pom),
        ] {
            assert_eq!(Unlike::of_bytes("a/b/1/b-1.pom", body), None, "{body:?}");
            assert_eq!(
                Unlike::of_unvouched("a/b/1/b-1.pom", body),
                Some(Unlike::UnreadablePom),
                "{body:?}"
            );
        }
        for body in [
            &pom[..],
            b"\xef\xbb\xbf  <!-- licensed --><project/>",
            b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<!-- \xe9t\xe9 -->\n<project/>",
            &utf16("<project><artifactId>a</artifactId></project>"),
        ] {
            assert_eq!(
                Unlike::of_unvouched("a/b/1/b-1.pom", body),
                None,
                "{body:?}"
            );
        }
        assert_eq!(
            Unlike::of_unvouched("a/b/1/b-1.pom", b"<html><body>Login</body></html>"),
            Some(Unlike::HtmlForPom)
        );
    }
}
