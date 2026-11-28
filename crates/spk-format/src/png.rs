//! Checks icons without decoding them.

/// Why a file is not accepted as an icon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PngError {
    /// No PNG signature or no leading `IHDR` chunk.
    NotPng,
    /// A chunk reaches beyond the end of the file or `IEND` is missing.
    Truncated,
    /// Data behind `IEND`.
    TrailingData,
}

/// Width and height of a PNG whose chunks are complete and end with the file.
pub(crate) fn dimensions(data: &[u8]) -> Result<(u32, u32), PngError> {
    let mut rest = data
        .strip_prefix(b"\x89PNG\r\n\x1a\n")
        .ok_or(PngError::NotPng)?;
    let mut size = None;
    loop {
        let (length, tail) = take_u32(rest).ok_or(PngError::Truncated)?;
        let length = usize::try_from(length).map_err(|_| PngError::Truncated)?;
        let (kind, tail) = tail.split_at_checked(4).ok_or(PngError::Truncated)?;
        let (content, tail) = tail.split_at_checked(length).ok_or(PngError::Truncated)?;
        let (_crc, tail) = tail.split_at_checked(4).ok_or(PngError::Truncated)?;
        if size.is_none() {
            if kind != b"IHDR" || content.len() != 13 {
                return Err(PngError::NotPng);
            }
            let (width, after) = take_u32(content).ok_or(PngError::NotPng)?;
            let (height, _) = take_u32(after).ok_or(PngError::NotPng)?;
            size = Some((width, height));
        }
        if kind == b"IEND" {
            return match size {
                Some(size) if tail.is_empty() => Ok(size),
                _ => Err(PngError::TrailingData),
            };
        }
        rest = tail;
    }
}

fn take_u32(data: &[u8]) -> Option<(u32, &[u8])> {
    let (head, tail) = data.split_first_chunk::<4>()?;
    Some((u32::from_be_bytes(*head), tail))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn chunk(kind: &[u8], content: &[u8]) -> Vec<u8> {
        let mut out = u32::try_from(content.len()).unwrap().to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(content);
        out.extend_from_slice(&[0; 4]);
        out
    }

    pub(crate) fn png(width: u32, height: u32) -> Vec<u8> {
        let mut header = width.to_be_bytes().to_vec();
        header.extend_from_slice(&height.to_be_bytes());
        header.extend_from_slice(&[8, 6, 0, 0, 0]);
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        out.extend(chunk(b"IHDR", &header));
        out.extend(chunk(b"IDAT", b"data"));
        out.extend(chunk(b"IEND", b""));
        out
    }

    #[test]
    fn reads_dimensions_and_refuses_polyglots() {
        let good = png(64, 48);
        assert_eq!(dimensions(&good), Ok((64, 48)));
        let mut polyglot = good.clone();
        polyglot.extend_from_slice(b"<script>");
        assert_eq!(dimensions(&polyglot), Err(PngError::TrailingData));
        for end in 8..good.len() {
            assert!(dimensions(&good[..end]).is_err(), "cut at {end}");
        }
        assert_eq!(dimensions(b"GIF89a"), Err(PngError::NotPng));
    }
}
