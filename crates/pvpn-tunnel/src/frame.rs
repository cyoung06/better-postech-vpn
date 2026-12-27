//! Wire framing of PPP frames inside the TLS stream.
//!
//! F5 framing: `F5 00`, a big-endian length, then the PPP frame.
//! HDLC framing (RFC 1662), used when the server asks for `hdlc_framing`:
//! `7E`, the byte-stuffed frame with a 16-bit FCS, `7E`.

use crate::error::TunnelError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    F5,
    Hdlc,
}

const F5_MAGIC: [u8; 2] = [0xf5, 0x00];
const FLAG: u8 = 0x7e;
const ESCAPE: u8 = 0x7d;
const FCS_INIT: u16 = 0xffff;
const FCS_GOOD: u16 = 0xf0b8;

/// Largest frame accepted from the server.
const MAX_FRAME: usize = 16 * 1024;

pub fn encode(framing: Framing, ppp: &[u8], out: &mut Vec<u8>) {
    match framing {
        Framing::F5 => {
            out.extend_from_slice(&F5_MAGIC);
            out.extend_from_slice(&(ppp.len() as u16).to_be_bytes());
            out.extend_from_slice(ppp);
        }
        Framing::Hdlc => {
            let fcs = !fcs16(FCS_INIT, ppp);
            out.push(FLAG);
            for &b in ppp.iter().chain(&fcs.to_le_bytes()) {
                // Escaping every control character is always accepted.
                if b < 0x20 || b == FLAG || b == ESCAPE {
                    out.extend_from_slice(&[ESCAPE, b ^ 0x20]);
                } else {
                    out.push(b);
                }
            }
            out.push(FLAG);
        }
    }
}

/// Splits complete PPP frames off the front of `buf`, leaving any partial
/// frame in it.
#[derive(Debug)]
pub struct Decoder {
    framing: Framing,
    buf: Vec<u8>,
}

impl Decoder {
    pub fn new(framing: Framing) -> Self {
        Decoder {
            framing,
            buf: Vec::new(),
        }
    }

    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// The next complete frame, if any.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, TunnelError> {
        match self.framing {
            Framing::F5 => self.next_f5(),
            Framing::Hdlc => self.next_hdlc(),
        }
    }

    fn next_f5(&mut self) -> Result<Option<Vec<u8>>, TunnelError> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        if self.buf[..2] != F5_MAGIC {
            return Err(TunnelError::Protocol("bad F5 frame header".into()));
        }
        let len = u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize;
        if self.buf.len() < 4 + len {
            return Ok(None);
        }
        let frame = self.buf[4..4 + len].to_vec();
        self.buf.drain(..4 + len);
        Ok(Some(frame))
    }

    fn next_hdlc(&mut self) -> Result<Option<Vec<u8>>, TunnelError> {
        loop {
            let Some(start) = self.buf.iter().position(|&b| b != FLAG) else {
                self.buf.clear();
                return Ok(None);
            };
            let Some(len) = self.buf[start..].iter().position(|&b| b == FLAG) else {
                if self.buf.len() - start > 2 * MAX_FRAME {
                    return Err(TunnelError::Protocol("HDLC frame too long".into()));
                }
                self.buf.drain(..start);
                return Ok(None);
            };
            let raw: Vec<u8> = self.buf[start..start + len].to_vec();
            self.buf.drain(..start + len);
            let mut frame = Vec::with_capacity(raw.len());
            let mut escaped = false;
            for b in raw {
                if escaped {
                    frame.push(b ^ 0x20);
                    escaped = false;
                } else if b == ESCAPE {
                    escaped = true;
                } else {
                    frame.push(b);
                }
            }
            // A frame with a bad checksum is dropped, as on a serial line.
            if frame.len() < 3 || fcs16(FCS_INIT, &frame) != FCS_GOOD {
                continue;
            }
            frame.truncate(frame.len() - 2);
            return Ok(Some(frame));
        }
    }
}

/// RFC 1662 FCS-16.
fn fcs16(mut fcs: u16, data: &[u8]) -> u16 {
    for &b in data {
        fcs ^= b as u16;
        for _ in 0..8 {
            fcs = if fcs & 1 != 0 {
                (fcs >> 1) ^ 0x8408
            } else {
                fcs >> 1
            };
        }
    }
    fcs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(framing: Framing, frames: &[&[u8]]) {
        let mut wire = Vec::new();
        for f in frames {
            encode(framing, f, &mut wire);
        }
        let mut d = Decoder::new(framing);
        // Byte at a time, to exercise partial frames.
        let mut out = Vec::new();
        for b in wire {
            d.push(&[b]);
            while let Some(f) = d.next_frame().unwrap() {
                out.push(f);
            }
        }
        assert_eq!(out, frames);
    }

    #[test]
    fn f5_roundtrip() {
        roundtrip(
            Framing::F5,
            &[&[0xff, 0x03, 0xc0, 0x21, 1, 2], &[0x21, 0x45, 0, 0]],
        );
    }

    #[test]
    fn f5_header() {
        let mut out = Vec::new();
        encode(Framing::F5, &[1, 2, 3], &mut out);
        assert_eq!(out, [0xf5, 0x00, 0x00, 0x03, 1, 2, 3]);
    }

    #[test]
    fn hdlc_roundtrip_with_escapes() {
        roundtrip(
            Framing::Hdlc,
            &[
                &[0xff, 0x03, 0xc0, 0x21, 0x7e, 0x7d, 0x00, 0x1f],
                &[0x21, 0x45],
            ],
        );
    }

    #[test]
    fn hdlc_known_fcs() {
        // RFC 1662 check: the FCS over data plus its own FCS is the good value.
        let data = b"123456789";
        let fcs = !fcs16(FCS_INIT, data);
        let mut all = data.to_vec();
        all.extend_from_slice(&fcs.to_le_bytes());
        assert_eq!(fcs16(FCS_INIT, &all), FCS_GOOD);
        assert_eq!(fcs, 0x906e);
    }

    #[test]
    fn hdlc_drops_corrupt_frame() {
        let mut wire = Vec::new();
        encode(Framing::Hdlc, &[0xff, 0x03, 0x00, 0x21, 9], &mut wire);
        wire[3] ^= 0x01;
        encode(Framing::Hdlc, &[0xff, 0x03, 0x00, 0x21, 7], &mut wire);
        let mut d = Decoder::new(Framing::Hdlc);
        d.push(&wire);
        assert_eq!(
            d.next_frame().unwrap().unwrap(),
            [0xff, 0x03, 0x00, 0x21, 7]
        );
        assert_eq!(d.next_frame().unwrap(), None);
    }

    #[test]
    fn f5_rejects_bad_magic() {
        let mut d = Decoder::new(Framing::F5);
        d.push(&[0x12, 0x34, 0, 0]);
        assert!(d.next_frame().is_err());
    }
}
