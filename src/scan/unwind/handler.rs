// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use super::{PeImage, image_bytes, read_u32, section_at};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Format {
    Gs,
    Fh3,
    Fh4,
    Seh,
    GsFh3,
    GsFh4,
    GsSeh,
}

#[derive(Clone, Copy)]
enum Kind {
    Direct(Format),
    GsCpp,
    GsSeh,
    GsCall {
        cookie: u64,
        handler: u64,
        seh: bool,
    },
    GsCookie,
    SehNoexcept,
    Throw,
}

struct Signature {
    kind: Kind,
    size: usize,
    relocations: &'static [usize],
    hash: &'static str,
}

// For COFF variants, hash the full function contribution after clearing its
// four-byte relocations. For linked variants use the exact RUNTIME_FUNCTION
// span and mask only verified cross-function or RIP-relative displacements.
const SIGNATURES: &[Signature] = &[
    // libcmt:gshandler.obj / __GSHandlerCheck
    Signature {
        kind: Kind::Direct(Format::Gs),
        size: 29,
        relocations: &[15],
        hash: "e5b975b9c03a7e159b981d6bb2950a83940aeddd29553c6bd330f51cfd7e4b61",
    },
    // libcmt:gshandlereh.obj and gshandlereh4.obj / __GSHandlerCheck_EH[4]
    Signature {
        kind: Kind::GsCpp,
        size: 104,
        relocations: &[38, 84],
        hash: "e6db10993e5193dfe3f07c296d9faa216235eb1ca8ab6e1e163aff4107de18cf",
    },
    // libvcruntime:risctrnsctrl.obj / __CxxFrameHandler3
    Signature {
        kind: Kind::Direct(Format::Fh3),
        size: 113,
        relocations: &[28, 41, 50, 100],
        hash: "10164cd5df7a38ea6acdfcbfd1d955da907576b854521c47faa82737f8409c21",
    },
    // libvcruntime:risctrnsctrl.obj / __CxxFrameHandler4
    Signature {
        kind: Kind::Direct(Format::Fh4),
        size: 186,
        relocations: &[56, 69, 78, 114, 161],
        hash: "07fc043dff4bbddcec087939821443f65b3334b12817117adefd62dbed8b0c02",
    },
    // libvcruntime:riscchandler.obj / __C_specific_handler
    Signature {
        kind: Kind::Direct(Format::Seh),
        size: 538,
        relocations: &[37, 182, 192, 197, 215, 235, 274, 279],
        hash: "8e058d9eb148c0a6e1143772d10ccd530ce3778590bf64959fe8d6541e787563",
    },
    // libcmt:gshandlerseh.obj / __GSHandlerCheck_SEH
    Signature {
        kind: Kind::GsSeh,
        size: 114,
        relocations: &[48, 94],
        hash: "c6110fdea9f05f764d8fb1d27e336939054ff233f99211675b949a5a2c8d111c",
    },
    // libvcruntime:chandler_noexcept.obj / __C_specific_handler_noexcept
    Signature {
        kind: Kind::SehNoexcept,
        size: 75,
        relocations: &[17, 52, 61, 70],
        hash: "19be3d4cb96b07dce0676566261c14fea6751e4e7091a6512c6e68a7eea3b2a7",
    },
    // Linked CRT variant: GS helper shared with the known __GSHandlerCheck.
    Signature {
        kind: Kind::GsCookie,
        size: 91,
        relocations: &[87],
        hash: "73fa2da5c60556e468e2091a3a6aa2332fecf574563900af3b66ad25742df5b0",
    },
    // Linked GS wrapper with a CALL (rather than a tail JMP).
    Signature {
        kind: Kind::GsCall {
            cookie: 52,
            handler: 96,
            seh: false,
        },
        size: 127,
        relocations: &[52, 96],
        hash: "d0c7835a530ae63f26f14ad09ae5877f09b4fb120f5d63d2d6df75aa9996c83b",
    },
    // Linked SEH wrapper locates GS data after count * 16 scope bytes.
    Signature {
        kind: Kind::GsCall {
            cookie: 62,
            handler: 102,
            seh: true,
        },
        size: 133,
        relocations: &[62, 102],
        hash: "5b21fdc0d64890502140eb0a5a61ab76f5bff0ab7003a8e74577f830886c5b6f",
    },
    // Linked SEH handler: walks 16-byte scopes and calls RtlUnwindEx.
    Signature {
        kind: Kind::Direct(Format::Seh),
        size: 523,
        relocations: &[44, 193, 211, 232, 273, 278],
        hash: "78b8e49231f0f73caac388d2ce3327807d48f8557e635ae6061e5c7ae90d53de",
    },
    // Linked FH3 handler passes the image-relative FuncInfo to its dispatcher.
    Signature {
        kind: Kind::Direct(Format::Fh3),
        size: 134,
        relocations: &[38, 51, 60, 109],
        hash: "7c9f71c569cea70708c9d0abd3a60753d66bae835fcfbfe706bec3cba799aea1",
    },
    // Linked FH4 handler decodes FuncInfo into a stack buffer first.
    Signature {
        kind: Kind::Direct(Format::Fh4),
        size: 191,
        relocations: &[62, 75, 84, 120, 165],
        hash: "2c9cb9f8d01ff45c42d3e5de3ad01e437360447aafcfe62a23bbbfb4dc15da82",
    },
    THROW_SIGNATURE,
];

const THROW_SIGNATURE: Signature =
    // MSVC 14.51.36231 libvcruntime:throw.obj / _CxxThrowException.
    Signature {
        kind: Kind::Throw,
        size: 169,
        relocations: &[56, 82, 149],
        hash: "f3122007b0e1faadd7f760766cc7e94b17e6a761108f65b0cf8ed7b8352a236d",
    };

impl Signature {
    fn matches(&self, bytes: &[u8]) -> bool {
        if bytes.len() != self.size {
            return false;
        }
        let mut hasher = Sha256::new();
        let mut start = 0;
        for &offset in self.relocations {
            hasher.update(&bytes[start..offset]);
            hasher.update([0; 4]);
            start = offset + 4;
        }
        hasher.update(&bytes[start..]);
        self.hash == format!("{:x}", hasher.finalize())
    }
}

fn relative_target(image: &PeImage, entry: u64, offset: u64, opcode: u8) -> Option<u64> {
    let source = entry.checked_add(offset)?.checked_sub(1)?;
    let bytes = image_bytes(image, source, 5)?;
    (bytes[0] == opcode).then_some(())?;
    let delta = read_u32(bytes, 1)? as i32;
    source.checked_add(5)?.checked_add_signed(i64::from(delta))
}

fn kind(image: &PeImage, entry: u64) -> Option<Kind> {
    section_at(image, entry)?.executable().then_some(())?;
    SIGNATURES.iter().find_map(|sig| {
        sig.matches(image_bytes(image, entry, sig.size)?)
            .then_some(sig.kind)
    })
}

fn wrapped_format(seh: bool, target: Kind) -> Option<Format> {
    match (seh, target) {
        (false, Kind::Direct(Format::Fh3)) => Some(Format::GsFh3),
        (false, Kind::Direct(Format::Fh4)) => Some(Format::GsFh4),
        (true, Kind::Direct(Format::Seh)) => Some(Format::GsSeh),
        _ => None,
    }
}

/// Classify the actual entry code, never the accidental shape of its data.
pub(super) fn classify(image: &PeImage, entry: u64) -> Option<Format> {
    match kind(image, entry)? {
        Kind::Direct(format) => Some(format),
        Kind::GsCpp => {
            // FH3 and FH4 wrappers have identical code after clearing
            // relocations. The tail jump is the only distinguishing field.
            wrapped_format(
                false,
                kind(image, relative_target(image, entry, 84, 0xe9)?)?,
            )
        }
        Kind::GsSeh => wrapped_format(true, kind(image, relative_target(image, entry, 94, 0xe9)?)?),
        Kind::GsCall {
            cookie,
            handler,
            seh,
        } => {
            let helper = kind(image, relative_target(image, entry, cookie, 0xe8)?)?;
            matches!(helper, Kind::GsCookie).then_some(())?;
            wrapped_format(
                seh,
                kind(image, relative_target(image, entry, handler, 0xe8)?)?,
            )
        }
        Kind::SehNoexcept => matches!(
            kind(image, relative_target(image, entry, 17, 0xe8)?)?,
            Kind::Direct(Format::Seh)
        )
        .then_some(Format::Seh),
        Kind::GsCookie | Kind::Throw => None,
    }
}

pub(super) fn is_throw(image: &PeImage, entry: u64) -> bool {
    let sig = &THROW_SIGNATURE;
    image_bytes(image, entry, sig.size).is_some_and(|bytes| sig.matches(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_ignore_only_the_declared_linker_fields() {
        let signature = Signature {
            kind: Kind::Direct(Format::Seh),
            size: 7,
            relocations: &[1],
            // SHA256 of E9 00 00 00 00 90 C3.
            hash: "6bbae533d7546b2489088d8d7e141ed65b967e67bfd57983ca7144ac57775580",
        };
        assert!(signature.matches(&[0xe9, 12, 34, 56, 78, 0x90, 0xc3]));
        assert!(!signature.matches(&[0xe8, 12, 34, 56, 78, 0x90, 0xc3]));
        assert!(!signature.matches(&[0xe9, 12, 34, 56, 78, 0x90, 0xcc]));
    }

    #[test]
    fn wrapper_format_requires_a_compatible_verified_target() {
        assert_eq!(
            wrapped_format(false, Kind::Direct(Format::Fh3)),
            Some(Format::GsFh3)
        );
        assert_eq!(
            wrapped_format(false, Kind::Direct(Format::Fh4)),
            Some(Format::GsFh4)
        );
        assert_eq!(
            wrapped_format(true, Kind::Direct(Format::Seh)),
            Some(Format::GsSeh)
        );
        assert_eq!(wrapped_format(false, Kind::Direct(Format::Seh)), None);
        assert_eq!(wrapped_format(true, Kind::Direct(Format::Fh4)), None);
        assert_eq!(wrapped_format(false, Kind::GsCookie), None);
    }
}
