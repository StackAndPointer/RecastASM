// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use super::{PeImage, patterns::image_bytes};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction};
use prost::{Message, bytes::Bytes};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    ops::Range,
    path::Path,
};

use crate::project::Architecture;

// Projection of the GTIRB v4 protobuf schema. Opaque submessages are Bytes
// slices until needed; in particular, auxiliary relations are never decoded.
#[derive(Clone, PartialEq, Message)]
struct Ir {
    #[prost(bytes = "bytes", repeated, tag = "3")]
    modules: Vec<Bytes>,
    #[prost(uint32, tag = "6")]
    version: u32,
    #[prost(bytes = "bytes", tag = "7")]
    graph: Bytes,
}

#[derive(Clone, PartialEq, Message)]
struct Module {
    #[prost(uint64, tag = "3")]
    preferred_address: u64,
    #[prost(int32, tag = "5")]
    format: i32,
    #[prost(int32, tag = "6")]
    isa: i32,
    #[prost(bytes = "bytes", repeated, tag = "12")]
    sections: Vec<Bytes>,
}

#[derive(Clone, PartialEq, Message)]
struct Section {
    #[prost(bytes = "bytes", repeated, tag = "5")]
    intervals: Vec<Bytes>,
    #[prost(int32, repeated, tag = "6")]
    flags: Vec<i32>,
}

#[derive(Clone, PartialEq, Message)]
struct Interval {
    #[prost(bytes = "bytes", repeated, tag = "2")]
    blocks: Vec<Bytes>,
    #[prost(bool, tag = "4")]
    has_address: bool,
    #[prost(uint64, tag = "5")]
    address: u64,
    #[prost(uint64, tag = "6")]
    size: u64,
    #[prost(bytes = "bytes", tag = "7")]
    contents: Bytes,
}

#[derive(Clone, PartialEq, Message)]
struct Block {
    #[prost(uint64, tag = "1")]
    offset: u64,
    #[prost(message, optional, tag = "2")]
    code: Option<Code>,
}

#[derive(Clone, PartialEq, Message)]
struct Code {
    #[prost(bytes = "bytes", tag = "1")]
    id: Bytes,
    #[prost(uint64, tag = "3")]
    size: u64,
    #[prost(int32, tag = "4")]
    decode_mode: i32,
}

#[derive(Clone, PartialEq, Message)]
struct Cfg {
    #[prost(bytes = "bytes", repeated, tag = "2")]
    edges: Vec<Bytes>,
}

#[derive(Clone, PartialEq, Message)]
struct Edge {
    #[prost(bytes = "bytes", tag = "1")]
    src: Bytes,
    #[prost(bytes = "bytes", tag = "2")]
    dst: Bytes,
    #[prost(message, optional, tag = "5")]
    label: Option<Label>,
}

#[derive(Clone, Copy, PartialEq, Message)]
struct Label {
    #[prost(bool, tag = "2")]
    direct: bool,
    #[prost(int32, tag = "3")]
    kind: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Kind {
    Branch,
    Call,
    Fallthrough,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Predecessor {
    pub address: Option<u64>,
    pub kind: Kind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Successor {
    pub address: Option<u64>,
    pub kind: Kind,
    pub direct: bool,
}

#[derive(Default)]
pub(super) struct Graph {
    pub blocks: BTreeMap<u64, u64>,
    pub incoming: BTreeMap<u64, BTreeSet<Predecessor>>,
    pub outgoing: BTreeMap<u64, BTreeSet<Successor>>,
    pub unresolved_indirect: BTreeSet<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BlockEvidence {
    pub start: u64,
    pub end: u64,
    pub instruction_count: usize,
    pub terminal: bool,
    pub control: &'static str,
    pub outgoing: BTreeSet<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FunctionEvidence {
    pub start: u64,
    pub end: u64,
    pub blocks: BTreeMap<u64, u64>,
    pub edges: BTreeSet<(u64, u64)>,
    pub instruction_count: usize,
    pub terminal_blocks: usize,
}

fn agrees_with_transfer(edge: &Successor, instruction: &Instruction) -> bool {
    match (edge.kind, instruction.flow_control()) {
        (Kind::Call, FlowControl::IndirectCall) => !edge.direct,
        (Kind::Call, FlowControl::Call)
        | (Kind::Branch, FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch) => {
            edge.direct && edge.address == Some(instruction.near_branch_target())
        }
        _ => false,
    }
}

impl Graph {
    pub fn instructions(&self, image: &PeImage, start: u64) -> Option<Vec<Instruction>> {
        self.instructions_for_arch(image, start, Architecture::X64)
    }

    pub fn instructions_for_arch(
        &self,
        image: &PeImage,
        start: u64,
        arch: Architecture,
    ) -> Option<Vec<Instruction>> {
        let len = usize::try_from(self.blocks.get(&start)?.checked_sub(start)?).ok()?;
        if !super::section_at(image, start)?.executable() {
            return None;
        }
        let bytes = image_bytes(image, start, len)?;
        let code: Vec<_> = Decoder::with_ip(
            (arch.pointer_size() * 8) as u32,
            bytes,
            start,
            DecoderOptions::NONE,
        )
        .into_iter()
        .collect();
        (code.iter().all(|i| !i.is_invalid())
            && code
                .last()
                .is_some_and(|last| last.next_ip() == start + len as u64))
        .then_some(code)
    }

    pub fn block_start(&self, address: u64) -> Option<u64> {
        let (&start, &end) = self.blocks.range(..=address).next_back()?;
        (address < end).then_some(start)
    }

    pub fn entry_coherent_for_arch(
        &self,
        image: &PeImage,
        target: u64,
        arch: Architecture,
    ) -> Option<BlockEvidence> {
        if self.block_start(target) != Some(target) {
            return None;
        }
        let instructions = self.instructions_for_arch(image, target, arch)?;
        let end = *self.blocks.get(&target)?;
        let (last, prefix) = instructions.split_last()?;
        if prefix
            .iter()
            .any(|instruction| instruction.flow_control() != FlowControl::Next)
        {
            return None;
        }
        let edges = self.outgoing.get(&target).into_iter().flatten();
        let flow = last.flow_control();
        let control = match flow {
            FlowControl::Next => "fallthrough",
            FlowControl::Call => "call",
            FlowControl::IndirectCall => "indirect-call",
            FlowControl::ConditionalBranch => "conditional-branch",
            FlowControl::UnconditionalBranch => "branch",
            FlowControl::Return => "return",
            _ => return None,
        };
        let mut outgoing = BTreeSet::new();
        let mut fallthrough = false;
        let mut branch = false;
        let mut call = false;
        for edge in edges {
            match edge.kind {
                Kind::Fallthrough
                    if matches!(
                        flow,
                        FlowControl::Next
                            | FlowControl::Call
                            | FlowControl::IndirectCall
                            | FlowControl::ConditionalBranch
                    ) && edge.direct
                        && edge.address == Some(end) =>
                {
                    fallthrough = true;
                    outgoing.insert(end);
                }
                Kind::Branch if agrees_with_transfer(edge, last) => {
                    branch = true;
                    outgoing.insert(last.near_branch_target());
                }
                Kind::Call if agrees_with_transfer(edge, last) => call = true,
                Kind::Other => {}
                _ => return None,
            }
        }
        let edge_shape = match flow {
            FlowControl::Next => fallthrough,
            FlowControl::Call | FlowControl::IndirectCall => call && fallthrough,
            FlowControl::ConditionalBranch => branch && fallthrough,
            FlowControl::UnconditionalBranch => branch,
            FlowControl::Return => true,
            _ => false,
        };
        edge_shape.then_some(BlockEvidence {
            start: target,
            end,
            instruction_count: instructions.len(),
            terminal: flow == FlowControl::Return,
            control,
            outgoing,
        })
    }

    pub fn incoming_coherent(
        &self,
        image: &PeImage,
        target: u64,
        arch: Architecture,
    ) -> BTreeSet<u64> {
        let Some(edges) = self.incoming.get(&target) else {
            return BTreeSet::new();
        };
        edges
            .iter()
            .filter_map(|edge| {
                let source = edge.address?;
                let instructions = self.instructions_for_arch(image, source, arch)?;
                let (last, prefix) = instructions.split_last()?;
                match (edge.kind, last.flow_control()) {
                    (Kind::Call, FlowControl::Call | FlowControl::IndirectCall)
                    | (Kind::Branch, FlowControl::UnconditionalBranch) => {}
                    _ => return None,
                }
                let transfers = self
                    .outgoing
                    .get(&source)?
                    .iter()
                    .filter(|successor| matches!(successor.kind, Kind::Call | Kind::Branch));
                (transfers.clone().any(|successor| {
                    successor.address == Some(target) && successor.kind == edge.kind
                }) && transfers
                    .clone()
                    .all(|successor| agrees_with_transfer(successor, last))
                    && prefix
                        .iter()
                        .all(|instruction| instruction.flow_control() == FlowControl::Next))
                .then_some(source)
            })
            .collect()
    }

    pub fn function_coherent(
        &self,
        image: &PeImage,
        target: u64,
        arch: Architecture,
    ) -> Option<FunctionEvidence> {
        let mut pending = vec![target];
        let mut blocks = BTreeMap::new();
        let mut edges = BTreeSet::new();
        let mut start = target;
        let mut end = target;
        let mut instruction_count = 0;
        let mut terminal_blocks = 0;
        while let Some(block) = pending.pop() {
            if blocks.contains_key(&block) {
                continue;
            }
            if blocks.len() == 64 {
                return None;
            }
            let evidence = self.entry_coherent_for_arch(image, block, arch)?;
            blocks.insert(block, evidence.end);
            start = start.min(block);
            end = end.max(evidence.end);
            instruction_count += evidence.instruction_count;
            terminal_blocks += usize::from(evidence.terminal);
            edges.extend(evidence.outgoing.iter().map(|&target| (block, target)));
            pending.extend(evidence.outgoing);
        }
        (terminal_blocks > 0).then_some(FunctionEvidence {
            start,
            end,
            blocks,
            edges,
            instruction_count,
            terminal_blocks,
        })
    }
}

fn decode<M: Message + Default>(bytes: Bytes) -> Result<M, String> {
    M::decode(bytes).map_err(|error| error.to_string())
}

pub(super) fn load(path: &Path, image: &PeImage, scopes: &[Range<u64>]) -> Result<Graph, String> {
    load_for_arch(path, image, scopes, Architecture::X64)
}

pub(super) fn load_for_arch(
    path: &Path,
    image: &PeImage,
    scopes: &[Range<u64>],
    arch: Architecture,
) -> Result<Graph, String> {
    let data = std::fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    from_bytes(Bytes::from(data), image, scopes, arch)
        .map_err(|error| format!("{}: {error}", path.display()))
}

fn from_bytes(
    bytes: Bytes,
    image: &PeImage,
    scopes: &[Range<u64>],
    arch: Architecture,
) -> Result<Graph, String> {
    const MAGIC: &[u8] = b"GTIRB\0\0\x04";
    if !bytes.starts_with(MAGIC) {
        return Err("expected GTIRB v4".into());
    }
    let ir: Ir = decode(bytes.slice(MAGIC.len()..))?;
    if ir.version != 4 || ir.modules.len() != 1 || ir.graph.is_empty() {
        return Err("expected a single analyzed GTIRB v4 module".into());
    }
    let module: Module = decode(ir.modules.into_iter().next().unwrap())?;
    let expected_isa = match arch {
        Architecture::X86 => 1,
        Architecture::X64 => 3,
    };
    if module.format != 3
        || module.isa != expected_isa
        || module.preferred_address != image.image_base
    {
        return Err("GTIRB does not match the PE architecture and image base".into());
    }
    let mut graph = Graph::default();
    let mut addresses = HashMap::new();
    for section in module.sections {
        let section: Section = decode(section)?;
        if !section.flags.contains(&3) {
            continue;
        }
        for interval in section.intervals {
            let interval: Interval = decode(interval)?;
            let start = interval.address;
            let end = start
                .checked_add(interval.size)
                .ok_or("invalid GTIRB interval")?;
            if !interval.has_address
                || (!scopes.is_empty() && !scopes.iter().any(|r| start < r.end && r.start < end))
            {
                continue;
            }
            for block in interval.blocks {
                let block: Block = decode(block)?;
                let Some(code) = block.code else {
                    continue;
                };
                let start = start
                    .checked_add(block.offset)
                    .ok_or("invalid GTIRB offset")?;
                let end = start
                    .checked_add(code.size)
                    .ok_or("invalid GTIRB code size")?;
                if !scopes.is_empty() && !scopes.iter().any(|r| start < r.end && r.start < end) {
                    continue;
                }
                let offset = usize::try_from(block.offset).map_err(|_| "invalid GTIRB offset")?;
                let size = usize::try_from(code.size).map_err(|_| "invalid GTIRB code size")?;
                let raw = offset
                    .checked_add(size)
                    .and_then(|end| interval.contents.get(offset..end));
                let id = <[u8; 16]>::try_from(code.id.as_ref())
                    .map_err(|_| "invalid GTIRB code UUID")?;
                if size == 0
                    || code.decode_mode != 0
                    || raw.is_none()
                    || image_bytes(image, start, size) != raw
                    || addresses.insert(id, start).is_some()
                    || graph.blocks.insert(start, end).is_some()
                {
                    return Err(format!("conflicting GTIRB code at 0x{start:X}"));
                }
            }
        }
    }
    let mut previous_end = 0;
    for (&start, &end) in &graph.blocks {
        if start < previous_end {
            return Err(format!("overlapping GTIRB blocks at 0x{start:X}"));
        }
        previous_end = end;
    }
    let cfg: Cfg = decode(ir.graph)?;
    for edge in cfg.edges {
        let edge: Edge = decode(edge)?;
        let source =
            <&[u8; 16]>::try_from(edge.src.as_ref()).map_err(|_| "invalid GTIRB edge source")?;
        let target =
            <&[u8; 16]>::try_from(edge.dst.as_ref()).map_err(|_| "invalid GTIRB edge target")?;
        let src = addresses.get(source).copied();
        let dst = addresses.get(target).copied();
        if src.is_none() && dst.is_none() {
            continue;
        }
        // Unlabeled edges cannot prove a reaching value.
        let (kind, direct) = edge.label.map_or((Kind::Other, false), |label| {
            let kind = match label.kind {
                0 => Kind::Branch,
                1 => Kind::Call,
                2 => Kind::Fallthrough,
                _ => Kind::Other,
            };
            (kind, label.direct)
        });
        if let Some(dst) = dst {
            if let Some(src) = src {
                graph.outgoing.entry(src).or_default().insert(Successor {
                    address: Some(dst),
                    kind,
                    direct,
                });
            }
            graph
                .incoming
                .entry(dst)
                .or_default()
                .insert(Predecessor { address: src, kind });
        } else if let Some(src) = src {
            graph.outgoing.entry(src).or_default().insert(Successor {
                address: None,
                kind,
                direct,
            });
            if !direct && matches!(kind, Kind::Branch | Kind::Other) {
                graph.unresolved_indirect.insert(src);
            }
        }
    }
    Ok(graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image() -> PeImage {
        PeImage {
            image_base: 0x400000,
            size_of_image: 0x2000,
            sections: vec![crate::scan::Section {
                name: ".text".into(),
                virtual_address: 0x1000,
                virtual_size: 0x40,
                raw_offset: 0,
                raw_size: 0x40,
                characteristics: 0x6000_0020,
            }],
            bytes: {
                let mut bytes = vec![0u8; 0x40];
                bytes[0..6].copy_from_slice(&[0xE8, 0x05, 0, 0, 0, 0xC3]);
                bytes[0x0A] = 0xC3;
                bytes
            },
        }
    }

    fn graph(kind: Kind) -> Graph {
        Graph {
            blocks: BTreeMap::from([(0x401000, 0x401005), (0x40100A, 0x40100B)]),
            incoming: BTreeMap::from([(
                0x40100A,
                BTreeSet::from([Predecessor {
                    address: Some(0x401000),
                    kind,
                }]),
            )]),
            outgoing: BTreeMap::from([(
                0x401000,
                BTreeSet::from([Successor {
                    address: Some(0x40100A),
                    kind,
                    direct: true,
                }]),
            )]),
            unresolved_indirect: BTreeSet::new(),
        }
    }

    #[test]
    fn incoming_edge_must_match_source_instruction_semantics() {
        let image = image();
        let valid = graph(Kind::Call);
        assert_eq!(
            valid.incoming_coherent(&image, 0x40100A, Architecture::X64),
            BTreeSet::from([0x401000])
        );
        assert!(
            valid
                .entry_coherent_for_arch(&image, 0x40100A, Architecture::X64)
                .is_some()
        );
        assert!(
            valid
                .function_coherent(&image, 0x40100A, Architecture::X64)
                .is_some()
        );

        let mislabeled = graph(Kind::Fallthrough);
        assert!(
            mislabeled
                .incoming_coherent(&image, 0x40100A, Architecture::X64)
                .is_empty()
        );
        let mut wrong_destination = image;
        wrong_destination.bytes[1] = 1;
        assert!(
            valid
                .incoming_coherent(&wrong_destination, 0x40100A, Architecture::X64)
                .is_empty()
        );
    }

    #[test]
    fn resolved_indirect_call_is_a_valid_incoming_entry_edge() {
        let mut image = image();
        image.bytes[..2].copy_from_slice(&[0xff, 0xd0]);
        let graph = Graph {
            blocks: BTreeMap::from([(0x401000, 0x401002), (0x40100A, 0x40100B)]),
            incoming: BTreeMap::from([(
                0x40100A,
                BTreeSet::from([Predecessor {
                    address: Some(0x401000),
                    kind: Kind::Call,
                }]),
            )]),
            outgoing: BTreeMap::from([(
                0x401000,
                BTreeSet::from([Successor {
                    address: Some(0x40100A),
                    kind: Kind::Call,
                    direct: false,
                }]),
            )]),
            unresolved_indirect: BTreeSet::new(),
        };
        assert_eq!(
            graph.incoming_coherent(&image, 0x40100A, Architecture::X64),
            BTreeSet::from([0x401000])
        );

        let mut mislabeled = graph;
        mislabeled.outgoing.insert(
            0x401000,
            BTreeSet::from([Successor {
                address: Some(0x40100A),
                kind: Kind::Call,
                direct: true,
            }]),
        );
        assert!(
            mislabeled
                .incoming_coherent(&image, 0x40100A, Architecture::X64)
                .is_empty()
        );
    }

    #[test]
    fn incoming_jump_rejects_indirect_labels_and_conflicting_destinations() {
        let mut image = image();
        image.bytes[0] = 0xe9;
        let mut cfg = graph(Kind::Branch);
        let incoming = |cfg: &Graph, image: &PeImage| {
            cfg.incoming_coherent(image, 0x40100a, Architecture::X64)
        };
        assert_eq!(incoming(&cfg, &image), BTreeSet::from([0x401000]));

        let indirect = Successor {
            address: Some(0x40100a),
            kind: Kind::Branch,
            direct: false,
        };
        let valid = cfg.outgoing[&0x401000].clone();
        cfg.outgoing.insert(0x401000, BTreeSet::from([indirect]));
        assert!(incoming(&cfg, &image).is_empty());
        image.bytes[1] = 1;
        assert!(incoming(&cfg, &image).is_empty());

        image.bytes[1] = 5;
        let mut conflicting = valid;
        conflicting.insert(Successor {
            address: Some(0x401006),
            direct: true,
            ..indirect
        });
        cfg.outgoing.insert(0x401000, conflicting);
        assert!(incoming(&cfg, &image).is_empty());
    }

    #[test]
    fn ia32_gtirb_uses_32_bit_instruction_decoding() {
        let mut image = image();
        // IA32 INC EAX, then CALL. On x64 0x40 is a REX prefix.
        image.bytes[..7].copy_from_slice(&[0x40, 0xe8, 4, 0, 0, 0, 0xc3]);
        fn pack(value: &impl Message) -> Bytes {
            Bytes::from(value.encode_to_vec())
        }
        let caller = Bytes::from_static(b"0123456789abcdef");
        let callee = Bytes::from_static(b"0123456789abcdeg");
        let interval = Interval {
            blocks: [(caller.clone(), 0, 6), (callee.clone(), 0xa, 1)]
                .into_iter()
                .map(|(id, offset, size)| {
                    pack(&Block {
                        offset,
                        code: Some(Code {
                            id,
                            size,
                            decode_mode: 0,
                        }),
                    })
                })
                .collect(),
            has_address: true,
            address: 0x401000,
            size: image.bytes.len() as u64,
            contents: Bytes::copy_from_slice(&image.bytes),
        };
        let ir = Ir {
            modules: vec![pack(&Module {
                preferred_address: 0x400000,
                format: 3,
                isa: 1,
                sections: vec![pack(&Section {
                    intervals: vec![pack(&interval)],
                    flags: vec![3],
                })],
            })],
            version: 4,
            graph: pack(&Cfg {
                edges: vec![pack(&Edge {
                    src: caller,
                    dst: callee,
                    label: Some(Label {
                        direct: true,
                        kind: 1,
                    }),
                })],
            }),
        };
        let mut bytes = b"GTIRB\0\0\x04".to_vec();
        ir.encode(&mut bytes).unwrap();
        let bytes = Bytes::from(bytes);
        assert!(from_bytes(bytes.clone(), &image, &[], Architecture::X64).is_err());
        let graph = from_bytes(bytes, &image, &[], Architecture::X86).unwrap();
        assert_eq!(
            graph
                .instructions_for_arch(&image, 0x401000, Architecture::X86)
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            graph.incoming_coherent(&image, 0x40100A, Architecture::X86),
            BTreeSet::from([0x401000])
        );
    }

    #[test]
    fn conditional_function_closure_requires_both_verified_successors() {
        let mut image = image();
        image.bytes[0xa..0x10].copy_from_slice(&[0x75, 0x03, 0xc3, 0xcc, 0xcc, 0xc3]);
        let mut graph = graph(Kind::Call);
        graph.blocks.extend([
            (0x40100a, 0x40100c),
            (0x40100c, 0x40100d),
            (0x40100f, 0x401010),
        ]);
        graph.outgoing.insert(
            0x40100a,
            BTreeSet::from([
                Successor {
                    address: Some(0x40100c),
                    kind: Kind::Fallthrough,
                    direct: true,
                },
                Successor {
                    address: Some(0x40100f),
                    kind: Kind::Branch,
                    direct: true,
                },
            ]),
        );
        let coherent = graph
            .function_coherent(&image, 0x40100a, Architecture::X86)
            .unwrap();
        assert_eq!(
            coherent.edges,
            BTreeSet::from([(0x40100a, 0x40100c), (0x40100a, 0x40100f)])
        );
        assert_eq!(coherent.terminal_blocks, 2);

        graph.blocks.remove(&0x40100f);
        assert!(
            graph
                .function_coherent(&image, 0x40100a, Architecture::X86)
                .is_none()
        );
    }
}
