// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: AGPL-3.0-or-later
// Run the same loader as the source build against a stock Windows DDisasm.
#define NOMINMAX
#include <windows.h>
#include <algorithm>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include "legacy-policy.h"
#include "../../third_party/ddisasm/src/gtirb-decoder/format/PeStructureEvidence.h"

template <class T>
T load(const std::vector<uint8_t>& file, size_t offset)
{
    if(offset > file.size() || file.size() - offset < sizeof(T))
        throw std::runtime_error("truncated PE header");
    T value;
    std::memcpy(&value, file.data() + offset, sizeof(T));
    return value;
}

template <class Header>
pe_evidence::Image image(const std::vector<uint8_t>& file, size_t offset,
                  const IMAGE_FILE_HEADER& coff, unsigned width)
{
    const auto header = load<Header>(file, offset);
    if(coff.SizeOfOptionalHeader < sizeof(Header) ||
       header.Magic != (width == 4 ? IMAGE_NT_OPTIONAL_HDR32_MAGIC : IMAGE_NT_OPTIONAL_HDR64_MAGIC) ||
       header.ImageBase > UINT64_MAX - header.SizeOfImage)
        throw std::runtime_error("invalid PE optional header");
    const bool reloc = header.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_BASERELOC &&
                       header.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size != 0;
    pe_evidence::Image result{header.ImageBase, width, reloc, {}};
    if(header.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IAT)
    {
        const auto iat = header.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
        const auto end = uint64_t(iat.VirtualAddress) + iat.Size;
        if(iat.VirtualAddress && iat.Size && end <= header.SizeOfImage)
            result.IatEnd = result.Base + end;
    }
    offset += coff.SizeOfOptionalHeader;
    for(unsigned i = 0; i < coff.NumberOfSections; ++i, offset += sizeof(IMAGE_SECTION_HEADER))
    {
        const auto s = load<IMAGE_SECTION_HEADER>(file, offset);
        if(!std::memcmp(s.Name, ".rsrc", 6) || !std::memcmp(s.Name, ".reloc", 7) ||
           !std::memcmp(s.Name, ".pdata", 7) || !std::memcmp(s.Name, ".debug", 7))
            continue;
        const auto size = s.Misc.VirtualSize ? std::min(s.Misc.VirtualSize, s.SizeOfRawData)
                                            : s.SizeOfRawData;
        const auto mapped = s.Misc.VirtualSize ? s.Misc.VirtualSize : size;
        if(!mapped)
            continue;
        if((size && uint64_t(s.PointerToRawData) + size > file.size()) ||
           uint64_t(s.VirtualAddress) + mapped > header.SizeOfImage)
            throw std::runtime_error("invalid section range");
        result.Regions.push_back({result.Base + s.VirtualAddress, size ? file.data() + s.PointerToRawData : nullptr,
                                  size, (s.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0,
                                  (s.Characteristics & IMAGE_SCN_MEM_WRITE) != 0, mapped});
    }
    return result;
}

int wmain(int argc, wchar_t** argv)
try
{
    if(argc != 3 && argc != 4)
        throw std::runtime_error("usage: msvc-hints input.exe hints.tsv [structures.tsv]");
    std::ifstream input(argv[1], std::ios::binary | std::ios::ate);
    if(!input || input.tellg() <= 0 || uint64_t(input.tellg()) > SIZE_MAX)
        throw std::runtime_error("cannot open input");
    std::vector<uint8_t> bytes(static_cast<size_t>(input.tellg()));
    if(!input.seekg(0).read(reinterpret_cast<char*>(bytes.data()), bytes.size()))
        throw std::runtime_error("cannot read input");
    const auto dos = load<IMAGE_DOS_HEADER>(bytes, 0);
    if(dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0 ||
       load<DWORD>(bytes, dos.e_lfanew) != IMAGE_NT_SIGNATURE)
        throw std::runtime_error("not a PE");
    const auto coff = load<IMAGE_FILE_HEADER>(bytes, size_t(dos.e_lfanew) + 4);
    const auto offset = size_t(dos.e_lfanew) + 4 + sizeof(coff);
    if(coff.Machine != IMAGE_FILE_MACHINE_I386 && coff.Machine != IMAGE_FILE_MACHINE_AMD64)
        throw std::runtime_error("only x86 and x64 are supported");
    const auto pe = coff.Machine == IMAGE_FILE_MACHINE_I386
                        ? image<IMAGE_OPTIONAL_HEADER32>(bytes, offset, coff, 4)
                        : image<IMAGE_OPTIONAL_HEADER64>(bytes, offset, coff, 8);
    std::map<uint64_t, pe_evidence::Image::Evidence> rows;
    pe.analyze([&](const pe_evidence::Image::Evidence& e) {
        const auto [it, inserted] = rows.emplace(e.Site, e);
        const auto& old = it->second;
        if(!inserted && (old.Owner != e.Owner || old.Size != e.Size ||
                         old.Value != e.Value || std::strcmp(old.Reason, e.Reason)))
            throw std::runtime_error("conflicting MSVC structures at " + std::to_string(e.Site));
    });
    std::ofstream out(argv[2], std::ios::binary);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    std::ofstream structures;
    if(argc == 4)
    {
        structures.exceptions(std::ios::badbit | std::ios::failbit);
        structures.open(argv[3], std::ios::binary);
        structures << "msvc-structures-v1\towner\tsite\tvalue\twidth\tclass\treason\n";
    }
    for(const auto& [site, e] : rows)
    {
        const int score = legacyScore(e.Reason);
        out << "disassembly.data_object_point\t0x" << std::hex << site << std::dec << '\t'
            << e.Size << "\tsymbol\t" << score << '\t' << e.Reason << '\n';
        if(argc == 4)
            structures << "field\t0x" << std::hex << e.Owner << "\t0x" << site << "\t0x"
                       << e.Value << std::dec << '\t' << e.Size << '\t'
                       << (score > 0 ? "code" : "literal") << '\t' << e.Reason << '\n';
    }
    if(argc == 4)
        structures.close();
    out.close();
    return 0;
}
catch(const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
