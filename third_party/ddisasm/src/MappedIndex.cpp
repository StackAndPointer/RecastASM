// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: AGPL-3.0-or-later

// Windows-only opt-in backing store for the generated Souffle B-tree nodes.
// Use exact-size slots: rounding a 264-byte node up to 512 bytes can cost
// more resident memory than an ordinary heap even with file-backed pages.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <psapi.h>
#include <algorithm>
#include <cassert>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <stdexcept>
#include <thread>

#pragma comment(lib, "psapi.lib")

namespace
{
    constexpr size_t ChunkBytes = 1024 * 1024;
    constexpr size_t Alignment = __STDCPP_DEFAULT_NEW_ALIGNMENT__;
    constexpr size_t MaxNode = 4096;

    size_t workingTargetMiB()
    {
        const char* Value = std::getenv("DDISASM_INDEX_WORKING_MIB");
        if(!Value)
            return 3072;
        const char* End = Value + std::strlen(Value);
        size_t Target = 0;
        const auto Parsed = std::from_chars(Value, End, Target);
        if(Parsed.ec != std::errc{} || Parsed.ptr != End || Target > 1048576)
            throw std::invalid_argument("DDISASM_INDEX_WORKING_MIB must be 0..1048576");
        return Target;
    }

    [[noreturn]] void fail(const char* Operation, DWORD Error)
    {
        std::fprintf(stderr, "\n    index cache: %s failed (Windows error %lu); "
                             "check scratch directory permissions and free space\n",
                     Operation, Error);
        throw std::bad_alloc();
    }

    struct Chunk
    {
        unsigned char* Base;
        size_t Capacity;
        size_t Live = 0;
        // Keep free slot numbers off the mapping. Releasing a tree should
        // not page its cold leaves back in just to write free-list links.
        std::unique_ptr<uint16_t[]> Slots;
        Chunk* Next = nullptr;
        Chunk* Prev = nullptr;
        ULONGLONG QueuedAt = 0;

        Chunk(size_t Stride, unsigned Sequence)
            : Capacity(ChunkBytes / Stride), Slots(new uint16_t[Capacity])
        {
            assert(Capacity <= 65536);
            for(size_t I = 0; I < Capacity; ++I)
                Slots[I] = static_cast<uint16_t>(I);
            wchar_t Name[96];
            swprintf_s(Name, L"ddisasm-index-%lu-%u.tmp", GetCurrentProcessId(), Sequence);
            HANDLE File = CreateFileW(Name, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                      CREATE_NEW, FILE_FLAG_DELETE_ON_CLOSE, nullptr);
            if(File == INVALID_HANDLE_VALUE)
                fail("CreateFile", GetLastError());
            HANDLE Mapping = CreateFileMappingW(File, nullptr, PAGE_READWRITE, 0, ChunkBytes, nullptr);
            DWORD Error = GetLastError();
            CloseHandle(File);
            if(!Mapping)
                fail("CreateFileMapping", Error);
            Base = static_cast<unsigned char*>(MapViewOfFile(Mapping, FILE_MAP_WRITE, 0, 0, ChunkBytes));
            Error = GetLastError();
            CloseHandle(Mapping);
            if(!Base)
                fail("MapViewOfFile", Error);
        }

        ~Chunk() { UnmapViewOfFile(Base); }

        void link(Chunk*& Head)
        {
            Next = Head;
            if(Head)
                Head->Prev = this;
            Head = this;
        }

        void unlink(Chunk*& Head)
        {
            if(Prev)
                Prev->Next = Next;
            else
                Head = Next;
            if(Next)
                Next->Prev = Prev;
            Next = Prev = nullptr;
        }
    };

    class IndexStorage
    {
        std::mutex Lock;
        std::map<uintptr_t, std::shared_ptr<Chunk>> Chunks;
        Chunk* Available[MaxNode / Alignment + 1]{};
        size_t Peak = 0;
        unsigned Sequence = 0;
        const size_t TargetMiB = workingTargetMiB();
        std::condition_variable Wake;
        bool Stopping = false;
        std::thread Writer;
        size_t Writebacks = 0;

        // Full chunks don't need Available's links. Reuse them as a FIFO,
        // with at most one entry per chunk, even if nodes are freed/reused.
        Chunk* Newest = nullptr;
        Chunk* Oldest = nullptr;

        void enqueue(Chunk* Block)
        {
            Block->QueuedAt = GetTickCount64();
            Block->link(Newest);
            if(!Oldest)
                Oldest = Block;
        }

        void dequeue(Chunk* Block)
        {
            if(Oldest == Block)
                Oldest = Block->Prev;
            Block->unlink(Newest);
        }

        std::shared_ptr<Chunk> nextChunk()
        {
            std::lock_guard<std::mutex> Guard(Lock);
            if(Stopping || !Oldest || GetTickCount64() - Oldest->QueuedAt < 250)
                return {};
            auto* Block = Oldest;
            dequeue(Block);
            enqueue(Block); // Reads can bring the same mapping back into RAM.
            return Chunks.at(reinterpret_cast<uintptr_t>(Block->Base));
        }

        void writeBack()
        {
            for(;;)
            {
                std::unique_lock<std::mutex> Guard(Lock);
                if(Wake.wait_for(Guard, std::chrono::milliseconds(50), [&] { return Stopping; }))
                    return;
                if(!Oldest)
                    continue;
                Guard.unlock();

                PROCESS_MEMORY_COUNTERS Memory{};
                if(!GetProcessMemoryInfo(GetCurrentProcess(), &Memory, sizeof(Memory)))
                    return writerError("GetProcessMemoryInfo", GetLastError());
                const size_t WorkingMiB = Memory.WorkingSetSize >> 20;
                if(WorkingMiB < TargetMiB)
                    continue;

                // Small batches with hysteresis. Only the writer holds a pin
                // during I/O; the allocator can concurrently retire the chunk.
                size_t Budget = std::min<size_t>(128, WorkingMiB - TargetMiB + TargetMiB / 16 + 1);
                for(size_t I = 0; I < 256 && Budget; ++I)
                {
                    auto Block = nextChunk();
                    if(!Block)
                        break;
                    // Skip already cold ranges without faulting them back in.
                    PSAPI_WORKING_SET_EX_INFORMATION Probe[16]{};
                    for(size_t J = 0; J < 16; ++J)
                        Probe[J].VirtualAddress = Block->Base + J * (ChunkBytes / 16);
                    if(!QueryWorkingSetEx(GetCurrentProcess(), Probe, sizeof(Probe)))
                        return writerError("QueryWorkingSetEx", GetLastError());
                    if(std::none_of(std::begin(Probe), std::end(Probe),
                                    [](const auto& P) { return P.VirtualAttributes.Valid != 0; }))
                        continue;
                    if(!FlushViewOfFile(Block->Base, ChunkBytes))
                        return writerError("FlushViewOfFile", GetLastError());
                    // For unlocked pages Windows trims only this view and
                    // returns ERROR_NOT_LOCKED. All node pointers remain valid.
                    if(!VirtualUnlock(Block->Base, ChunkBytes))
                    {
                        const DWORD Error = GetLastError();
                        if(Error != ERROR_NOT_LOCKED)
                            return writerError("VirtualUnlock", Error);
                    }
                    --Budget;
                    if(++Writebacks == 1 || Writebacks % 1024 == 0)
                        std::fprintf(stderr, "\n    index cache: %zu writeback ranges, "
                                             "working set %zu MiB before batch\n",
                                     Writebacks, WorkingMiB);
                }
            }
        }

        static void writerError(const char* Operation, DWORD Error)
        {
            std::fprintf(stderr, "\n    index cache: writeback disabled: %s failed "
                                 "(Windows error %lu); keeping file mappings\n", Operation, Error);
        }

    public:
        IndexStorage()
        {
            if(TargetMiB)
                Writer = std::thread(&IndexStorage::writeBack, this);
        }

        ~IndexStorage()
        {
            if(Writer.joinable())
            {
                {
                    std::lock_guard<std::mutex> Guard(Lock);
                    Stopping = true;
                }
                Wake.notify_one();
                Writer.join();
            }
            std::fprintf(stderr, "\n    index cache: target %zu MiB, %zu writeback ranges\n",
                         TargetMiB, Writebacks);
            std::fprintf(stderr, "\n    index cache: peak %zu bytes, %zu bytes still mapped\n",
                         Peak, Chunks.size() * ChunkBytes);
        }

        void* allocate(size_t Stride)
        {
            std::lock_guard<std::mutex> Guard(Lock);
            auto& Head = Available[Stride / Alignment];
            if(!Head)
            {
                auto Block = std::make_shared<Chunk>(Stride, Sequence++);
                const auto Key = reinterpret_cast<uintptr_t>(Block->Base);
                Chunks.emplace(Key, std::move(Block)).first->second->link(Head);
                const size_t Total = Chunks.size() * ChunkBytes;
                if((Total >> 30) > (Peak >> 30))
                    std::fprintf(stderr, "\n    index cache: %zu MiB mapped\n", Total >> 20);
                if(Total > Peak)
                    Peak = Total;
            }
            auto* Block = Head;
            const auto Slot = Block->Slots[Block->Live++];
            if(Block->Live == Block->Capacity)
            {
                Block->unlink(Head);
                if(TargetMiB)
                    enqueue(Block);
            }
            return Block->Base + Slot * Stride;
        }

        void release(void* Ptr, size_t Stride)
        {
            std::lock_guard<std::mutex> Guard(Lock);
            auto& Head = Available[Stride / Alignment];
            const auto Address = reinterpret_cast<uintptr_t>(Ptr);
            auto It = std::prev(Chunks.upper_bound(Address));
            auto& Block = *It->second;
            const size_t Offset = Address - It->first;
            assert(Offset < ChunkBytes && Offset % Stride == 0 && Block.Live);
            if(Block.Live == Block.Capacity)
            {
                if(TargetMiB)
                    dequeue(&Block);
                Block.link(Head);
            }
            Block.Slots[--Block.Live] = static_cast<uint16_t>(Offset / Stride);
            if(!Block.Live)
            {
                Block.unlink(Head);
                Chunks.erase(It);
            }
        }
    };

    IndexStorage* resource()
    {
        static const bool Enabled = [] {
            const char* Flag = std::getenv("DDISASM_MAPPED_INDEX");
            return Flag && Flag[0] == '1' && !Flag[1];
        }();
        if(!Enabled)
            return nullptr;
        static IndexStorage Storage;
        return &Storage;
    }

    size_t stride(size_t Bytes)
    {
        return (Bytes + Alignment - 1) / Alignment * Alignment;
    }
}

void* ddisasmIndexNew(std::size_t Bytes)
{
    auto* Pool = resource();
    if(!Pool || Bytes > MaxNode)
        return ::operator new(Bytes);
    return Pool->allocate(stride(Bytes));
}

void ddisasmIndexDelete(void* Ptr, std::size_t Bytes) noexcept
{
    auto* Pool = resource();
    if(!Pool || Bytes > MaxNode)
        ::operator delete(Ptr);
    else
        Pool->release(Ptr, stride(Bytes));
}
