---
title: "Who Handles the Handlers? VEH Memory Forensics in Volatility 3"
description: "A Volatility 3 plugin that finds vectored exception handlers (VEH), exception filters and dispatcher hooks in Windows memory dumps, even ones malfind misses."
date: "2026-12-16"
permalink: /Blog/VEH-Memory-Forensics
tags:
    - [Windows]
    - [Memory Forensics]
    - [Volatility]
    - [Reverse Engineering]
    - [Rust]
    - [Blue Team]
thumbnail: "/assets/img/veh-memory/thumbnail.webp"
image:
  path: "/assets/img/veh-memory/og-card.jpg"
  alt: "Who Handles the Handlers? Volatility 3 exceptionhooks output finding VEH handlers in a Windows memory dump"
related_posts:
  - /Blog/VEH-detecting.html
  - /Blog/SCC2026-Quals-Writeup.html
bookmark: true
---

> **Summary:** My VEH detector needed a live process, but incident response usually hands me a memory dump instead. I moved the idea into a Volatility 3 plugin. It recovers vectored exception handlers, the unhandled exception filter and hooks on the exception dispatcher, then checks where each handler lives and what its code writes. In my lab dumps it flagged the two malicious-looking handlers that `malfind` missed, in a 64-bit and a 32-bit process.

---

## 1. How This Started

In my [VEH debugger post](/Blog/VEH-detecting.html) I read `LdrpVectorHandlerList` out of a running process and decoded each callback with `RtlDecodeRemotePointer` ([Section 5.6](/Blog/VEH-detecting.html#56-enumerate-and-decode-veh-callbacks)). That only works while I can open the process. In most investigations I get a `.raw` or `.vmem` file, and by then the process is long gone.

I'm also preparing for the GIAC GREM exam, which means a lot of time reversing loaders and anti-analysis code. Plenty of that tradecraft lives in exception handlers:

- GuLoader steers its own control flow through a VEH
- patchless AMSI and ETW bypasses pair a hardware breakpoint with a VEH that rewrites `Rip` and `Rax`
- VEH-based syscall tricks such as MutationGate rewrite the syscall number inside the handler

So the question for this post was:

> Which processes in this memory image had exception handlers registered, where does each one live, and does any of it look like tradecraft?

### I was not the first

I started out thinking this would be the first Volatility 3 VEH plugin. It isn't. Andrew Case and his co-authors described a `windows.veh` plugin, along with `windows.ueh` and `windows.debugregisters`, in their DEF CON 32 paper *Defeating EDR Evading Malware with Memory Forensics*. Only `debugregisters` ships with Volatility 3 (I checked 2.28.2), and I couldn't find the other two published anywhere. Earlier work by Dimitri Fourny and NCC Group covers enumerating handlers on a live system.

That makes this project an open implementation, plus the parts the paper doesn't cover and a test of its detection heuristic.

### What I wanted to learn

- Can I recover and decode the VEH and VCH lists from the dump alone, without touching the original machine?
- What does `malfind` see when the handler is in suspicious memory?
- How well does the paper's "the handler writes CONTEXT registers" heuristic hold up on real compiler output?
- Which other places can intercept an exception without appearing in the VEH list?

### Scope

- Windows 11 25H2, build 26200, `.9974` on my workstation for the live checks and `.8246` in the FLARE-VM guest for the memory dump
- native 64-bit and 32-bit (WoW64) processes
- Volatility 3 2.28.2
- my own test harness, no real malware yet

---

## 2. The Windows Pieces I Needed

### 2.1 How an exception reaches a handler

When user-mode code faults, the kernel builds an `EXCEPTION_RECORD` and a `CONTEXT` on the user stack and resumes the thread at `ntdll!KiUserExceptionDispatcher`:

```text
KiUserExceptionDispatcher
 |-- (x64) optional function pointer, called before anything else
 `-- RtlDispatchException
      |-- vectored exception handlers (VEH), in list order
      |-- frame-based SEH / unwind tables
      `-- vectored continue handlers (VCH), on the way out
 `-- NtContinue(CONTEXT)    <- whatever the handlers wrote becomes the thread state
```

If nothing handles the exception, the unhandled exception filter set with `SetUnhandledExceptionFilter` gets the last word.

Every step in that chain can see and rewrite the faulting thread's registers. The previous post only looked at the VEH list.

### 2.2 Where the handlers live

Both vectored lists hang off one ntdll global, as covered in [Section 5.6 of the previous post](/Blog/VEH-detecting.html#56-enumerate-and-decode-veh-callbacks). Here is the layout I verified again for this project:

```text
ntdll!LdrpVectorHandlerList
 +0x00  PSRWLOCK     ExceptionLock  -> lock elsewhere in ntdll
 +0x08  LIST_ENTRY   ExceptionList  -> entry -> entry -> ...   (VEH, dispatch order)
 +0x18  PSRWLOCK     ContinueLock   -> lock elsewhere in ntdll
 +0x20  LIST_ENTRY   ContinueList   -> entry -> ...            (VCH)

entry (heap):
 +0x00  LIST_ENTRY   Links
 +0x10  PVOID        RefCount        -> separate small heap allocation
 +0x18  ULONG        (0 in every entry I saw)
 +0x20  PVOID        EncodedHandler  =  RtlEncodePointer(handler)
```

![WinDbg showing the RVA of LdrpVectorHandlerList and the two list heads](/assets/img/veh-memory/windbg-list.webp)

*Figure 1: `LdrpVectorHandlerList` in WinDbg. The VEH list head at `+0x08` points to the first handler entry, and the VCH list head at `+0x20` to the continue handler.*

I first described the fields at `+0x00` and `+0x18` as the locks themselves. WinDbg disagreed. They hold `00007ffe61ff2490` and `00007ffe61ff2488`, two adjacent addresses inside ntdll, where an idle lock would read zero. They are pointers to the locks. The list offsets didn't change.

### 2.3 Decoding without the process

The handler pointers are encoded with a per-process cookie:

```text
encode(p) = ror64(p ^ cookie, cookie & 0x3F)
decode(e) = rol64(e, cookie & 0x3F) ^ cookie         (x86: rol32 and & 0x1F)
```

On a live system I asked Windows to decode them. In a dump there is nobody to ask, but the cookie is stored in `_EPROCESS.Cookie`, so the plugin can do the math itself.

---

## 3. Ground Truth First

I didn't want to debug a Volatility plugin against my own assumptions, so I started with a small Rust program, `veh-testcases`, that registers handlers and prints the right answer.

It has no crate dependencies. It does three things:

1. registers handlers whose code lives in different kinds of memory
2. walks `LdrpVectorHandlerList` from inside its own process
3. prints everything as JSON lines, then optionally waits so I can take a memory dump

Instead of assuming the entry layout, it searches each entry for `EncodePointer(handler)` and reports where it found it. It decodes every entry twice, once with my formula and once with `DecodePointer`, and compares the results.

| Mode | Handler | Purpose |
|---|---|---|
| `image` | VEH in the EXE's `.text` | Normal case |
| `vch` | VCH in the EXE's `.text` | Second list |
| `ctxwrite` | VEH that rewrites `Rip`, `Rax` and `Dr7` in the CONTEXT, like a patchless bypass, but only for a private exception code nothing ever raises | Test input for the code analyzer |
| `ueh` | Unhandled exception filter | Locate and decode the filter |
| `vch-remove` | Registers and removes a VCH | Does ntdll clear the PEB flag again? |
| `private` | VEH whose code is a 3-byte stub in a `VirtualAlloc` page | Unbacked handler |
| `stomp` | VEH whose code overwrites the entry point of `uxtheme.dll` | Module stomping |

No handler ever handles a real exception. I only ran the first five modes on my workstation. `private` and `stomp` are deliberately shaped like malware, so they only ran in the lab VM, where an EDR alert would be the correct outcome anyway.

![veh-testcases printing its handlers as JSON lines and waiting for a memory dump](/assets/img/veh-memory/harness.webp)

*Figure 2: The harness in the lab VM (PID 10132). It registers five VEH, one VCH and an unhandled exception filter, decodes all six list entries correctly and waits for the memory dump.*

### 3.1 What the harness settled

I ran the harness on my workstation (build 26200.9974) and again in the FLARE-VM guest (build 26200.8246). Both gave the same answers. The last question I only tested on the workstation.

| Question | Answer |
|---|---|
| Where is the encoded handler in an entry? | `+0x20`, found by search |
| Is the structure `{lock pointer, VEH list, lock pointer, VCH list}`? | Yes. The VCH head is `0x18` after the VEH head, and in the VM WinDbg's symbol for `LdrpVectorHandlerList` (RVA `0x1ea578`) matched the address the harness worked out without symbols |
| Does my decode formula match `DecodePointer`? | Yes, for every entry |
| Does ntdll clear `ProcessUsingVCH` when the list is empty again? | Yes |

The last answer matters for the plugin. Since ntdll keeps the flag in sync with the list, a mismatch between the two is worth a look.

### 3.2 Two surprises

The list contained a handler I hadn't registered. Its code compares the exception code with `0xC00000FD`, `STATUS_STACK_OVERFLOW`. It is the Rust standard library's stack-overflow reporter, which every Rust program on Windows registers at startup. My VEH detector from the previous post is written in Rust, so it shows up in its own output.

`CrossProcessFlags` was `0xd`, not the `0xc` I expected. Bit 0 is `ProcessInJob`, set because the shell I ran it from lives in a job object. In the FLARE-VM guest the same value was `0xc`. Comparing individual bits instead of whole values, as in [Section 5.2 of the previous post](/Blog/VEH-detecting.html#52-read-the-peb-processusingveh-flag), avoids that trap.

---

## 4. Moving It into Volatility 3

The plugin is called `windows.exceptionhooks`. For every process it does the following.

### 4.1 Find every ntdll

It looks for `\System32\ntdll.dll` in the process's VADs and, for WoW64 processes, also `\SysWOW64\ntdll.dll`. A 32-bit process registers its handlers in the 32-bit ntdll's own list, so reading only the native list would miss them completely.

### 4.2 Resolve the list from symbols

The live detector found `LdrpVectorHandlerList` by following `RtlRemoveVectoredExceptionHandler` into `RtlpRemoveVectoredHandler` and reading a RIP-relative `lea` ([Section 6.5 of the previous post](/Blog/VEH-detecting.html#65-the-part-that-kept-breaking)). In a dump I can do better. Volatility can download the PDB that matches the ntdll image inside the dump. `windows.skeleton_key_check` and `windows.pe_symbols` use the same `pdbutil.PDBUtility.symbol_table_from_pdb` call for user-mode DLLs.

Two details cost me time:

- the 32-bit ntdll's PDB is called `wntdll.pdb`, and the 32-bit kernelbase's is `wkernelbase.pdb`
- Volatility matches PDB names case-sensitively against the RSDS record, so the spelling has to be exact

The plugin resolves each symbol once and reuses the RVA for every process, since a system DLL maps at the same base in every process for a given boot. For isolated lab VMs it also accepts the RVAs as options (`--native-rva`, `--wow64-rva`).

### 4.3 Validate, walk and decode

Before trusting a list head, the plugin checks that `head.Flink.Blink == head`. A wrong RVA, a changed layout or a tampered list becomes a finding instead of a page of garbage rows. Then it walks the list and decodes every entry with the cookie from the dump:

```python
def decode_pointer(encoded: int, cookie: int, bits: int = 64) -> int:
    mask = (1 << bits) - 1
    n = cookie & (bits - 1)
    encoded &= mask
    if n:
        encoded = ((encoded << n) | (encoded >> (bits - n))) & mask
    return encoded ^ (cookie & 0xFFFFFFFF)
```

List order is dispatch order, so index 0 runs first.

### 4.4 Cross-check the PEB

The plugin reads `CrossProcessFlags` from the PEB (`+0x50`) or the PEB32 (`+0x28`) and reports any disagreement between `ProcessUsingVEH`/`ProcessUsingVCH` and the number of entries it found.

---

## 5. Where Does the Handler Live?

A decoded pointer only becomes interesting once I know what kind of memory it points into:

| Memory | Meaning | Finding |
|---|---|---|
| `image` | Inside a mapped `.dll` or `.exe` | Normal, unless the bytes were changed |
| `private` / `shared` | No file behind it | `UNBACKED handler`: shellcode, a JIT or a loader |
| `unmapped` | In no VAD at all | Wrong cookie, a corrupt entry or freed memory |

The image case is where it gets interesting. Module stomping places the handler inside a legitimate DLL's `.text`, so "is it backed by a file?" passes. The live detector caught that by comparing memory with the file on disk ([Section 5.5 of the previous post](/Blog/VEH-detecting.html#55-compare-executable-code-with-the-file-on-disk)). A dump has no disk, but it has other processes.

System DLLs load at the same base address in every process for a given boot, and unmodified image pages are shared between them. So for an image-backed handler, the plugin reads 32 bytes at the handler address from every other process that maps the same file at the same base, and compares:

```text
Consensus: matches 7 peers           <- normal
Consensus: DIFFERS (5 peers)         <- this process's copy was changed
Consensus: no peers                  <- module only loaded here (for example the malware's own EXE)
```

---

## 6. Reading the Handler Code

Listing handlers isn't triage, because plenty of normal software registers them. The Volexity paper's detection looks at what the handler does. Does it write one of `R/EAX` (syscall number or faked return value), `R10` (syscall argument), `R/ESP`, `R/EIP` or `R/ECX` in the exception's CONTEXT?

I implemented two versions with capstone:

- **`paper_baseline`**: my reading of the paper's description. A memory write whose displacement exactly equals one of those CONTEXT offsets. This is not their code, and their implementation may well do more.
- **`tracked`**: a linear sweep with light data-flow tracking. On x64, `rcx` holds the `EXCEPTION_POINTERS*` and `[rcx+8]` is the `ContextRecord`. On x86 it starts at `[esp+4]`. The tracker follows those values through register moves, `push`/`pop`, stack spills and call clobbers. It compares each write's **byte range**, not just its start, against the CONTEXT field table. It also reports writes to `Dr0`-`Dr3`, `Dr7` and `EFlags`, because a handler that writes debug registers into the CONTEXT is arming hardware breakpoints through `NtContinue` without ever calling `SetThreadContext`.

The first real input was the harness's `ctxwrite` handler. This is what rustc produced:

```asm
ctxwrite_veh:                             ; the harness's ctxwrite handler
    mov    rax, qword ptr [rcx]              ; ExceptionRecord
    mov    rcx, qword ptr [rcx + 8]          ; ContextRecord
    mov    edx, dword ptr [rax]              ; ExceptionCode
    xor    eax, eax
    cmp    edx, 0xe0564548
    jne    done
    inc    qword ptr [rcx + 0xf8]            ; CONTEXT.Rip += 1
    xorps  xmm0, xmm0
    movups xmmword ptr [rcx + 0x70], xmm0    ; CONTEXT.Dr7 = 0 and CONTEXT.Rax = 0
    mov    eax, 0xffffffff                   ; EXCEPTION_CONTINUE_EXECUTION
done:
    ret
```

The source wrote `Rax = 0` and `Dr7 = 0` as two statements. The optimizer merged them into one 16-byte store at `+0x70`. Exact-displacement matching sees `+0x70`, which is `Dr7` and isn't even in the paper's register set, and misses `Rax` at `+0x78` completely.

The analyzer has unit tests on rustc output and on hand-assembled handlers:

| Handler | Source | `tracked` | `paper_baseline` |
|---|---|---|---|
| `ctxwrite` (x64) | rustc | `Rip`, `Rax`, `Dr7`, returns -1 | `Rip` |
| Rust std stack-overflow VEH | rustc | none | none |
| counter handlers (`image`, `vch`) | rustc | none | none |
| GuLoader-style "skip the int3" (x86) | hand-assembled | `Eip` | `Eip` |
| frame pointer and `Dr7` write (x86) | hand-assembled | `Esp`, `Dr7` | `Esp` |
| write to an unrelated struct at `+0xF8` (x64) | hand-assembled | none | `Rip` (false positive) |
| pointer spilled to the stack, reloaded, written through `r10` | hand-assembled | `R10` | `R10` |

The tests also exposed a capstone problem. Capstone 5.0.7 reports the destination of `movups [rcx+0x70], xmm0` with read access, so code that trusts `op.access & CS_AC_WRITE` silently misses SIMD stores. The plugin now also treats the first memory operand of `mov*`, `stos*`, `set*` and read-modify-write instructions as a write.

---

## 7. Beyond the VEH List

### 7.1 The unhandled exception filter

The Volexity paper says the filter lives in `kernelbase!BasepCurrentTopLevelFilter`. Before trusting that in a dump, I checked how it is stored. The harness's `ueh` mode sets a filter, then searches every writable section of kernelbase for the filter's address, both raw and encoded.

| Question | Answer on my workstation (26200.9974) |
|---|---|
| Stored raw? | No |
| Stored with `EncodePointer`, the same cookie as VEH? | Yes, in exactly one slot, at kernelbase RVA `0x3b4008` |
| Was a filter already set before mine? | Yes |

The filter I replaced lived inside the harness EXE. Its code compares the exception code with `0xE06D7363`, the code MSVC uses for C++ exceptions, and checks the `0x19930520` magic numbers. It is the MSVC C runtime's own filter, installed at startup, so most EXEs on a system have one. In the plugin a UEH is just another row. It only becomes interesting through the same checks as a VEH: unbacked memory, changed bytes or CONTEXT writes.

### 7.2 Hooks on `KiUserExceptionDispatcher`

[Section 10.4 of the previous post](/Blog/VEH-detecting.html#104-different-exception-hooks) admitted that a tool could hook `KiUserExceptionDispatcher` instead of registering a VEH, and that my detector didn't check that path. Every user-mode exception starts there, so a hook sees all of them first and never appears in any list.

The plugin now checks two ways in. Neither needs symbols, because the plugin reads the export straight from ntdll's in-memory export table.

1. **Inline patch.** The plugin compares the function's first 32 bytes with the same ntdll in other processes, using the peer comparison from Section 5. A patched copy shows `DIFFERS`, plus "starts with a jump" when it begins with `jmp`.
2. **The pointer it calls first.** On x64, the function begins like this on my workstation (26200.9974):

```asm
ntdll!KiUserExceptionDispatcher:          ; RVA 0x16a450
    cld
    mov   rax, qword ptr [rip + 0x81c80]  ; pointer slot at ntdll RVA 0x1ec0d8
    test  rax, rax
    je    no_callback
    mov   rcx, rsp
    add   rcx, 0x4f0
    mov   rdx, rsp
    call  rax                             ; runs before RtlDispatchException
```

![WinDbg disassembly of KiUserExceptionDispatcher and the NULL pointer it loads in a native process](/assets/img/veh-memory/windbg-dispatcher.webp)

*Figure 3: The same function in the VM (26200.8246), at RVA `0x165b50` with the slot at RVA `0x1e70e0`. WinDbg names the slot `Wow64PrepareForException`, and in the native harness process it holds zero.*

The slot is `ntdll!Wow64PrepareForException`. WoW64 uses it, and in a native 64-bit process it stays NULL, which both WinDbg and the harness confirmed. Overwriting it intercepts every exception without changing a single code byte, so the inline-patch check can't see it. The plugin decodes the `mov rax, [rip+...]`, reads the slot, and alerts when it is set in a native process, or in a WoW64 process when it points anywhere other than image code in `wow64*.dll`.

### 7.3 Continue handlers, instrumentation callbacks and hardware breakpoints

- **Vectored continue handlers (VCH).** Same structure, second list, and they receive the CONTEXT too. The DEF CON paper doesn't mention them.
- **Process instrumentation callback** (`NtSetInformationProcess(ProcessInstrumentationCallback)`). The callback runs on every return from kernel to user mode, exception dispatch included, and never touches the VEH list. The plugin reads `InstrumentationCallback` from `_KPROCESS` or `_EPROCESS`, whichever the build's symbols define.
- **Hardware breakpoints** (`--debug-registers`). It reads `KTHREAD.TrapFrame.Dr0`-`Dr7`, the same source as `windows.debugregisters`. The point here is correlation. A process with an armed breakpoint and an exception handler gets a `patchless-hook pattern` alert, which the core plugin can't produce because it doesn't look at handlers.

---

## 8. Building It

```text
windows-veh/
|-- plugins/windows/exceptionhooks.py     # the Volatility 3 plugin
|-- harness/                              # veh-testcases, Rust, no crate dependencies
|   `-- src/main.rs
`-- tests/
    |-- test_exceptionhooks.py            # 44 offline tests
    `-- fixtures/                         # harness output, x64 and x86
```

The plugin builds on Volatility's existing pieces: `pslist` and `threads` for the process and thread lists, `vadinfo` for VAD protections, `pdbutil` for symbols and `pe_symbols` to name handler addresses. The only extra dependency is `capstone`, and only for `--analyze`.

```powershell
vol -f lab.raw -p .\windows-veh\plugins windows.exceptionhooks --pid 10132 --analyze --debug-registers
```

The tests run without a memory image. They cover:

- decoding and layout against the harness output from live 64-bit and 32-bit runs
- list walking against a list rebuilt in fake memory
- the export-table parser against `pefile` on the real 64-bit ntdll and 32-bit kernelbase
- a patched dispatcher and a hijacked dispatcher pointer
- the peer comparison, including a process that shows up under two layer names
- the code analyzer

---

## 9. How I Tested It

I ran the harness in my FLARE-VM guest (Windows 11 25H2, `10.0.26200.8246`, 2 vCPUs, about 8 GB RAM) with six handler modes in one process:

```powershell
.\veh-testcases.exe image,vch,ctxwrite,ueh,private,stomp --wait
```

While it waited, I dumped the guest's memory with WinPmem from an elevated terminal. A VM snapshot (`.vmem`) or another acquisition tool such as DumpIt or Magnet RAM Capture works just as well. All the plugin needs is a full memory image taken while the handlers are registered. Then I pressed Enter in the harness window and analyzed the image with Volatility 3 2.28.2.

---

## 10. Results

![Volatility 3 exceptionhooks output for the harness process, listing five VEH entries, one VCH entry and the unhandled exception filter](/assets/img/veh-memory/plugin-output.webp)

*Figure 4: `windows.exceptionhooks` on the harness process (PID 10132). The stomped handler shows `DIFFERS (8 peers)`, the private one `UNBACKED handler`, `ctxwrite` its CONTEXT writes, and the last row is the unhandled exception filter.*

The `PROCESS` row reported `VEH=5 VCH=1`, `CrossProcessFlags=0xc` and `UEH set`, with no alerts. There were no `HOOK` or `DISPPTR` rows, which is the right answer for an untouched dispatcher. The entries appear in reverse order of registration, which is the order Windows calls them.

Every address the plugin decoded from the dump matched the one the harness printed live in Figure 2, seven out of seven:

| Row | Decoded from the dump | Printed by the harness |
|---|---|---|
| VEH 0 (`stomp`) | `0x7ffe5c26fbf0` | `0x7ffe5c26fbf0` |
| VEH 1 (`private`) | `0x1a7a0cd0000` | `0x1a7a0cd0000` |
| VEH 2 (`ctxwrite`) | `0x7ff68cd51270` | `0x7ff68cd51270` |
| VEH 3 (`image`) | `0x7ff68cd55e90` | `0x7ff68cd55e90` |
| VEH 4 (Rust std) | `0x7ff68cd5f310` | `0x7ff68cd5f310` |
| VCH 0 (`vch`) | `0x7ff68cd55e80` | `0x7ff68cd55e80` |
| UEH | `0x7ff68cd51260` | `0x7ff68cd51260` |

The UEH slot itself matched too. The plugin read it at `0x7ffe5eb71aa8`, which is the kernelbase base `0x7ffe5e7d0000` plus the RVA `0x3a1aa8` the harness found by searching for the encoded pointer.

I compared the plugin with the two core plugins most people would reach for:

| Handler | `exceptionhooks` | `malfind` | `ldrmodules` |
|---|---|---|---|
| `stomp` | `uxtheme.dll!DllMainCRTStartup`, `DIFFERS (8 peers)`, stomped? | Nothing | Indirect hint only |
| `private` | `UNBACKED handler` | Nothing | Not a module |
| `ctxwrite` | Writes `Dr7`, `Rax` and `Rip`, can return `CONTINUE_EXECUTION` | Nothing | Nothing |
| `image`, Rust std, `vch`, UEH | Listed in the correct memory, no findings | n/a | n/a |

### 10.1 Why `malfind` saw nothing

![malfind returning no results for the harness process](/assets/img/veh-memory/malfind.webp)

*Figure 5: `malfind` returns nothing for the same process.*

- **Private handler:** `malfind` decides what to examine from the protection recorded in the VAD. The harness allocated the page as `PAGE_READWRITE` and only later made it executable with `VirtualProtect`. The VAD still records `PAGE_READWRITE`, which is also what my Protection column showed, so `malfind` never looked at it.
- **Stomped handler:** it lives in image memory backed by a signed DLL on disk, which `malfind` doesn't examine.

### 10.2 What `ldrmodules` showed

![ldrmodules showing uxtheme.dll missing from the initialization order list](/assets/img/veh-memory/ldrmodules.webp)

*Figure 6: `uxtheme.dll` is the only DLL missing from the initialization-order list.*

`uxtheme.dll` was missing from the initialization-order list (`InInit=False`). That is a side effect of how the harness loaded it, with `DONT_RESOLVE_DLL_REFERENCES`, so its initialization routine never ran. Malware that loads the DLL normally before stomping it would look clean there. `veh-testcases.exe` also shows `InInit=False`, which is normal, because the main EXE is never in that list.

### 10.3 Only the comparison caught the stomp

The stomped handler sits in a real, file-backed DLL, so the backing check passes. Its bytes differ from the same DLL in 8 other processes. Without symbols or a disk image, that comparison was the only signal.

The harness EXE shows `no peers`, since no other process loads it. My first run said `matches 1 peers` there, which was a bug in my own plugin that I describe in Section 11.

### 10.4 The same test as a 32-bit process

GuLoader and many other loaders still run as 32-bit code, so I built the harness for `i686-pc-windows-msvc` and repeated the test with the same six modes.

![Volatility 3 exceptionhooks output for the 32-bit harness process, with every handler in the wow64 list](/assets/img/veh-memory/plugin-output-wow64.webp)

*Figure 7: `windows.exceptionhooks` on the 32-bit harness (PID 3212). Every handler is in the `wow64` list, and the stomped `uxtheme.dll` differs from the one other process that loads it.*

The native 64-bit list was empty, and the 64-bit PEB had `CrossProcessFlags=0x0`. All five VEH, the VCH and the filter were in the 32-bit ntdll's list, flagged in the 32-bit PEB (`0xc`). A plugin that reads only the native ntdll would call this process clean.

All seven decoded addresses matched the harness again. The 32-bit decode rotates by `cookie & 0x1F` instead of `cookie & 0x3F`, and the handler sits at offset `0x10` of the entry instead of `0x20`. The filter slot was at the 32-bit kernelbase base `0x76640000` plus `0x276828`, exactly where the harness found the encoded pointer. The plugin resolved both lists from `wntdll.pdb` and `wkernelbase.pdb` without any RVA options.

Two rows stood out:

- **`DISPPTR` on the native ntdll.** In a WoW64 process the pointer `KiUserExceptionDispatcher` calls first is set, to `wow64.dll!Wow64PrepareForException`. That is the expected value, so the row carries no alert. It was the first time the pointer check saw a set pointer in a real dump.
- **The stomp, on the second try.** Only one other process had the 32-bit `uxtheme.dll` loaded. My first run showed `mixed (1 same, 1 differ)` and no stomp finding, because the "peer" that agreed was the harness process itself. Section 11 explains the bug. With it fixed, the row shows `DIFFERS (1 peers)`.

`malfind` returned nothing again.

---

## 11. Bugs and False Positives

The first real dump found a bug in my own plugin. It reported "handler page is writable+executable" for every image-backed handler, including the Rust standard library's. Windows records image mappings in the VAD as `PAGE_EXECUTE_WRITECOPY`, whatever the real page protection is, so that check only means something for non-image memory. The plugin now skips it for image memory.

The second bug made a process its own peer. Volatility gives a process a new layer name every time a layer is built for it, and my plugin recognized the examined process by layer name. So the harness EXE "matched" its own copy in both dumps. In the 32-bit dump the stomped `uxtheme.dll` got `mixed (1 same, 1 differ)` instead of `DIFFERS`, and the stomp finding didn't fire. The 64-bit dump only caught the stomp because the comparison stops after eight peers, before it reached the process itself. The plugin now compares PIDs. It also raises the stomp finding on `mixed`, because the same stomp in several processes would make those peers agree. Figures 4 and 7 are from after both fixes.

VAD protection misled me in the other direction as well. It said `PAGE_READWRITE` for a page that was executing a handler. The plugin classifies handlers by what backs the memory, not by that column.

Running the plugin over every process in the image found three more problems, all about robustness. The first process, `wininit.exe`, lost its VEH list because the page naming ntdll's symbol file was paged out there, so the plugin now borrows the same ntdll from another process. Volatility's symbol lookup crashed on a C++ symbol name containing `!` and took the whole run with it, so names now fall back to module and offset, and a process that still fails shows up as an error row. One `svchost.exe` had its list heads paged out, which the plugin reported like a tampered list. It now says the lists are unknown.

### 11.1 What a normal system looks like

With those fixed, I ran the plugin over the whole 64-bit dump to see how much normal software shows up. 150 processes had at least one row:

- **148 had an unhandled exception filter.** 137 of them were the program's own C runtime filter. The rest belonged to Edge, VMware Tools, .NET, Defender, a service DLL and, in `lsass.exe`, ntdll's own filter.
- **16 had a VEH, besides the harness.** Defender (`MsMpEng.exe`, `NisSrv.exe` and `MpDefenderCoreService.exe`), the five Edge WebView2 processes, a few .NET and UWP apps, the QEMU guest agent through GLib, Windows Search and `CmWebAdmin.exe`. The acquisition tool even shows up in its own dump. go-winpmem registers a VEH and two VCH, because the Go runtime does that in every Go program, the same way Rust does.
- **2 32-bit processes had the dispatcher pointer set**, both to `wow64.dll`, as expected.

None of those handlers was unbacked, and none differed from its peers. The five WebView2 handlers matched each other.

The code analyzer was noisier. It reported `Rip` and `Rsp` writes in three VEH inside UWP framework DLLs (`OSClient.UWP.dll`, `OSClient.NET.dll` and `WinStore.App.dll`). That is most likely the runtime turning access violations into managed exceptions, the legitimate `Rip` rewrite I expected from JIT runtimes. My version of the paper's heuristic fired on the same three. A CONTEXT write on its own isn't enough. It matters when it comes with an unbacked or stomped handler.

This is one fresh VM, not a busy workstation, but the picture is clear. A row on its own means "this process can intercept exceptions", not "this process is malicious". The findings that matter are the rare ones.

---

## 12. What This Approach Misses

- **The dispatcher checks haven't seen a real hook.** Real dumps showed a clean dispatcher, a NULL pointer in a 64-bit process and the normal `wow64.dll` pointer in a 32-bit one. A patched dispatcher and a hijacked pointer are covered by unit tests only.
- **A dump is one moment.** A paged-out list entry ends that walk, and a handler registered briefly and removed before acquisition is gone.
- **The comparison needs clean peers.** A DLL only one process has loaded has nothing to compare against, and if every process that loads it is stomped the same way, they all agree.
- **The code analyzer is simple.** It doesn't follow calls or merge branches, so helper functions and heavy junk code can hide CONTEXT writes from it.
- **Not covered:** structured exception handling and unwind-table abuse. Those need walkers of their own.

---

## 13. What the Test Showed

The harness registered five VEH, one VCH and an unhandled exception filter. The plugin recovered all seven from a memory dump, decoded every address exactly with the cookie from `_EPROCESS`, and put each one in the right kind of memory. It flagged the stomped and unbacked handlers. `malfind`, the plugin I would normally reach for, found nothing in the same process. The 32-bit run gave the same result from the 32-bit ntdll's list, which the native list doesn't show at all. Across the other 149 processes in the dump, the plugin flagged no unbacked or stomped handler, only three CONTEXT writes in UWP runtime handlers.

Three lessons were about the tools themselves. Matching CONTEXT writes by exact displacement breaks on ordinary compiler output. VAD protection can't be trusted for either images or private memory. My own comparison counted the process as its own peer.

Still on my test list:

- a real patched dispatcher, not just the unit-test one
- public patchless AMSI and MutationGate proof-of-concepts
- GuLoader samples
- a baseline from a busy workstation, not just a fresh VM

I may also update the plugin, and this post, to cover structured exception handling: SEH chains in 32-bit processes, and unwind data and function table callbacks in 64-bit ones. They are the other places where code can get control when an exception happens.

---

## Source Material

- [windows-veh source code](https://github.com/3krup/windows-veh)
- [Defeating EDR Evading Malware with Memory Forensics (DEF CON 32 whitepaper)](https://www.volexity.com/wp-content/uploads/2024/08/Defcon24_EDR_Evasion_Detection_White-Paper_Andrew-Case.pdf)
- [Dumping the VEH in Windows 10](https://dimitrifourny.github.io/2020/06/11/dumping-veh-win10.html)
- [Detecting anomalous Vectored Exception Handlers on Windows](https://research.nccgroup.com/2022/03/01/detecting-anomalous-vectored-exception-handlers-on-windows/)
- [Volatility 3](https://github.com/volatilityfoundation/volatility3)
