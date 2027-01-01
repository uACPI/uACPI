# uACPI

A portable and easy-to-integrate implementation of the Advanced Configuration and Power Interface (ACPI).

[![CI](https://github.com/UltraOS/uACPI/actions/workflows/main.yml/badge.svg)](https://github.com/UltraOS/uACPI/actions/workflows/main.yml)

## Features

- A fast and well-tested AML interpreter optimized to use very little stack space
- NT-compatible on a fundamental level (see [examples](#more-detailed-overview))
- Very easy to integrate (ships with own overridable standard library implementation)
- Highly flexible and configurable (optional sized frees, reduced-hw-only mode, etc.)
- A fairly advanced event subsystem (GPE/fixed, wake, implicit notify, AML handlers)
- Table management API (search, dynamic installation/loading, overrides, etc.)
- Operation region subsystem (user handlers, support for BufferAcc opregions, builtins for common types)
- Sleep state management (transition to any S state, wake vector programming)
- PCI routing table retrieval & interrupt model API
- Device search API
- Resource subsystem supporting every resource defined by ACPI 6.6
- Interface & feature management exposed via _OSI
- Client-defined Notify() handlers
- Firmware global lock management (_GL, locked fields, public API)
- GAS read/write API
- Fully thread safe
- Supports both 32-bit and 64-bit platforms
- A special barebones mode with only table API (see [config.h](include/uacpi/platform/config.h#L127))

## Why would I use this over ACPICA?

### 1. Performance

uACPI loads the ACPI tables of a typical real machine **3.8x** faster than ACPICA,
and up to **12x** faster if there's a lot of AML. It also makes **3x** fewer
allocations while doing so.

| Real firmware, 618 machines | Typical machine (median) | All machines combined |
|---|---|---|
| Loading all tables | **3.8x** faster | **6.0x** faster |
| Loading all tables & initializing the namespace | **3.0x** faster | **4.7x** faster |
| Evaluating `_STA`, `_HID`, `_CRS`, `_PRT` etc. of every device | **3.1x** faster | **5.0x** faster |
| Allocations made while loading all tables | **3.0x** fewer | **3.1x** fewer |

The more objects the firmware defines, the bigger the difference:

| Objects in the namespace | ACPICA | uACPI | |
|---|---|---|---|
| 342 - 2290 | 1.09 ms | 0.39 ms | 2.8x |
| 2307 - 3097 | 2.29 ms | 0.69 ms | 3.3x |
| 3113 - 5492 | 6.48 ms | 1.17 ms | 5.5x |
| 5520 - 32638 | 16.73 ms | 2.19 ms | 7.6x |

<details><summary>Synthetic AML tests</summary>

| Test | ACPICA | uACPI | Speedup | Allocations |
|---|---|---|---|---|
| Name lookups in a large scope | 384 ms | 77 ms | 4.96x | 76x fewer |
| Sorting a package | 61 ms | 25 ms | 2.42x | 30x fewer |
| Recursive method calls | 153 ms | 92 ms | 1.66x | 39x fewer |
| Patching a resource template | 166 ms | 116 ms | 1.43x | 10x fewer |
| String manipulation | 177 ms | 140 ms | 1.26x | 7x fewer |
| Building & passing packages | 294 ms | 244 ms | 1.20x | 4x fewer |
| Sieve of Eratosthenes in a buffer | 197 ms | 167 ms | 1.18x | 41x fewer |
| Mutexes & serialized methods | 222 ms | 198 ms | 1.12x | 11x fewer |
| Integer additions | 876 ms | 834 ms | 1.05x | 33x fewer |
| SystemMemory field accesses | 318 ms | 358 ms | 0.89x | 24x fewer |

</details>

<details><summary>How this was measured</summary>

- Both libraries were linked against the same host code: `malloc`, inlined atomic semaphores, the same clock and the same fake hardware
- ACPICA was built without any of its debug options, and with an object cache provided by the host like it is on Linux, as that's faster than its own one
- Compile options for both: `-O3 -flto -march=native`, GCC 15.2
- CPU: AMD Ryzen 9 9950X3D (in a KVM guest)
- ACPICA version: 20260930
- The numbers are the CPU time of the fastest out of 5 runs
- Firmware comes from [ACPIDumps](https://github.com/UltraOS/ACPIDumps). Out of 692 machines, 7 were left out because they have AML loops that run into the timeout, and 67 because the two libraries didn't end up with the same number of objects or successful evaluations

</details>

Real hardware tests of the same operating system using uACPI vs ACPICA show
at least a **1.75-2x speedup** while measuring the time it takes to load the initial
AML namespace. These were measured with an older version of uACPI.

<details><summary>More details</summary>

OS: [proxima](https://github.com/proxima-os)

Compile options: `-O3 -flto`

### Test Subject 1

Specs: Gigabyte B550M S2H, AMD Ryzen 5800X, 64GB RAM  
Firmware: F19d (10097 AML opcodes)

Results:
- ACPICA: 3,936,953 ns
- uACPI: 1,902,077 ns

**Raw difference: 2.0698x**

### Test Subject 2

Specs: Toshiba Portege R30-A, Intel Core i5-4200M, 4GB RAM   
Firmware: 4.40 (4962 AML opcodes)

Results:
- ACPICA: 10,899,233 ns
- uACPI: 6,227,036 ns

**Raw difference: 1.7503x**

</details>

### 2. NT-compatible from the ground up
                              
Over the decades of development, ACPICA has accumulated a lot of workarounds for
AML expecting NT-specific behaviors, and is still missing compatibility in a lot
of critical aspects.

uACPI, on the other hand, is built to be natively NT-compatible without extra
workarounds.

Some specific highlights include:
- Reference objects, especially multi-level reference chains
- Implicit cast semantics
- Object mutability
- Named object resolution, especially for named objects inside packages
                             
### 3. Fundamental safety
             
uACPI is built to always assume the worst about the AML byte code it's executing,
and as such, has a more sophisticated object lifetime tracking system, as well
as carefully designed handling for various edge-cases, including race conditions.

Some of the standard uACPI test cases crash both ACPICA, and the NT AML 
interpreters.

While a permanent fuzzing solution for uACPI is currently WIP, it has already
been fuzzed quite extensively and all known issues have been fixed.

### 4. No recursion

Running at kernel level has a lot of very strict limitations, one of which is a
tiny stack size, which can sometimes be only a few pages in length.

Of course, both ACPICA and uACPI have non-recursive AML interpreters, but there
are still edge cases that cause potentially unbounded recursion.

One such example are the dynamic table load operators from AML
(`Load`/`LoadTable`): these cause a linear growth in stack usage per call in
ACPICA, whereas in uACPI these  are treated as special method calls,
and as such, don't increase stack usage whatsoever.

### More detailed overview
Expressions within package:
```asl
Method (TEST) {
    Local0 = 10
    Local1 = Package { Local0 * 5 }
    Return (DerefOf(Local1[0]))
}

// ACPICA: AE_SUPPORT, Expressions within package elements are not supported
// Windows, uACPI: Local0 = 50
Local0 = TEST()
```

Packages outside of a control method:
```asl
// ACPICA: internal error
// Windows, uACPI: ok
Local0 = Package { 1 }
```

Reference rebind semantics:
```asl
Local0 = 123
Local1 = RefOf(Local0)

// ACPICA: Local1 = 321, Local0 = 123
// Windows, uACPI: Local1 = reference->Local0, Local0 = 321
Local1 = 321
```

Increment/Decrement:
```asl
Local0 = 123
Local1 = RefOf(Local0)

// ACPICA: error
// Windows, uACPI: Local0 = 124
Local1++
```

Multilevel references:
```asl
Local0 = 123
Local1 = RefOf(Local0)
Local2 = RefOf(Local1)

// ACPICA: Local3 = reference->Local0
// Windows, uACPI: Local3 = 123
Local3 = DerefOf(Local2)
```

Implict-cast semantics:
```asl
Name (TEST, "BAR")

// ACPICA: TEST = "00000000004F4F46"
// Windows, uACPI: TEST = "FOO"
TEST = 0x4F4F46
```
                                
Buffer size mutability:
```asl
Name (TEST, "XXXX")
Name (VAL, "")

// ACPICA: TEST = "LONGSTRING"
// Windows, UACPI: TEST = "LONG"
TEST = "LONGSTRING"

// ACPICA: VAL = "FOO"
// Windows, UACPI: VAL = ""
VAL = "FOO"
```

Returning a reference to a local object:
```asl
Method (TEST) {
    Local0 = 123

    // Use-after-free in ACPICA, perfectly fine in uACPI
    Return (RefOf(Local0))
}

Method (FOO) {
    Name (TEST, 123)

    // Use-after-free in ACPICA, object lifetime prolonged in uACPI (node is still removed from the namespace)
    Return (RefOf(TEST))
}
```

CopyObject into self:
```asl
Method (TEST) {
    CopyObject(123, TEST)
    Return (1)
}

// Segfault in ACPICA, prints 1 in uACPI  
Debug = TEST()

// Unreachable in ACPICA, prints 123 in uACPI
Debug = TEST
```

There's even more examples, but this should be enough to demonstrate the fundamental differences in designs.

## Integrating into a kernel

### 1. Add uACPI sources & include directories into your project

#### If you're using CMake
Simply add the following lines to your cmake:
```cmake
include(uacpi/uacpi.cmake)

target_sources(
    my-kernel
    PRIVATE
    ${UACPI_SOURCES}
)

target_include_directories(
    my-kernel
    PRIVATE
    ${UACPI_INCLUDES}
)
```

#### If you're using Meson
Add the following lines to your meson.build:
```meson
uacpi = subproject('uacpi')

uacpi_sources = uacpi.get_variable('sources')
my_kernel_sources += uacpi_sources

uacpi_includes = uacpi.get_variable('includes')
my_kernel_includes += uacpi_includes
```

#### Any other build system
- Add all .c files from [source](source) into your target sources
- Add [include](include) into your target include directories

### 2. Implement/override platform-specific headers

uACPI defines all platform/architecture-specific functionality in a few headers inside [include/uacpi/platform](include/uacpi/platform)

All of the headers can be "implemented" by your project in a few ways:
- Implement the expected helpers exposed by the headers
- Replace the expected helpers by your own and override uACPI to use them by defining the respective `UACPI_OVERRIDE_X` variable.
In this case, the header becomes a proxy that includes a corresponding `uacpi_x.h` header exported by your project.

Currently used platform-specific headers are:
- [arch_helpers.h](include/uacpi/platform/arch_helpers.h) - defines architecture/cpu-specific helpers & thread-id-related interfaces
- [compiler.h](include/uacpi/platform/compiler.h) - defines compiler-specific helpers like attributes and intrinsics.
This already works for MSVC, clang & GCC so you most likely won't have to override it.
- [atomic.h](include/uacpi/platform/atomic.h) - defines compiler-specific helpers for dealing with atomic operations.
  Same as the header above, this should work out of the box for MSVC, clang & GCC.
- [libc.h](include/uacpi/platform/libc.h) - an empty header by default, but may be overriden by your project
if it implements any of the libc functions used by uACPI (by default uACPI uses its
own implementations to be platform-independent and to make porting easier). The
internal implementation is just the bare minimum and not optimized in any way.
- [types.h](include/uacpi/platform/types.h) - typedefs a bunch of uacpi-specific types using the `stdint.h` header. You don't have to override this
unless you don't provide `stdint.h`.
- [config.h](include/uacpi/platform/config.h) - various compile-time options and settings, preconfigured to reasonable defaults.

### 3. Implement kernel API

uACPI relies on kernel-specific API to do things like mapping/unmapping memory, writing/reading to/from IO, PCI config space, and many more things.

This API is declared in [kernel_api.h](include/uacpi/kernel_api.h) and is implemented by your kernel.

### 4. Initialize uACPI

That's it, uACPI is now integrated into your project.

You should proceed to initialization.  
Refer to the [uACPI page](https://wiki.osdev.org/uACPI) on osdev wiki to see a
snippet for basic initialization, as well as some code examples of how you may 
want to use certain APIs.

All of the headers and APIs defined in [uacpi](include/uacpi/) are public and may be utilized by your project.  
Anything inside [uacpi/internal](include/uacpi/internal) is considered private/undocumented and unstable API.

## Developing and contributing

Most development work is fully doable in userland using the test runner.

### Setting up an IDE:

Simply open [tests/runner/CMakeLists.txt](tests/runner/CMakeLists.txt) in your favorite IDE.

For Visual Studio:
```
cd tests\runner && mkdir build && cd build && cmake ..
```

Then just simply open the .sln file generated by cmake.

### Running the test suite:
```
./tests/run_tests.py
```

If you want to contribute:
- Commits are expected to be atomic (changing one specific thing, or introducing one feature) with detailed description (if one is warranted for), an S-o-b line is welcome
- Code style is 4-space tabs, 80 cols, the rest can be seen by just looking at the current code

**All contributions are very welcome!**

## Notable projects using uACPI & performance leaderboards

|  Project | Description | (qemu w/ Q35 + KVM) ops/s  | CPU |
|---  |--- |--- |--- |
| [proxima](https://github.com/proxima-os/) | Unix-like microkernel-based operating system with uACPI running in userspace | 10,454,158 | AMD Ryzen 9 9950X3D |
| [ilobilix](https://github.com/ilobilo/ilobilix) | Yet another monolithic Linux clone wannabe. Currently under a rewrite | 8,703,286 | AMD Ryzen 9 9950X3D |
| [Crescent2](https://github.com/Qwinci/crescent2) | An NT driver compatible kernel and userspace | 6,818,418 | Intel Core i5-13600K |
| [davix](https://github.com/dbstream/davix) | Yet another unix-like by some bored nerd | 6,364,623 | Intel Core i7-13700K |
| [Ironclad](https://ironclad-os.org) | Formally verified, hard real-time capable kernel written in SPARK and Ada | 6,196,937 | Intel Core i9-13900KS |
| [Managarm](https://github.com/managarm/managarm)  | Pragmatic microkernel-based OS with fully asynchronous I/O | 5,618,646 | Intel Core i7-14700K |
| [ChronOS](https://github.com/BUGO07/chronos) | Another basic hobby os held together by duct tape, made in rust | 5,416,703 | Intel Core Ultra 7 265KF |
| [pmOS](https://gitlab.com/mishakov/pmos) | Microkernel-based operating system written from scratch with uACPI running in userspace | 5,354,445 | AMD Ryzen 9 5900X |
| [menix](https://github.com/menix-os/menix) | A minimal and expandable Unix-like operating system | 5,239,043 | Intel Core Ultra 7 265KF |
| [Orange](https://github.com/cpplover0/orange) | Unix-like x86_64 OS with some microkernel features | 4,204,053 | AMD Ryzen 5 3600 |
| [Astral](https://github.com/mathewnd/astral) | Operating system written in C which aims be POSIX-compliant | 4,189,189 | Intel Core i5-13600K |
| [Keyronex](https://github.com/Keyronex/Keyronex) | Layered kernel with fundamentally asynchronous I/O and working set model-based memory management | 4,013,691 | AMD Ryzen 5800X |
| [OBOS](https://github.com/OBOS-dev/obos) | Hybrid kernel with module loading | 4,003,820 | Intel Core Ultra 7 265F |
| [bentobox](https://github.com/9xbt/bentobox) | 64-bit SMP-enabled operating system targeting x86_64 and aarch64 | 3,709,263 | AMD Ryzen 7 5800X |
| [NyauxKC](https://github.com/rayanmargham/NyauxKC) | Monolithic UNIX-like multi-architecture kernel | 1,966,580 | Intel Core i7-13700K |
| [imaginarium](https://codeberg.org/Khitiara/imaginarium) | 64-bit os in zig supporting aarch64 and x86_64 | 1,908,315 | AMD Ryzen 7 3700X |
| [ElysiumOS](https://github.com/imwux/elysium-os) | Hybrid Unix-like kernel | 1,737,654 | AMD Ryzen 7 5800X3D |
| [BadgerOS](https://github.com/badgeteam/BadgerOS) | A monolithic lightweight UNIX clone | 1,018,518 | AMD Ryzen 5 3600 |
| [Retro Rocket](https://github.com/brainboxdotcc/retro-rocket) | A BASIC _powered_ 64-bit SMP multitasking OS | 441,329 | Intel Xeon E5-2680 |
| [Hyra](https://github.com/sigsegv7/Hyra) | Monolithic UNIX-like OS by [OSMORA.ORG](https://osmora.org) | 199,873 | Intel Core i3-3220 |

## License

<a href="https://opensource.org/licenses/MIT">
  <img align="right" height="96" alt="MIT License" src="https://branding.cute.engineering/licenses/mit.svg" />
</a>

uACPI is licensed under the **MIT License**.  
The full license text is provided in the [LICENSE](LICENSE) file inside the root directory.
