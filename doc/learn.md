# Discoveries and Technical Findings

This document summarizes key technical findings discovered during the implementation of class extraction features in r2flutter.

## `-H` Text Output Is Markdown-Friendly

**Finding**: Human-readable `-H` output is intended to be pasted into markdown notes, so section titles should use ATX headings: `#` for the top-level title and `##` for subsections. Avoid setext underline separators such as `===` and `---`; they are less consistent with the rest of the CLI output and harder to regression-test cleanly.

## macOS `dart compile exe` Uses An `LC_NOTE` Inner Mach-O

**Finding**: Standalone macOS binaries produced by `dart compile exe` are a two-level container: the outer executable is the statically linked Dart VM, and the actual AOT app is an ARM64 Mach-O dylib stored as opaque bytes in an `LC_NOTE` named `__dart_app_snap`.

The note gives a raw file offset and size. The inner Mach-O then exposes the usual four Dart snapshot symbols:

- `_kDartVmSnapshotInstructions`
- `_kDartVmSnapshotData`
- `_kDartIsolateSnapshotInstructions`
- `_kDartIsolateSnapshotData`

Static tools that only map `LC_SEGMENT_64` commands will analyze the Dart VM shell and miss the app code entirely. `r2flutter` should therefore treat `__dart_app_snap` as a first-class snapshot container: detect the note in the outer Mach-O, extract or virtually map the inner Mach-O, and run the existing snapshot discovery on that inner image.

**Implementation implications**:

- add a Mach-O `LC_NOTE` scanner for `__dart_app_snap`
- expose a CLI/action that identifies standalone Dart executables and reports the embedded payload offset/size
- support transparent analysis of the inner Mach-O instead of requiring users to manually carve it out
- keep address reporting explicit: recovered app functions are relative to the inner Mach-O / isolate instructions, while outer-process runtime addresses need an extra mapping step
- add a regression fixture for an outer `dart compile exe` binary, not only the existing `test/bins/macos/hello/hello.aot` inner Mach-O

**Platform note**: The analyzed Dart `3.11.4_macos_arm64` standalone sample uses `no-compressed-pointers`, unlike Android Flutter AOT builds. The snapshot feature string should drive pointer-width decisions instead of assuming all modern non-iOS targets use compressed pointers.

## macOS Standalone Dart Has Useful Hunting Signals

**Finding**: The most reliable static indicator for standalone macOS Dart AOT executables is the `LC_NOTE` owner string `__dart_app_snap`. Secondary indicators are the Dart VM strings/symbols such as `kDartVmSnapshotData`, `kDartIsolateSnapshotData`, `Dart VM`, and `DART_VM_OPTIONS`.

Flutter macOS apps differ structurally: their Dart app snapshot lives in `App.framework`, and the outer app usually depends on `FlutterMacOS.framework`. A standalone `dart compile exe` binary has no Flutter framework dependency.

**Implementation implications**:

- `-H` JSON should include container metadata such as `container:"macho-lc-note"`, `note_owner:"__dart_app_snap"`, `payload_offset`, and `payload_size` when present
- a future `--triage` mode can report `standalone-dart-macos` vs `flutter-macos-app` based on `LC_NOTE`, snapshot symbols, and Flutter framework imports
- string triage should prioritize the inner Mach-O object pool; this is where hardcoded URLs, paths, and keys appear even when the outer VM binary looks uninteresting

## `LC_NOTE` Reflective Loading Affects Dynamic Assumptions

**Finding**: The macOS standalone Dart runtime loads the inner Mach-O manually from `LC_NOTE`, maps executable memory with `MAP_JIT`, and does not register the payload through dyld. As a result, the app code may not appear in normal module lists or dependency views.

**Implication**: `r2flutter` should not rely on dynamic module enumeration or loader-provided module boundaries for this format. The static file offset in `LC_NOTE` is the stable source of truth, and any Frida/r2 script output should document that hooks need to account for anonymous runtime mappings.

## Field Flags Can Reuse Raw `kind_bits`

**Finding**: `DartFieldInfo.flags` does not need a second packed enum layout.

The Dart VM already stores the field properties we care about in `Field.kind_bits_`, and the current snapshot layout in `third_party/sdk/runtime/vm/object.h` places them at:

- `const`: bit 0
- `static`: bit 1
- `final`: bit 2
- `late`: bit 6

Because r2flutter only tests those bits as booleans later, `fi->flags` can keep the raw `kind_bits` value directly as long as `DART_FIELD_*` mirrors the VM bit positions.

## Compressed Pointers Store Low 32 Bits Of The Tagged Pointer

**Finding**: The current Dart VM sources in `third_party/sdk` do not implement compressed pointers as `heap_base + (ref << alignment_shift)`.

The real model in this checkout is:

- store the low 32 bits of the already-tagged pointer
- reconstruct with `heap_base + stored32`
- keep Smis compressed to the same 32-bit slot width

This also means `PP` is not the heap-base register. `PP` is the object-pool register. On ARM64 the heap upper bits come from `HEAP_BITS`, and on x64 compressed loads add `Thread::heap_base_offset()`.

## Compressed-Pointer AOT Strings Are Packed Cluster Payloads, Not ROData C Strings

**Finding**: In code snapshots without compressed pointers, canonical strings can be emitted as direct ROData heap objects, which is why local iOS and `android/first` samples contain NUL-padded names such as `_Uint16List`.

With compressed pointers enabled, the serializer skips that direct ROData path and writes strings through `StringSerializationCluster` instead:

- alloc phase writes encoded length/type
- fill phase writes encoded length/type again
- then raw one-byte or UTF-16 payload bytes

This is why compressed-pointer Android samples such as `android/mafia` contain byte runs like:

```text
Handle 82 1a 82 34 MonomorphicSmiableCall ...
```

The printable text is still plain, but it is separated by cluster metadata bytes instead of `0x00`.

**Implication**: fuzzy `-zz` can recover some of these with non-NUL-delimited text scanning, but complete support should come from snapshot-aware string-cluster decoding rather than classic C-string assumptions.

## Snapshot `WriteUnsigned` Is Not Standard ULEB128

**Finding**: Dart clustered snapshots do not use plain ULEB128 for `WriteUnsigned` / `ReadUnsigned`.

The terminating byte is written as `value + 0x80`, so:

- `6` is encoded as `0x86`
- `12` is encoded as `0x8c`
- multi-byte values use low 7-bit chunks followed by a final byte with bit 7 set

This explains packed runs such as:

```text
9e "<optimized out>" 8c "Handle" ac "MonomorphicSmiableCall"
```

where `0x9e` is length `30` (`15 << 1`) and `0x8c` is length `12` (`6 << 1`) for one-byte strings.

**Implication**: snapshot-aware string recovery must use Dart's own unsigned decoding, not a generic LEB128 reader, otherwise string lengths and cluster metadata drift immediately.

## Reliable Compressed-String Recovery Comes From Packed Record Runs

**Finding**: A full cluster deserializer is not required just to recover meaningful strings from compressed-pointer snapshots.

In practice, scanning the snapshot cluster region for **runs** of valid Dart string records works well:

- decode a Dart `ReadUnsigned`
- interpret `encoded >> 1` as length and `encoded & 1` as one-byte vs two-byte
- require a sequence of several valid records, tolerating a few short non-text records between them
- emit payload addresses, not prefix-byte addresses, so results dedupe cleanly with classic section scans

This recovers structured packed strings from `android/mafia` while avoiding the need to fully model every non-string cluster.

## InstructionsTable Data Lives Inside A String Object In The RO Image

**Finding**: Modern AOT snapshots do not place `InstructionsTable::Data` directly at the `it_data_off` address inside the clustered blob.

For current Android samples, the read-only image after the clustered snapshot starts with an `Image` header (`0x40` bytes), and the instruction-table bytes are wrapped in a large `OneByteString` object. The usable table header starts at that string payload:

- object start: aligned `it_data` string in the RO image
- payload start: `object + 0x10` on current 64-bit `HASH_IN_OBJECT_HEADER` builds
- payload header: `canonical_stack_map_entries_offset`, `length`, `first_entry_with_code`, `padding`

**Implication**: probing `it_data_off` as if it were already the `InstructionsTable::Data` header can collapse the table to a bogus 3-entry decode. A robust parser should scan the RO image strings for a payload whose header and entry array look like a real instruction table.

## Sample `it_len` Does Not Equal The Real Code-Entry Count

**Finding**: On the `poc/app/libapp.so` Dart `3.8.1` sample, the clustered header reports `it_len=2953`, but the real RO-image `InstructionsTable::Data` payload found in the wrapped `OneByteString` has `length=26413`.

The recovered string object starts at `0x2e2fc0`, and its payload decodes the expected early entries:

- index `0` -> `0x396900`
- index `1` -> `0x3969c0`
- index `42` -> `0x3980fc`
- index `43` -> `0x398174`

Those addresses match the reference outputs from blutter and unflutter for `DateTime.compareTo`, its dynamic variant, `_runMain`, and the `_runMain` anonymous closure.

**Implication**: `cluster.it_len` is not a reliable upper bound for `-f` on this sample. Function dumping should trust the decoded RO-image table length and should not cap itself to the smaller clustered-header value.

## `-n` Must Stay Opt-In

**Finding**: The name-pool fallback is useful for exploratory reversing, but it is too weak to enable by default because it can silently mislabel functions.

Current behavior:

- `collect_data_names ()` scans the data image for `package:` and `dart:` strings and stores them in discovery order
- `resolve_it_entry_name ()` only consults that pool after exact symbol, entrypoint, and stack-map-based naming fails
- when enabled, unresolved code entries consume names sequentially via `name_pool_idx++`

Why this is risky:

- there is no proof that pool index `N` belongs to instruction-table entry `N`
- one early mismatch shifts all later fallback names
- the resulting names look plausible enough to be mistaken for confirmed metadata

Use `-n` for manual triage only. The default synthetic `method.fn_*` names are intentionally less informative, but more honest.

## Code-Slot Owner CID Must Gate The Name-Pool Fallback

**Finding**: The InstructionsTable lists one slot per AOT Code object, and a large fraction of those slots are not user methods but allocate stubs (`Code.owner` is a `Class`), type-test stubs (`Code.owner` is an `AbstractType`), or VM stubs (`Code.owner` is null). On the `poc/app` Dart 3.8.1 sample roughly 2,700 slots out of 26,413 are allocate stubs.

Prior behavior treated every un-named slot identically and consumed the next `name_pool` string, so each stub silently shifted every following name by one. Cross-checking against blutter's `addNames.py` showed about 54% of addresses had the wrong name for this reason alone.

Fix: the Code-cluster reader now records the cluster cid of each slot's owner ref in `code_owner_cid_by_index[]` and exposes it on `DartCtx.owner_kind_by_code_index[]`. During naming:

- owner cid equal to `Class` cid -> synthesize `stub.Allocate<ClassName>Stub`
- owner cid equal to `Function` cid -> existing class+method naming path
- owner ref of zero -> VM stub (no cluster provides a name on this pass)
- any other non-zero cid -> best-effort `stub.TypeTest_<name>`

`resolve_it_entry_name ()` then only advances `name_pool_idx` when the slot is `DART_OWNER_FUNCTION` or `DART_OWNER_UNKNOWN`. Stub slots emit stable synthetic names like `stub.vm_<index>` instead of stealing a pool entry.

**Implication**: names stay aligned across the full IT even when `-n` is enabled, and diffing the output against blutter's `ida_script/addNames.py` becomes meaningful again. Out-of-snapshot VM stubs (addresses before `iso_instr`) are still unnamed on this branch; matching them requires a separate per-version `OBJECT_STORE_STUB_CODE_LIST` / `VM_STUB_CODE_LIST` table and is intentionally left for a follow-up.

**Test invariant**: regression tests for this gate must run with `-n`. The default path intentionally leaves the name pool disabled, so tests without that flag do not exercise the bug where allocate and type-test stubs consumed pool entries.

## `dyn:` Trampolines Need A Better Signal Than Code Payload Info

**Finding**: The proposed unchecked-entry-offset fold is not proven by the mafia fixture.

On `test/bins/android/mafia`, the modern Code cluster payload for the early entries called out in `doc/functips.md` is only `0` or `1`, which decodes to `unchecked_offset = payload_info >> 1 == 0`. That does not explain `0x5b6b64` or `0x5b6c34`, even though both still look like dynamic-entry trampolines in the function listing.

**Implication**: do not suppress `dyn:` rows by name or adjacency alone. Keep `-i` raw, keep the visible `dyn:` entries in `-f` until a real Code-object relationship is recovered, and test the current behavior so future changes can prove they are improving it rather than hiding it.

## Parser Cleanup Should Delete Before It Wraps

Prefer direct `DartSnapshotHeader` use over wrappers that split the same fields into out-parameters. For duplicated formatters, reuse the existing formatter when output text is identical instead of adding another mode-specific helper.

## Enum Recovery In `-T` Is Heuristic But Useful

**Finding**: Production AOT samples still do not expose enough `Class` metadata to recover enum declarations directly, but enum names and variants often survive as qualified strings such as `AppLifecycleState.resumed` plus a matching `AppLifecycleState.` marker.

`-T` now supplements the existing type-name scanner with a conservative enum inference pass over extracted strings:

- require a trailing `EnumName.` marker
- require at least two lowercase `EnumName.value` strings
- score candidates so enum-shaped type names like `...State`, `...Action`, `...Mode`, `...Direction`, `...Alignment`, and `...Affinity` are preferred
- reject obvious factory-style false positives such as `Future.value`, `List.from`, and similar constructor-heavy APIs

This recovers real enums in the shipped fixtures on both platforms, for example `AppLifecycleState` on iOS and Android, and `TextInputAction` on the Android `mafia` sample.

## Dump Header JSON Superset

**Finding**: `-j -H` emits the same snapshot/cluster fields as the old dump-snapshot JSON, plus layout metadata (version, tag style, CID table).

## Dart Entrypoint Is The First Code IT Entry, Not The Snapshot Symbol

**Finding**: The loader symbol `_kDartVmSnapshotInstructions` points at the Dart VM instruction image header/data. It is useful as a blob boundary, but it is not a normal executable entrypoint for the app.

On `/tmp/libapp.so`, the isolate InstructionTable decodes to `length=32855` with `first_entry_with_code=24809`. Entries before that are VM stubs; the first real code entry is:

```text
24809 0xbf150c code method.fn_0
```

`-E` now reports that first code entry and ignores `-l`, because a user-supplied or default limit can stop before the first code entry on stub-heavy snapshots. `-rE` emits a small r2 script:

- `f dart.entrypoint = ...`
- `Cd 4 <count> @ dart.vm_instr`
- `Cd 4 <count> @ dart.iso_instr`

The instruction-image sizes come from the Dart instruction image header (`uint64 size`, `uint64 header_size`) rather than the clustered snapshot header magic used by data snapshots.

This makes the legacy dump-snapshot flag redundant and keeps scripts relying on `cluster` and snapshot addresses intact.

## Direct-Ref Annotation Prefixes Are Better As Data Than Control Flow

**Finding**: `flutter_process_direct_ref ()` only dispatches across a fixed set of flag-name prefixes, so an open-coded chain of `flutter_annotate_flag_ref ()` calls adds noise without adding logic.

Keeping the prefixes in a tiny local table makes the supported mappings explicit:

- `dart.class.` -> `class ref`
- `dart.type.` -> `type ref`
- `dart.field.` -> `field ref`
- `dart.str.` and `str.` -> `string`

**Implication**: refactors to add or reorder supported direct-reference prefixes now touch one data block and one loop instead of duplicating another boolean clause.

## InstructionTable Dumping Is A Real Output Mode Now

**Finding**: `-i` should be treated like the other dump commands, not as a stderr-only debug side effect.

The command now:

- writes to stdout
- honors `-j` for JSON
- honors `-r` for radare2 flags
- honors `-l` for manageable output on large apps

The parser also needs a wider scan than the raw `it_off` hint on some iOS samples, because the offset can land inside the table payload rather than exactly on the `InstructionsTable::Data` header.

## String Dump Flag Matches `rabin2 -z`

**Finding**: The standalone CLI and radare2 plugin use `-z` for reliable
ObjectPool-backed string dumping, matching the familiar `rabin2 -z` shape while
keeping provenance stricter. Use `-j` with `-z` when JSON output is needed.
Use `-zz` when broad fuzzy/carved string triage is desired. Add `-x` to string
actions (`-xz`, `-xzz`) to include reverse reference metadata; without `-x`,
the text output stays focused on strings. `-q -z` prints only string values.

This leaves `-t` for r2 comment/script-style string output and keeps public examples/tests on the same strings flag users already know from rabin2.

## Standalone CLI Uses Short Flags Only

The standalone `bin/r2flutter` parser now uses `r_getopt`, so every option is a single-character flag. Keep CLI tests and examples on these action flags: `-A` analyze/apply, `-c` classes, `-f` functions, `-H` header, `-i` instruction table, `-R` r2 script, `-T` types, `-x` xrefs, and `-z` reliable strings. Shared modifiers are `-j`, `-q`, `-r`, `-n`, and `-v`; argument options are `-l` and `-m`. Use `-zz` for fuzzy/carved strings. Use `-m` for the Flutter obfuscation map because `-o` reads as output in common CLI conventions.

Bare `r2flutter` must be help-only in both the standalone CLI and core plugin. The analysis ladder is explicit under repeated `A` in both entrypoints: `-A` applies recovered method flags/comments, `-AA` enables the field-extraction analysis layer, and `-AAA` runs the Dart-aware code refs/comments pass.

`-q` is an output modifier, not an action. It keeps the selected action intact while compacting text/r2 dumps by dropping explanatory comments and nested detail where the dump has a shorter useful form.

## r2r Coverage Needs Short Cross-Platform Windows

**Finding**: The `test/db/cmd` suite is more maintainable when every dump mode is exercised on both Android and iOS using short deterministic windows instead of full dumps.

The current matrix covers `-H`, `-f`, `-i`, `-z`, `-zz`, `-c`, and `-T` against small Android/iOS fixtures and the Android `mafia` ObjectPool sample, using `-l` or `sed -n` to keep expectations stable and fast.

This avoids brittle megabyte-scale expectations while still checking platform-specific snapshot addresses, instruction table metadata, and representative function/class/type/string prefixes.

## Stub Symbols Should Stay With RBin

**Finding**: Loader-provided ELF/Mach-O stub symbols do not add useful Flutter-specific signal, because radare2 already exposes them through `RBin`.

`r2flutter` now skips those stubs by default in `-f` and analysis output, which keeps the plugin focused on Dart-derived names and makes function-dump tests line up with the augmented data we actually recover.

## Production AOT Snapshots Lack Class Metadata

**Finding**: Class definitions (kClassCid=5) are not serialized in production Flutter builds.

When parsing clusters in production AOT snapshots, all CIDs encountered (e.g., 1068, 790819) are >= kNumPredefinedCids (~128), indicating they are user-defined class instance clusters, not Class definition objects themselves.

**Implication**: Direct cluster parsing cannot recover class names from the Class cluster in release builds. Alternative approaches like string scanning are required.

## Cluster Tag Encoding (Dart 3.4.3+)

For Dart 3.4.3 and later, the cluster tag format uses `TAG_STYLE_OBJECT_HEADER`:

```
Bits 0-11:  Reserved flags (canonical, immutable, size tag)
Bits 12-31: ClassId (20 bits)
```

To extract the Class ID:
```c
uint32_t cid = (tag >> 12) & 0xFFFFF;
```

Earlier versions used different encoding:
- Dart 2.10-2.13: Raw int32 CID
- Dart 2.14-3.3: `(cid << 1) | canonical`

Reference: `third_party/sdk/runtime/vm/app_snapshot.cc` lines 912-920

## String-Based Type Name Extraction

**Finding**: Scanning the const/data section between `vm_data` and `iso_data` successfully extracts type-like strings.

CamelCase names matching the pattern `[A-Z][a-z]+[A-Za-z0-9]*` that contain at least one lowercase letter are likely type names. This approach successfully extracts ~250 type names from test binaries including:
- `ArgumentError`, `_Future`, `Widget`, `BuildContext`, etc.

This serves as a reliable fallback when cluster parsing yields no class definitions.

## Heuristic String Extraction & Classification

**Finding**: Production snapshots frequently omit usable string clusters, so scanning the read-only sections for raw ASCII/UTF-16 sequences is more reliable than walking snapshot metadata.

Implementation details:
1. Iterate every non-executable, readable section (covers `.rodata`, Mach-O `__DATA_CONST`, etc.).
2. Parse printable ASCII runs (length >= 4, <= 512) directly from the bytes.
3. Parse UTF-16LE runs by collapsing two-byte code units into UTF-8, which recovers user strings that are stored as wide characters.
4. Classify each recovered string:
   - `runtime`: values starting with `dart:`/containing `dartvm` internals
   - `library`: structural metadata (`package:` URIs, `.dart` paths, CamelCase type names)
   - `app`: anything containing whitespace or punctuation (typical user-facing strings)

This produces cleaner fuzzy string output even when the clustered snapshot contains compressed or stripped string objects, while also giving analysts a quick way to filter out VM noise and focus on app-facing literals like `"Hello, Dart!"`.

## Fuzzy Strings Must Stay Inside Dart Snapshot Windows

**Finding**: Letting the string dumper scan every readable section regresses badly on iOS once Mach-O `__text`, code stubs, cert blobs, and loader metadata are included in the candidate set.

## `R_STR_ISEMPTY` Only Applies To Real Strings

**Finding**: The repo style rule to prefer `R_STR_ISEMPTY` / `R_STR_ISNOTEMPTY` only applies to C string checks.

Cases like `char *value` should use `R_STR_ISEMPTY (value)` instead of open-coded `!value || !*value`, but guards for non-string pointers such as `ut64 *addrp` should stay as pointer/value checks because they are not string buffers.

The practical fix is:

- prefer snapshot-bounded windows (`vm_data` up to the next snapshot, and similarly for `iso_data` when applicable)
- keep the broad fallback limited to read-only constant sections such as Mach-O `__const` / `__cstring` and ELF `.rodata` / `.data.rel.ro`
- keep short-string heuristics strict enough to drop opcode-shaped junk like `_X;,` while preserving real Dart identifiers like `_Set`

This removes the worst false positives from fuzzy string scans without sacrificing the real Dart names stored in the const area of the shipped iOS and Android fixtures.

## Cross References Split Into Metadata, Data-Image, And Code Layers

**Finding**: Not all useful Dart snapshot xrefs come from the same place.

There are three distinct layers:

- **snapshot metadata xrefs**: serialized ref-id links such as `Class.name_ref`, `Class.library_ref`, `Class.super_class_ref`, `Class.interfaces_ref`, `Field.owner_ref`, `Field.name_ref`, and `Field.type_ref`
- **data-image object xrefs**: raw `Function` and `Field` objects that can still be scanned in release builds even when full class metadata is missing
- **code xrefs**: object-pool loads, field-offset accesses, and call edges that only appear in disassembly

Practical implication:

- `object -> name/owner/super/interface` style links are often dumpable from the binary without disassembly
- `function uses string/class/field/method` style links generally require code analysis

Current gaps:

- `DartStringInfo.references` is populated from decoded class/library/field/method metadata for fuzzy recovery and from ObjectPool entries for reliable `-z`, so string output can show reverse `string -> user` links when the metadata survives
- object-pool offsets can be collected from code, and `-x` can resolve some `PP+imm` slots into `code -> string/class/type/field/method` xrefs when `anal.gp` is set and the slot target is a readable string or an existing Dart flag
- library URI resolution works when metadata survives, and `Field.type_ref`
  links now resolve simple `Type` objects, `TypeArguments` for generic field
  types, `TypeParameter` placeholders like `X0`, and simple `FunctionType`
  signatures such as `(int) => String`
- class interface arrays now resolve through small `Array` and `Type` records
  when metadata survives, producing `implements` text/JSON and
  `class.interface` xrefs

The repo now exposes the currently recoverable subset through:

- CLI: `-x`
- radare2 plugin: `r2flutter -x`

The xref dumper is still conservative. It does not invent code-use edges without
an object-pool base, and it does not reconstruct indirect dispatch/call graphs.

## Object-Oriented Metadata Recovery Is Layered

**Finding**: The current OO recovery state is no longer "classes done, fields
missing, xrefs absent". The implemented surface is split across several
confidence layers:

- cluster metadata can recover class names, superclass/library/interface refs,
  flags, layout counters, and Field owner/name refs when those serialized
  objects survive
- data-image scans can attach raw Field and Function objects back to recovered
  classes by owner/name
- string fallback recovers many type-looking names but does not carry reliable
  hierarchy, library, field, or method ownership
- `-x` emits the metadata/data-image edge subset, while plugin `r2flutter -AAA`
  handles some disassembly-derived annotations

The most valuable next work is therefore not "add field extraction" from
scratch. It is production coverage for these metadata paths, recovering mixin
application chains when the VM metadata carries enough signal, and broadening
object-pool decoding beyond the current readable-string/live-flag targets. Field
attachment, generic field type rendering, type-parameter field types,
function-shaped field types, class interface edges, reverse string metadata
references, and cluster-backed method signatures now have direct synthetic
text/JSON/xref coverage.

## `r2flutter -AAA` Uses Live `RCore` Metadata But Keeps PP Resolution Conservative

**Finding**: The new plugin-side analysis pass now runs inside the already loaded `RCore` session, reuses the current function/flag state, normalizes tagged Dart entrypoints to executable addresses, and scans analyzed ARM64 ops to recover:

- direct call xrefs
- string/class/field/type refs when the target can be tied back to known metadata or live flags
- PP (`x27`) slot-use comments such as `dart: PP slot +0x530`

This closes part of the old "metadata only" gap for code xrefs without pretending we can fully decode every object-pool entry yet.

Important current limitation:

- the shipped CLI samples do not populate `anal.gp`; object-pool resolution in
  `-x` is therefore a live-r2-session feature, not a normal standalone CLI
  fixture result
- current pool decoding tries raw/tag-stripped pointers plus compressed
  `app.heap_base` candidates and stops at readable strings or existing Dart
  flags; broader Dart object decoding is still future work
- `-AAA` can reliably annotate PP-relative slot usage and indirect-call
  breadcrumbs, but still does not resolve dispatch-table targets or build a full
  call graph

## Recovering Methods Without Class Clusters

Production snapshots omit the `Class` cluster, but that does **not** mean current `r2flutter` can rely on direct cluster deserialization for methods. On the Dart `3.8.1` Android sample in `poc/app/libapp.so`, the current clustered walk yields `strings=0 classes=0 functions=0`, so method recovery has to be treated as a raw data-image / `Code` + `Function` reconstruction problem rather than a simple “parse the Function cluster” problem.

r2flutter does have a raw data-image method scan for objects whose CID equals `cid_function`, and that is the right direction. The intended extraction is:

- Entry point (validated against the isolate instructions region)
- Symbolic name strings
- Owning class pointers to recover class names
- `kind_tag` values to classify constructors/getters/stubs

In practice, this still needs more work on newer Android samples. The key lesson is that qualified function recovery should be built from raw `Function -> owner -> class/library` reconstruction and then joined with InstructionTable addresses, not from direct cluster metadata alone.

## Memory Layout Observations

For iOS test binaries (`App.framework/App`), the physical address (paddr) equals the virtual address (vaddr), both at 0x1b0900. This simplifies address translation.

For Android (`libapp.so`), standard ELF relocation rules apply with segment-based address translation.

## Snapshot Structure

### Binary Layout

**Android (libapp.so)**:
```
ELF Header
├── .rodata section
│   ├── _kDartVmSnapshotData        (VM isolate data, ~3KB)
│   ├── _kDartIsolateSnapshotData   (App isolate data - bulk)
│   └── _kDartIsolateSnapshotInstructions
└── .text section
    └── _kDartVmSnapshotInstructions
```

**iOS (App.framework/App)**:
```
Mach-O Header
├── __DATA segment
│   ├── _kDartVmSnapshotData
│   └── _kDartIsolateSnapshotData
└── __TEXT segment
    ├── _kDartVmSnapshotInstructions
    └── _kDartIsolateSnapshotInstructions
```

### Snapshot Header

```
Offset  Size    Field
──────────────────────────────────────────────────────
0x00    4       Magic number (0xf5f5dcdc, little-endian)
0x04    8       Length (total size minus magic, int64)
0x0C    8       Kind (snapshot type, int64)
0x14    32      Version hash (ASCII hex, NOT null-terminated)
0x34    N       Features string (null-terminated)
```

### Clustered Header (ULEB128 encoded)

After the features string's null terminator:
```
num_base_objects
num_objects
num_clusters
instructions_table_len
instruction_table_data_offset
```

## Two-Phase Deserialization

Dart uses Alloc/Fill phases:

1. **Alloc Phase**: Read cluster tags, allocate objects, assign reference IDs starting from `num_base_objects + 1`
2. **Fill Phase**: Read actual field values, resolve reference IDs to object pointers

This handles circular references since all objects are allocated before any fields are filled.

## Predefined Class IDs (CIDs)

**Important**: CID values change between Dart versions. The table below shows values for two common version ranges:

| Class | Dart 3.4.x | Dart 3.5-3.10.x |
|-------|------------|-----------------|
| kIllegalCid | 0 | 0 |
| kClassCid | 5 | 5 |
| kFunctionCid | 7 | 7 |
| kFieldCid | 10 | 10 |
| kLibraryCid | 12 | 12 |
| kCodeCid | 18 | 18 |
| kObjectPoolCid | 22 | 23 |
| kMintCid | 60 | 61 |
| kArrayCid | 89 | 90 |
| kStringCid | 92 | 93 |
| kOneByteStringCid | 93 | 94 |
| kTwoByteStringCid | 94 | 95 |
| kNumPredefinedCids | 174 | 175 |

CIDs >= kNumPredefinedCids are dynamically assigned to user-defined classes.

**Detection**: Use the 32-byte snapshot hash to look up the correct CID table from a version profile database.

## String Encoding in Snapshots

String length and type are combined in a single ULEB128:
```
encoded = (length << 1) | is_two_byte
```
- Bit 0: 0 = OneByteString (Latin-1), 1 = TwoByteString (UTF-16)
- Bits 1+: String length

**No compression** is applied to string content - they are plain UTF-8 or Latin-1.

## Compressed Pointers (Dart 2.18+)

Since Dart 2.18, object references use 32-bit compressed pointers:
```
Absolute = heap_base + (compressed_ref << alignment_shift)
```

The heap base is stored in register x27/PP on ARM64. String **content** remains uncompressed.

Detection: Check features string for `compressed-pointers` or `no-compressed-pointers`.

## Data Image Layout

```
Snapshot Base
├── Snapshot Stream (clusters, roots)
├── Padding (aligned to kMaxObjectAlignment, typically 16 bytes)
└── Data Image
    ├── InstructionsTable::Data
    ├── Object Pool entries
    ├── String contents
    └── Other read-only data
```

The `instruction_table_data_offset` field points into the Data Image.

## Version Identification

The 32-byte ASCII MD5 hash at offset 0x14 identifies the exact Dart VM version and snapshot format. This hash maps to a finite set of constraint profiles that can be statically defined.

r2flutter maintains 40+ known snapshot hashes from Flutter 1.22.x (Dart 2.10.0) to Flutter 3.41.x (Dart 3.12.1).

### Version Profiles Include:
- Tag encoding style (CID-Int32, CID-Shift1, ObjectHeader)
- Header field count (4-6 depending on version)
- CID table mapping
- Compressed pointer configuration
- Number of predefined CIDs

## What Survives Tree-Shaking

| Preserved | Removed |
|-----------|---------|
| All referenced class names | Unused classes and methods |
| All referenced field names | Unused fields |
| Method names (in snapshot) | Debug symbols (if stripped) |
| String literals used in code | Source code locations (release) |
| Global/static identifiers | Variable names (local scope) |

Class names, method names, and field names are not reliably exposed as standalone `Class` / `Function` / `String` clusters in production AOT snapshots. Enough metadata often still survives somewhere in the data image for tools like blutter and unflutter to recover names, but `r2flutter` must not assume that a direct clustered walk will expose those objects in a convenient form.

## Android vs iOS: Cluster Counts and String Encoding Differences

### Cluster Counts Vary Enormously by Platform

**Finding**: Android production AOT snapshots can have hundreds of thousands of clusters, while iOS snapshots typically have very few.

| Binary | Platform | num_clusters | num_objects |
|--------|----------|-------------|-------------|
| first/libapp.so | Android | 514,008 | 9,993 |
| mafia/libapp.so | Android | 65 | 9,993 |
| Runner.app | iOS | 17 | 13,577 |
| AuthPass.app | iOS | 17 | 16,008 |

The `num_clusters` field from the ULEB128 header is NOT bounded by a small constant. Android snapshots built without compressed pointers (`first`) can have cluster counts in the hundreds of thousands. Validation thresholds must accommodate this (at least up to 1M).

### String Null-Termination Depends on Pointer Compression

**Finding**: In the snapshot data region (between `vm_data` and `iso_data`), string encoding differs based on the `compressed-pointers` feature flag:

- **Without compressed pointers** (e.g., `first/libapp.so`): Type name strings are null-terminated with zero-padding (typically aligned to 4 or 8 bytes). Standard null-terminated string scanning works.
- **With compressed pointers** (e.g., `mafia/libapp.so`): Type name strings are tightly packed with binary length-prefix bytes between them and are NOT null-terminated. The byte following a string is typically a snapshot encoding byte (e.g., `\x82`, `\x8c`).

Example from `mafia/libapp.so`:
```
Handle\x82\x1a\x82\x34\xacMonomorphicSmiableCall\x82\x33...
```
vs `first/libapp.so`:
```
_Uint16List\x00\x00\x00\x00\x00...
```

**Implication**: The string-based type extraction fallback must accept strings delimited by any non-printable byte (not just null terminators) to work on compressed-pointer Android snapshots.

### Blutter Only Supports Android

Blutter (in `third_party/blutter`) currently only supports Android ELF (arm64). It compiles the actual Dart VM runtime for the target version and walks live ClassTable/ObjectPool structures via `Dart_Initialize`. iOS support is listed as a TODO. The key difference: Blutter's `ElfHelper::MapLibAppSo()` has incomplete Mach-O handling.

## String Object Storage in No-Compressed-Pointer ROData Images

**Finding**: In AOT snapshots without compressed pointers, canonical strings are stored as raw Dart heap objects in the ROData image section, NOT as serialized cluster data.

### ROData String Object Format

```
Offset 0x00: [8 bytes] Object header
             - Bits 0-7:   GC flags (AlwaysSet, NotMarked, OldAndNotRemembered)
             - Bits 8-11:  SizeTag (object size / alignment, 0 if large)
             - Bits 12-31: ClassId (kOneByteStringCid=93 or kTwoByteStringCid=94)
             - Bits 32-63: Hash (cached string hash)
Offset 0x08: [8 bytes] Length (SMI-tagged: actual_length << 1)
Offset 0x10: [variable] String data (1 byte per char for OneByteString)
```

Objects in the tested 64-bit AOT images are aligned to 16 bytes.

### RODataSerializationCluster

The `RODataSerializationCluster` in `app_snapshot.cc` (line 3638) handles canonical strings for the root loading unit. Its `WriteFill()` method is a **no-op** - the actual string content is written directly to the data image by `ImageWriter::WriteROData()`.

The cluster stream only stores **offsets** into the data image (via `WriteAlloc`), not the string content itself. At deserialization time, `RODataDeserializationCluster::ReadAlloc()` reconstructs pointers by adding offsets to the mmap'd data image base.

### Compressed Pointer Mode (Different Layout!)

With compressed pointers enabled (`compressed-pointer` in flags):
```
Offset 0x00: [8 bytes] Object header
Offset 0x08: [4 bytes] Length (compressed SMI)
Offset 0x0C: [variable] String data
```

Strings in compressed-pointer snapshots are serialized inline in the cluster stream via `StringSerializationCluster`, NOT stored in ROData. Reliable `-z` now reports strings reached through decoded ObjectPool entries; fuzzy `-zz` still handles broad carving/triage.

### ROData Location

The ROData image follows the snapshot stream at Dart's fixed
`kObjectStartAlignment` (64 bytes). Do not reuse the 16-byte heap-object
alignment for this boundary:
```
rodata_start = iso_data + align64(iso_snapshot_length)
```

AuthPass demonstrates why the distinction matters: its isolate stream ends at
`0xa0a3c2`, so the image starts at `0xa0a400`, not `0xa0a3d0`. The deltas inside
each `RODataSerializationCluster::WriteAlloc` record are still measured in
16-byte object-alignment units.

The ROData section extends to the end of the `.rodata` (Android) or `__TEXT.__const` (iOS) section.

### CID Values Vary by Dart Version

| Dart Version | kOneByteStringCid | kTwoByteStringCid |
|--------------|-------------------|-------------------|
| 3.4.x        | 93                | 94                |
| 3.5.x - 3.10.x | 94              | 95                |

The r2flutter ROData scanner tries both the layout-specified CID and CID-1 to handle version mismatches with unknown hashes.

## References

- Dart SDK: `runtime/vm/clustered_snapshot.cc`, `runtime/vm/raw_object.h`, `runtime/vm/class_id.h`
- Dart SDK snapshot format: `runtime/vm/app_snapshot.cc` (Serializer::Serialize at line 8836, Deserializer::Deserialize at line 9721)
- Dart SDK ROData serialization: `runtime/vm/app_snapshot.cc` (RODataSerializationCluster at line 3638)
- Dart SDK image writing: `runtime/vm/image_snapshot.cc` (WriteROData at line 590)
- Dart SDK class table: `runtime/vm/class_table.h` (ClassTable, UnboxedFieldBitmap)
- Vyacheslav Egorov's Dart VM internals: https://mrale.ph/dartvm/
- Third-party tools: blutter, unflutter, reFlutter

## Dumper API Cleanup

The pool and function dumpers are easier to maintain when the public entrypoints take a single `int fmt` mode, matching `dart_pool_dump_it ()`, instead of growing parallel `_json` and `_r2` exports. The extraction pass stays shared, while the format-specific rendering lives in small helpers behind one API per dumper:

- `dart_pool_dump_header (ctx, fmt)`
- `dart_pool_dump_classes (ctx, fmt)`
- `dart_pool_dump_strings (ctx, fmt)`
- `dart_dumper_dump_funcs (app, fmt)`

This keeps the CLI and plugin call sites on the same mode switch (`0`, `'j'`, `'r'`) and avoids triplicating traversal logic every time a dumper gains a new field.

## Obfuscation Maps

Flutter obfuscation maps use the VM `--save-obfuscation-map` format: one JSON array with alternating `original, obfuscated` strings. r2flutter has to reverse that relation during analysis because the snapshot only carries the obfuscated side. Applying the rename map at identifier materialization points keeps string dumps faithful to the raw binary while still deobfuscating function, class, field, and method outputs.

## `r_str_newf ()` In This Tree Is Treated As Infallible

Local radare2 coding rules for this repo treat `r_str_newf ()` like `R_NEW`/`R_NEW0`: do not add `NULL` checks after the call. Cleanup in `flutter_analysis.c` can remove follow-up `if (!msg)` and `if (!flag_name)` branches when the only possible failure path was the `r_str_newf ()` allocation itself.

## Snapshot Hash Matching Should Use Exact String Equality

`dart_version_from_hash ()` matches canonical 32-character MD5 strings from `known_hashes[]`. Using `strncmp (..., 32)` there reads like a prefix test and would also accept a longer input whose first 32 bytes happen to match. `strcmp ()` is the clearer exact-match form for this table lookup.

## Minimal Offline Dart Runtime For Names

For Dart `3.8.1` ARM64 AOT with compressed pointers, the current raw `Function` scan offsets in `src/lib/dart_pool_parse.c` are not aligned with the SDK layout. The important corrected offsets are:

- `Function.entry_point = 0x08`
- `Function.code = 0x2c`
- `Function.kind_tag = 0x30`
- `Code.owner = 0x38`
- `Class.name = 0x08`
- `ClosureData.parent_function = 0x0c`

This is enough to justify a small read-only “REDART” layer inside `r2flutter`: parse tagged/compressed pointers, expose `Function`/`Code`/`Class`/`Library` accessors, port `String::ScrubName ()`, and then format names blutter-style. That gets us much closer to blutter’s semantics without embedding the Dart runtime or depending on the Dart toolchain.

## `offsets.json` Arm64 AOT Invariants

Re-checking the tagged SDK releases in `poc/dart-sdk/runtime/vm/compiler/runtime_offsets_extracted.h` shows that the arm64 AOT `Code` layout used by `offsets.json` is stable from Dart `2.10.0` through `3.10.7`:

- `Code.entry_point` candidates stay `[0x08, 0x18, 0x10, 0x20]`
- `Code.owner` stays `0x38`

The owner-name side also stays simple across those tags when cross-checking `runtime/vm/raw_object.h`:

- `Function.name = 0x18`
- `Class.name = 0x08`

That lets `offsets.json` grow by hash without inventing per-hash guesses: the missing hashes can all reuse the same source-backed arm64 AOT offsets, while `compressed_word_size` still follows the version/profile or the sample already recorded in-tree.

## Dart `3.8.1` Cluster Parser Fixes For Full Function Naming

Cross-checking `poc/unflutter-source/internal/cluster/*.go` against the current C parser exposed the real regressions behind the `-f` mismatch on `poc/app/libapp.so` and the Android `mafia` sample:

- object-header cluster tags use `CanonicalBit = 1`, not bit `0`
- clustered unsigned integers use the Dart VLE terminator rules (`byte > 127`, final contribution `byte - 128`)
- `Mint` alloc is not `count`-only: it is `count + count * ReadTagged64()`
- many predefined CIDs above `Instance` are **not** instance clusters; `Double`, `LibraryPrefix`, `Closure`, `Map`, `ConstMap`, `Set`, `ConstSet`, `GrowableObjectArray`, ports, and related runtime helper objects stay on simple/ref-based formats
- typed-data detection must only cover the real typed-data families (`TypedData`, `ExternalTypedData`, `TypedDataView`, and the internal `TypedDataInt8Array..ByteDataView` stride range), otherwise unrelated CIDs like `ConstMap` get misparsed as byte blobs
- `Type`, `FunctionType`, `RecordType`, and `TypeParameter` fill layouts for modern object-header snapshots were shifted/mismatched and must follow the version-specific CID table rather than older hard-coded assumptions

The naming side also needed one structural change borrowed from unflutter:

- prefer `Code.owner` -> `Function` resolution over `Function.code_index` as the primary binding from instruction-table slot to method name

That change fixes the main off-by-owner/name mismatches in practice. On the `mafia` sample it restores names like:

- `method.DateTime.compareTo`
- `method.DateTime.dyn:compareTo`
- `method._anon_closure`

Closure naming still needs the extra relation carried by `ClosureData`:

- `ClosureData.parent_function` is the snapshot-side link that lets a closure code object be rendered as `_anon_closure` instead of inheriting the parent function name verbatim

## Blutter Is Strictly Snapshot-Version Specific

**Finding**: The bundled Blutter executable in this checkout only matches Dart `3.8.1`, Android arm64, snapshot `830f4f59e7969c70b595182826435c19`.

The compatible `poc/app` sample runs successfully and produces object-pool dumps, IDA scripts, a Frida template, and 927 generated asm-backed Dart files. The generated files are useful as reconstructed navigation/disassembly, not as original Dart source.

The local Android fixtures under `test/bins` are real Flutter AOT samples but need different Blutter builds:

- `test/bins/android/first`: labelled Dart `2.18.2` by its `libflutter.so` but serialized as Dart 3.x (see below), snapshot `f91b8b03bf7f30a5e983fd19b23d978d`, no compressed pointers, expected executable name `blutter_dartvm2.18.2_android_arm64_no-compressed-ptrs`.
- `test/bins/android/mafia`: Dart `3.9.0`, snapshot `97ff04a728735e6b6b098bdf983faaba`, expected executable name `blutter_dartvm3.9.0_android_arm64`.

Directly running the Dart `3.8.1` executable on either fixture fails cleanly with `Wrong full snapshot version`. The iOS fixtures are Mach-O and are outside the current Blutter executable's ELF/Android support.

Follow-up testing showed that `mafia` works after building `blutter_dartvm3.9.0_android_arm64`, producing about `173M` of output and 1980 generated asm files. The older `first` fixture is stricter: even after building Dart `2.18.2` no-analysis/no-compressed-pointers Blutter binaries for both Android and a patched Linux VM target, Dart rejects the snapshot because the snapshot feature string requires `no-tsan arm64 linux no-compressed-pointers` while the local Dart VM reports `no-asserts arm64-sysv no-compressed-pointers no-null-safety`.

Rerunning the compatible `poc/app` target into a fresh directory produced the same file count and size. Byte diffs are mostly ASLR-dependent native/heap pointer values embedded in `pp.txt`, `objs.txt`, IDA structs, and asm comments; after normalizing those runtime addresses, representative app asm matched.

## R2R Extras Must Load The Local Core Plugin

The `test/db/extras` cases exercise the `r2flutter` command inside radare2, not only the standalone `bin/r2flutter` CLI. Running `r2r test/db/extras` from a checkout with no user-installed plugin leaves those commands unhandled, which looks like empty stdout instead of a parser failure. Keep the extras fixtures self-contained by loading `../src/r2/core_flutter.so` in their `CMDS` blocks, and make `make test-r2r` build `src/r2/core_flutter.so` before invoking r2r.

`r2flutter -AAA` can internally ask radare2 to create functions for recovered Dart entrypoints. Some entrypoints are already present in radare2's exact-address function table before they have blocks, so checking only `r_anal_get_fcn_in ()` can miss them and trigger noisy duplicate-function warnings from `af`. Check `r_anal_get_function_at ()` first and suppress warning-level logs around the internal `af` loop; the user-facing analysis summary should remain the only plugin log line.

## Radare2 Script Export Audit

Current r2 command export is split across the standalone `-R` script mode, the per-action `-r` renderers, and the in-r2 plugin's direct core mutations:

- [x] `bin/r2flutter -R` emits a loadable script header, `e emu.str=true`, `f app.base`, `f app.heap_base`, one `f method.* = addr` per recovered Dart function, and a `CC` comment at each method address with the recovered name.
- [x] `bin/r2flutter -R` also sets Dart's pool pointer view with `dr x27=\`e anal.gp\`` and `'f PP=x27`. The expensive per-function `pdj 96` PP-offset scan is skipped by default because large apps can have tens of thousands of recovered functions; use xref/analysis paths when pool-slot refs are needed.
- [x] `bin/r2flutter -r -f` emits only method flags and method-name comments. It does not create functions with `af`, assign calling conventions, or attach classes.
- [x] `bin/r2flutter -r -z` emits `# Dart Strings`, `iz+ addr len`, `f str.*`, and `Cs*` entries for reliable ObjectPool strings; use `-r -zz` to register fuzzy/carved strings.
- [x] `bin/r2flutter -r -H` emits snapshot flags (`f dart.vm_data`, `f dart.vm_instr`, `f dart.iso_data`, `f dart.iso_instr`, container flags when present) and `CC` comments for snapshot hash/version/tag-style/alignment metadata.
- [x] `bin/r2flutter -r -i` emits `f it.code_N = addr` / `f it.stub_N = addr` InstructionTable flags and `# it[N] name` comments.
- [x] `bin/r2flutter -r -x` emits human-readable xref comments and `f xref.* = dst_addr` flags for xrefs with concrete destination addresses. It does not currently emit `ax` commands.
- [x] `bin/r2flutter -r -c` and `-r -T` emit quoted C-like `td struct Name { ... };` commands, then append a class metadata script section.
- [x] The class metadata section emits `ic+Class @ 0` for each recovered class, `ic+Class.method @ addr` for every recovered method (`@ 0` when the entrypoint is unknown), `ic+Class..field type @ offset` for fields, and `ic+Class:Base` for superclass/interface edges, using dot-free sanitized names so `ic+` parsing is stable.
- [x] The class metadata section mirrors the same classes into r2 analysis classes with `ac Class`, adds concrete-address methods with `acm Class method addr`, and records extends/interfaces as hierarchy edges with `acb Class Base 0`.
- [x] Interfaces are exported as `ic+Class:Interface` class-table hierarchy edges, plus `acb` analysis-class edges and `# interface ... implements ...` comments.
- [x] Fields are represented by C-safe `td` struct members, `ic+Class..field type @ offset` entries, and `# field Class.field +offset type=... static/final/const/late` comments. Original Dart field types are preserved in comments and, for the plugin path, in `RBinField.type`.
- [x] Methods are exported to the script class section with `ic+Class.method @ addr`; concrete-address methods additionally get `acm Class method addr` and method comments. The class script does not emit `af`/`afc`, because that depends on functions already existing in the current r2 analysis state.
- [x] The generic Dart AOT dyncc string remains available in method comments: `dyncc:x0+8,^:x0` for static-like methods and `dyncc:x0+8,^:x0!T0` for methods that carry a Dart receiver. The `!T0` role follows `doc/dyncc.md`: instance-ness is represented by a T role, not by a separate static/instance mode.
- [ ] The generic Dart AOT dyncc string models the ARM64 value-register ABI (`x0..x7`, stack tail, `x0` return) but is not yet narrowed per recovered signature arity or optional/named argument shape.
- [x] Current r2 `td` parsing accepts quoted C-like struct definitions but not `struct.dart.Name`, member offsets (`@ 0x...`), generic types (`List<int>`), or function types (`(int) => String`) as field declarations. The renderer maps Dart fields to C-safe storage declarations and keeps Dart-specific type text out of the parser path.
- [x] The in-r2 plugin `r2flutter -C` path mutates the core directly: it adds Dart classes, methods, and fields to `RBinClass` for `ic`; mirrors classes/methods/bases into `RAnal` classes; registers struct types with `r_anal_save_base_type`; and replays the new `ic+` class-table commands so `ic` also records inheritance and field/method additions through the same command surface as standalone scripts.

## Parser Split Boundaries

The modern two-pass cluster naming code now lives in `src/lib/dart_pool_modern.c`. Snapshot header parsing, Dart unsigned decoding, UTF-16 decoding, bounded memory reads, and the shared cluster stream reader live in `src/lib/dart_pool_snapshot.c`. Snapshot discovery lives in `src/lib/dart_pool_discovery.c`. Code-name and name-pool discovery lives in `src/lib/dart_pool_names.c`. String extraction and string dump formatting live in `src/lib/dart_pool_strings.c`. Raw data-image `Field` / `Function` object scanning lives in `src/lib/dart_pool_data_image.c`. InstructionTable fixed/varint/linear decoding lives in `src/lib/dart_pool_it.c`. Cross-reference collection and dump formatting lives in `src/lib/dart_pool_xrefs.c`. Legacy clustered snapshot decoding lives in `src/lib/dart_pool_clusters.c`. Class extraction, enum recovery, and class dump formatting live in `src/lib/dart_pool_classes.c`. These are intentionally separated from the public parser API through `src/lib/dart_pool_parse_priv.h`.

Keep future splits on the same boundary: move whole parser subsystems behind private headers first, then reduce the remaining orchestration in `dart_pool_parse.c`. The remaining parser file should mostly be public API orchestration and header rendering.

## Recovery Model Boundary

Fast extractors should stay pure: `dart_pool_extract_strings ()` extracts
strings, `dart_pool_extract_classes ()` extracts class metadata, and neither
should call the other just to enrich an output view. Cross-feature joins now go
through the private `DartRecoveryModel`, which owns the loaded strings, classes,
instruction-table entries, and shared indexes by string value/address,
class name, and method entrypoint.

That boundary keeps output features from becoming recursive parsers. String
reverse references, xrefs, and plugin analysis can consume the same model while
slow code analysis remains an explicit layer on top.

## Modern AOT Function Names And VM Base Symbols

Dart AOT `Function.code_index` values are serialized one-based: `0` is reserved for the lazy-compile stub, and non-zero values must be converted to the zero-based `InstructionsTable` slot with `code_index - 1`. Using the raw value as a slot lets a later function fallback name bleed into the next instruction-table entry; on the Android `mafia` fixture this made both `0xe12220` and `0xe122a8` render as `_Double._greaterThan`.

Modern isolate snapshots also refer to VM-snapshot base objects for predefined symbols. Operator method names such as `+` and `>` may therefore live in the VM data snapshot, not in the isolate string clusters. Populate base `strings_by_ref` entries from the VM snapshot's string cluster before resolving isolate `Function.name` refs, then normalize operator symbols to stable names like `op_add` and `op_gt`.

VM base strings can also expose `::` for top-level function owners. Treat that placeholder as an empty owner when rendering names; otherwise top-level functions and closures become noisy names like `method.::._anon_closure`.

## Cleanup Invariants

The project assumes radare2 list constructors (`r_list_new` / `r_list_newf`) do not return `NULL`, and `r_list_free` accepts `NULL`. Keep parser cleanup code aligned with that contract: do not add constructor null checks or wrap list frees unless a caller needs to skip other dereferences.

The fallback class-name scanner reads fixed-size chunks that are not guaranteed to be null-terminated. Only inspect `buf[slen]` when `slen < to_read`; printable runs that reach the end of a chunk should be skipped until a delimiter is observed instead of reading past the buffer.

Validate the CLI obfuscation map only after `dart_app_new_from_core ()` copies the initial `DartCtx`; loading it before that copy would share one hash table across two independently finalized contexts. After validation, keep the map loaded in the context that will use it instead of immediately forcing a second lazy parse.

Modern cluster helpers run only after `modern_supported ()`
succeeds. Past that public gate, `ctx`, `ctx->layout`, a validated
`CID_SHIFT1`/`OBJECT_HEADER` style, and a 4- or 8-byte compressed-word size are
invariants for `src/lib/dart_pool_modern.c`. Keep null/layout fallback checks on
the public gate rather than duplicating them inside every CID comparison.

## 2026-06-01: Class and Field Cluster Recovery

Modern Dart AOT Class and Field metadata is not available in the alloc phase.
`ClassSerializationCluster::WriteAlloc` only assigns refs and writes class IDs;
`FieldSerializationCluster::WriteAlloc` only assigns refs. Names, owners,
instance sizes, method refs, field kind bits, and field offset refs are emitted
later in `WriteFill`. A parser that tries to decode fields during alloc will
desynchronize and eventually fall back to string-only class names.

For compressed ObjectHeader snapshots (`cws=4`, e.g. Android mafia / Dart
3.9.2), `modern_extract_classes ()` now walks the alloc
section to collect cluster ref ranges and Smi/Mint values, then walks fill to
recover Class, Field, Function, and String metadata. This populates `ic` with
real class members and avoids the old `0fields` class-only result.

Non-compressed snapshots (`cws=8`) now have the separate ROData string/ref path
needed for semantic function naming. Full structured class/field extraction is
still gated independently; when unavailable, `-c` reports string-based fallback
classes rather than running the invalid alloc-phase legacy decoder.

## Extended Header Cluster Walk

`-HH` is the structural form of `-H`: it prints the normal AOT header and then walks
the VM and isolate cluster allocation streams. Each cluster row records the CID,
allocation kind, fill kind, object count, ref range, allocation/fill byte ranges,
canonical/immutable flags, and small length aggregates for variable-sized
clusters. JSON mode mirrors this as `snapshots[].clusters[]`.

`-HHH` enables selected payload diagnostics on top of that same walk. The first
target is `ObjectPool`: when the fill range is parsed, it decodes entry bits,
entry type, patchability, snapshot behavior, raw immediates or target refs, and
both `pool_off`/`pp_off` annotations. Tagged-object entries are now resolved
back through the cluster table when possible, so text/JSON/r2 output can include
`resolved_kind`, `resolved_cid`, `resolved_name`, and function `code_index`
fields for strings, functions, classes/libraries, and other known cluster
kinds. If an `ObjectPool` allocation is visible but a prior incomplete fill rule
prevents reaching its payload, the row reports `object_pool_decode:
fill_not_parsed` instead of pretending entries are known. This keeps the
PP/ObjectPool work inspectable and feeds the focused `-p` path.

`-p` now builds a synthetic static ObjectPool image from the decoded fill stream
when the parser can reach a concrete ObjectPool payload. Plain quiet output is
the address pair (`vaddr=<bin.baddr+paddr> paddr=...`; when `bin.baddr` is zero,
`vaddr` equals the serialized payload `paddr`). JSON output marks the result as
`kind=synthetic` and reports top-level `vaddr`/`paddr`, plus the source
cluster/ref/length. `-r -p` emits a radare2 setup script that maps the synthetic
image with `o malloc://`, writes it with `wx`, and sets both `e anal.gp` and
`dr x27` to the reconstructed `vaddr`.

The runtime PP value itself is not serialized in the snapshot. Dart's VM creates
the live object pool during deserialization, so tagged entries that point to heap
objects cannot be assigned real heap addresses statically. The synthetic image
preserves pool length, entry bits, and immediate values, while unresolved tagged
object/native entries remain zero placeholders until deeper object materialization
exists. The reported `paddr` is the serialized ObjectPool fill payload backing
the reconstruction, not a live runtime pool mapping. This is why `-p` is useful
for setting up PP-relative analysis shape but should not be described as a
recovered live `x27` value.

ObjectHeader cluster tags are still Dart signed-VLE `ReadTagged32 ()` values;
`no-compressed-pointers` changes object payload layout, not the cluster tag
encoding. For full-width AOT snapshots, string clusters are ROData-backed:
allocation contains offset deltas into the data image and fill consumes no
inline string bytes. Treating those deltas as inline string lengths shifts the
fill cursor immediately.

The extended header view is diagnostic, so it should keep the allocation walk
visible even when a later fill rule is incomplete for an unknown hash. Mark the
first failed cluster with `fill_status=failed` and leave later clusters as
`fill_status=not_parsed` instead of collapsing the whole section to
`unsupported`.

## RVec Conversion Boundaries

Use `RVec` for hot arrays of plain records or records with simple per-element finalizers. `DartApp.functions`, instruction-table entries, and local address/offset collector arrays fit this model because iteration is linear and callers do not require stable heap object addresses.

Do not convert clustered `ctx->strings`, `ctx->classes`, and `ctx->functions` blindly: `ctx->refs` stores object pointers into those decoded records. Moving those records into a growing vector would invalidate pointers on reallocation unless the parser first reserves a stable capacity or changes `ctx->refs` to store indexes.

## Dart VM CID Tables

Dart VM predefined CIDs are deterministic for one SDK build, but they are not a stable cross-version ABI. The numeric values come from the ordered `CLASS_LIST` macros in `runtime/vm/class_id.h`, so inserting or removing a VM class shifts later IDs. For example, `Library` is `12` in Dart 2.14 but `13` in Dart 2.15+, while `Namespace` is `13` in Dart 2.14. Avoid global constants such as `kLibraryCid` when parsing versioned snapshots.

Use the shared `dart_cid_get ()` / `DartCidKind` API as the source of truth for named CIDs. In hot cluster walks, resolve the version table once before entering the loop and compare cached `const int` values instead of calling the generic lookup for every object or cluster.

| Dart VM | PatchClass | Library | Namespace | Code | ObjectPool | Array | String | OneByteString | NumPredefined |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 2.10.0 | 5 | 13 | 14 | 16 | 20 | 78 | 80 | 81 | 156 |
| 2.13.0 | 5 | 11 | 12 | 15 | 18 | 75 | 77 | 78 | 148 |
| 2.14.0 | 5 | 12 | 13 | 16 | 20 | 79 | 81 | 82 | 152 |
| 2.15.0 | 6 | 13 | 14 | 17 | 21 | 79 | 82 | 83 | 153 |
| 2.19.0 | 6 | 13 | 14 | 17 | 21 | 89 | 92 | 93 | 176 |
| 3.0.5 | 6 | 13 | 14 | 18 | 22 | 90 | 93 | 94 | 177 |
| 3.4.3 | 6 | 13 | 14 | 18 | 22 | 89 | 92 | 93 | 174 |
| 3.10.7 | 6 | 13 | 14 | 18 | 23 | 90 | 93 | 94 | 175 |

## String Xrefs In R2 Scripts

`-z -r -x` and `-zzrx` emit `ax` commands for string references after registering the recovered strings. ObjectPool string references use the reconstructed PP map address (`pp.vaddr + pp_off`), matching the `-r -p` PP mapping. Metadata-only references that have an object ref but no concrete file address use a synthetic object-ref namespace (`0x200000000 + object_ref`) so r2 can still carry the relation as an xref.

## Recovered Component Reports Are Not Complete SBOMs

`-S` now reports components from sources r2flutter can actually justify: the
snapshot header (`dart-sdk` version/hash), Library/package URIs recovered from
cluster metadata, package-looking snapshot strings, Flutter asset paths when
the standalone input is a bundle directory, native `.so`/`.dylib`/`.framework`
bundle files, and explicit metadata files such as `pubspec.lock`,
`package_config.json`, or framework `Info.plist` when they survive packaging.

Dart package versions are not normally serialized in AOT snapshots. Treat
`version: null` as the honest default for `dart-package` rows unless the source
is explicit packaged metadata. The report carries `source`, `confidence`, and
`evidence` so downstream tooling can distinguish hard metadata from URI/string
inference. The top-level JSON intentionally says `complete: false`.

## Object And PP Slot Inspector

Runtime Dart values and static ObjectPool serialization need separate decode
paths. `-O <addr>` treats the input as a Dart tagged value first: low-bit-clear
values are Smis, low-bit-set values are untagged before reading an object
header, and plain aligned addresses are also tried as object starts. When the
CID resolves to a string class, the length Smi is the exact code-unit length;
NUL padding is only display padding.

`-O pp+<off>` resolves against the same reconstructed static PP image as `-p`.
The synthetic PP stores immediate entries directly, but tagged-object entries
are zero placeholders because the serialized cluster stores reference IDs, not
live object pointers. The inspector therefore also walks the first decoded
ObjectPool cluster entry at that PP offset and reports entry bits, ref ID,
resolved kind/name/CID, and code index when available.

## InstructionsTable, Code Entries, And FFI Boundaries

Modern AOT bare-instructions snapshots store `InstructionsTable::Data` in
read-only data. The payload is a 16-byte header with
`canonical_stack_map_entries_offset`, `length`, `first_entry_with_code`, and
`padding`, followed by `length` 8-byte rows of `{ pc_offset,
stack_map_offset }`. The remaining bytes are compressed stack maps, with
optional canonical stack maps at the header offset. Rows do not carry names,
Code references, sizes, or native/FFI status.

The VM interprets `pc_offset` relative to the isolate instructions image start:
`payload_start = iso_instr + pc_offset`. `InstructionsTable::EntryPointAt ()`
returns that same address. For the real precompiled `Code.EntryPoint ()`, the
Code fill stream adds another layer: `payload_info = (unchecked_offset << 1) |
has_monomorphic_entry`. Deserialization takes `payload_start` from row
`first_entry_with_code + instructions_index`, then derives normal,
monomorphic, and unchecked entrypoints from the architecture offsets. On ARM64
AOT, a Code object with a monomorphic entry uses `payload_start + 24` for the
normal/polymorphic entry and `payload_start + 8` for the monomorphic entry.
The current `-i` output therefore reports the table payload address; exact
normal and unchecked entrypoints require the Code payload info.

Serialized Function `code_index` is biased by one because `0` is reserved for
LazyCompile. For root AOT snapshots, `cluster_slot = code_index - 1 -
first_entry_with_code`. Rows before `first_entry_with_code` are pseudo-code or
unknown rows. Rows from `first_entry_with_code` onward have the same order as
the Code cluster. The `mafia` fixture shows the simple case:
`first_entry_with_code=0`, IT `length=37258`, and Code cluster `count=37258`,
so the row index equals the Code cluster slot.

The IT table alone does not say whether a function is external. It only maps
Dart code payload ranges to stack maps. External-call evidence must come from
other data:

- Function kind `FfiTrampoline` identifies native-to-Dart FFI callback
  trampolines; `FfiTrampolineData` carries callback target, callback id, and
  callback kind metadata.
- ObjectPool entry type `native_function` marks a VM native-call slot. The
  snapshot serializes only entry bits; deserialization initializes the slot
  with `NativeEntry::LinkNativeCallEntry ()`, and runtime patching installs the
  final target. Treat this as a native-call candidate with a PP offset, not as a
  resolved C symbol address.
- `@Native` functions call the FFI resolver with constant `asset_id`, `symbol`,
  and argument count when those values survive as constants.
- `DynamicLibrary.open` and `lookup` calls can expose library and symbol
  strings, but they still need call-use correlation and, ideally, a matching
  export in a packaged native library.

For static reporting, keep Dart wrapper vaddrs (`method.*_FfiNative*`,
`method.IsarCoreBindings.*`, and similar names) separate from external C
targets. A high-confidence external function needs wrapper/function metadata,
library or symbol evidence, and a matching loader export/import or native asset
mapping. On the `mafia` fixture, `-f` recovers many
`method.IsarCoreBindings.isar_*` Dart wrappers and `-z` recovers `libisar.so`
plus `isar_*` strings, but the fixture does not ship `libisar.so`, so no final
native vaddr is available statically; keep obfuscation-expanded semantic names heap-owned (`char *`) so lookup keys are not truncated.

## Snapshot Profile Overrides

The snapshot hash embedded in a binary normally selects the Dart layout profile,
but patched samples can carry a misleading hash. `-D <hash|version>` overrides
the profile used by r2flutter analysis without modifying the input binary. A
32-byte hash is treated as the effective snapshot hash; a Dart version string
such as `3.8.1` selects the static profile for that version.

## Offset Table Management

**Finding**: The offset arrays (`code_entry_point_offsets`, `code_owner_offsets`,
`function_name_offsets`) are **identical across the known Dart versions**
(`2.10.0`-`3.12.2`). They are stored once under a top-level `defaults` key in
`offsets.json` and hardcoded as fallback in `init_layout_hints ()` in
`dart_pool_names.c`.

**Maintenance workflow**:

1. **Adding a new Dart version** (pulls SDK, computes hash, extracts CIDs):
   `./scripts/update-dart-version 3.13.0`

2. **Adding from a local SDK checkout**:
   `./scripts/update-dart-version --sdk-dir /path/to/dart-sdk 3.13.0`

3. **Adding a hash manually** (no SDK pull):
   `./scripts/update-dart-version --hash <md5> 3.13.0`

4. **Regenerating all tables** from known data:
   `./scripts/update-dart-version --generate`

5. **Syncing stable Dart SDK tags**:
   `./scripts/update-dart-version --sync-stable-tags --min-version 2.10.0`

6. **List known versions**:
   `./scripts/update-dart-version --list`

**Data sources**:
- `offsets.json` — the source of truth. `hashes` maps snapshot MD5 values to
  exact Dart version strings, while `profiles` is range-keyed by the first
  version that introduced a layout/CID tuple.
- `src/lib/dart_version.c` — generated `known_hashes[]` plus range-start
  `version_profiles[]`.
- `src/lib/dart_cid.c` — generated range-start CID tables.
- `third_party/sdk/runtime/vm/class_id.h` — Dart SDK source defining CID enum
  values.

**Key insight**: A Dart version `V` uses the profile with the greatest
range-start key `<= V`. Most new Dart patch releases therefore add only one
line under `hashes`; a new `profiles` line is needed only when the layout or CID
table actually changes. Unknown hashes still use the hardcoded modern fallback.

## The `first` Android Fixture Is A Dart 3.x Snapshot

The `test/bins/android/first` snapshot hash `f91b8b03bf7f30a5e983fd19b23d978d`
was labelled Dart `2.18.2` (the `libflutter.so` next to it says so), and the
`2.18.2` profile had been bent to fit it: ObjectHeader tags and a `3.9.2`-shaped
CID table. Even so every class cluster failed past the strings, and `-c` fell
back to string scraping. The `libapp.so` is a plain Dart program
(`file:///home/axelle/xor.dart`) serialized in the Dart 3.x format: the
parser's `< 3.0.0` gates add fields the snapshot does not have. With the
`3.4.0` profile all 47 isolate clusters fill and 506 classes, 19 libraries and
1373 functions come out, including the app class `Xor`. The hash now maps to
`3.4.0`; the exact release is unknown and no public list carries the hash.

The `2.18.2` profile is back to SDK-derived values (`CID_SHIFT1`, the `2.18.0`
CID table: the `2.18.0` and `2.18.2` tags have the same `class_id.h`).

Serialized-cluster CID extraction must go through `dart_cid_from_tags()`.
Serialized snapshots use
three encodings: a raw 32-bit CID through Dart 2.13, a CID shifted left by one
through Dart 3.3, and the ObjectHeader bitfield from Dart 3.4 onward. Keeping the
formula in one helper prevents cluster parsers from silently disagreeing. Raw
heap objects are a separate tag domain: data-image strings, fields, functions,
and InstructionTable backing objects always decode CID bits 12..31 from their
ObjectHeader, even when the surrounding serialized cluster stream uses
`CID_SHIFT1`.

On the iOS fixtures (`test/bins/ios/Runner.app` and `AuthPass.app`), the
snapshot has no compressed pointers; AuthPass uses `CID_SHIFT1` (Dart 3.2.5)
and Runner uses `OBJECT_HEADER` (Dart 3.4.3). The legacy class loop's fixed-u32
tag read was only the first bug. Production snapshots serialize all cluster
alloc records before all fill records, so interleaving alloc/fill parsing can
never stay synchronized.

The zero-hash synthetic field snapshot is a deliberate exception to the iOS
tag rule. Its compatibility format stores each cluster tag as a fixed
little-endian object-header `u32`; for example, `0x0005e000` encodes CID 94.
Reading that word with `cs_read_tagged32()` produces CID 1 and consumes only two
of its four bytes, desynchronizing every later cluster. Keep fixed-width reads
confined to the existing `synthetic_legacy_parse` predicate and use tagged
reads for real legacy snapshots.

The modern two-pass walker now handles both tag styles and both compressed word
sizes. The old iOS path additionally required these layout corrections:

- `CID_SHIFT1` uses bit 0 as the canonical flag.
- Dart 3.2/3.8 `FunctionType` fill is six references, one byte of flags, a
  serialized `uint32_t` packed parameter count, and a serialized `uint16_t`
  packed type-parameter count. Both integer writes go through Dart's tagged
  `BaseWriteStream::Raw` encoding rather than occupying fixed byte widths.
- `Instance::NextFieldOffset()` is one compressed word when cws=8 and two when
  cws=4. Each unboxed machine-word field is emitted as two serialized 32-bit
  chunks in both modes.
- ROData alloc values are cumulative image offsets in object-alignment units;
  the associated string bytes are not in the fill stream.
- A later unsupported ObjectPool fill must not invalidate already decoded Code,
  Function, Class, PatchClass, and Library fills.

With those fixes, AuthPass resolves VM/isolate ROData string refs and maps
35,928 semantic code-slot names. It recovers
`_RawSecureSocket._secureHandshake`, both bad-certificate registration methods,
and `_RawSecureSocket._onBadCertificateWrapper` at `0x3199d4`. Runner resolves
its VM and isolate ROData through the same path and maps 7,271 slots. Keep matching
stable name substrings because numeric Dart private-name suffixes vary by
snapshot.

Finally, a loader-generated Mach-O name such as `func.003199d4` is a fallback,
not a higher-quality source. RBin names must not overwrite a semantic name
already joined from `Code.owner -> Function -> String`.

## Dart SDK Stable Tag Refresh

Running `scripts/update-dart-version --sync-stable-tags --min-version 2.10.0`
against `dart-lang/sdk` found 118 stable numeric tags from `2.10.0` through
`3.12.2`. In expanded form those tags collapse to 19 range profiles and 61
distinct hashes. The duplicate-hash aliases all had matching CID signatures, so
a hash can still map to one representative version without losing CID
correctness for explicit version overrides.

Every profile now matches the inference rules; the old `2.18.2` exception
came from the misattributed `first` fixture (see above).

The previous sync parser did not understand Dart `3.12.x`'s `CLASS_ID_LIST`
macro form and emitted an empty CID table for `3.12.0+`. The parser now expands
that macro form; Dart `3.12.x` floors to the same modern CID family as `3.9.x`
(`String=93`, `ObjectPool=23`, `NumPredefinedCids=175`).

Older tags `2.10.0` through `2.14.4` do not contain `runtime/vm/app_snapshot.cc`
or `runtime/vm/app_snapshot.h`. The generator reports those missing hash inputs
and computes the MD5 from the files present in that tag, matching the existing
script behavior for local SDK checkouts.

## ObjectPool Xrefs Should Resolve From Serialized PP Data

`bin/r2flutter -p` reports a reconstructed PP map address derived from the
serialized ObjectPool payload physical offset plus the current binary base.
That address is useful after the `-r -p` script maps a malloc-backed ObjectPool
image and sets `anal.gp`/`x27`, but it should not be required for xref recovery.
The r2 setup script must clear `anal.roregs` before `dr x27=...` and then
restore `anal.roregs=x27,gp,zero`; otherwise radare2 refuses to update `x27`
when it is already marked read-only.

For xrefs, prefer resolving collected PP offsets against the serialized
ObjectPool fill payload (`DartPpInfo.paddr` / `source_addr`) and then walking
reachable metadata refs to the real serialized string payload address.

It is isolate string-cluster ref `6433` (`payload=0x47d3e`, length `39`). A full
ObjectPool/code xref scan found code-to-string xrefs for nearby serialized
strings, but no code-reachable ObjectPool path to ref `6433`. Treat that as
"present in the snapshot string cluster" rather than a proven code reference
until another metadata container or instruction pattern links to it.

## Performance: `-p` was CPU-bound on per-byte IO and RBin string scanning

`bin/r2flutter -p` (and every cluster-stream walker) used to burn ~100% CPU for
several seconds on large `libapp.so` / `App` images. Two bottlenecks:

1. `read_mem()` issued one `r_io_read_at()` through the full radare2 IO stack
   (banks, caches, interval trees, mmap seek/lseek) for *every byte*, because
   the cluster stream decoders (`cs_read_u8`, `cs_read_ref_id`,
   `cs_read_tagged32/64`, `cs_read_unsigned`) read one byte at a time while
   walking the whole `modern_parse_cluster_meta` stream twice. `read_mem()` now
   keeps a forward-sliding 1 MiB window cache in `DartCtx`, collapsing millions
   of IO calls into a handful. It is scoped to a single command invocation and
   released in `dart_obf_fini()`. The window is only served when the whole
   request is contained in it; a windowed refill that fails (e.g. near the end
   of a mapped region) falls back to an exact read, so semantics are identical.

2. `r_core_bin_load()` in the standalone tool ran RBin's `string_scan_range`
   over the entire binary at load time (the single largest profile entry).
   r2flutter never consumes RBin's string list — it has its own Dart-aware
   string extraction — so the CLI now sets `bin.strings=false` before loading.
   The r2 core plugin path is left untouched (it runs inside the user session).

Net effect on `test/bins/android/mafia/libapp.so` (14 MB): `-p` dropped from
~2.6s to ~0.05s (~50x), with byte-identical output across all actions and the
whole custom testsuite still green. The shared read cache also speeds up the
heavier `-x`/`-z` walkers.

## AuthPass iOS TLS wrapper behavior

`test/bins/ios/AuthPass.app` uses Dart 3.2.5 with `CID_SHIFT1` tags. Its
`_RawSecureSocket._onBadCertificateWrapper` differs from the Android SSL test
fixtures: the normal path loads the app-provided callback, calls it indirectly
with `blr x2`, and returns the callback result unchanged. The Dart true/false
singletons are still recoverable from the nearby handshake/schedule-filter
cluster (`x22 + 0x20` is true, `x22 + 0x30` is false), so the same AArch64 entry
patch (`add x0, x22, 0x20; ret`) is valid when the goal is to force acceptance
at the Dart bad-certificate wrapper boundary.

## PP-relative string comments in r2 disassembly

`r2flutter -AAA` must account for shifted ARM64 PP-base materialization such as
`add x2, x27, 0x18, lsl 12`. radare2 may print this as `lsl 12` without a `#`.
If the shift is ignored, the analyzer records `PP slot +0x470` for a following
`ldr x2, [x2, 0x458]` instead of the real `PP slot +0x18458`, so ObjectPool
string resolution cannot attach the expected string comment.

The analysis pass now accepts both `lsl #N` and `lsl N`, builds a direct
ObjectPool string map, and annotates PP-relative string loads. On
`ssl_test2/libapp.so`, the blutter-comparable check is:

```sh
r2 -q -e scr.color=0 -e bin.relocs.apply=true \
  -c 'r2flutter -AAA' \
  -c 's 0x9da730' \
  -c 'pd 16' \
  -c q ssl_test2/libapp.so
```

The key instruction should now include:

```text
0x009da744 ... ldr x2, [x2, 0x458] ; ... "premium" ; dart: PP slot +0x18458 string "premium"
```

### PP string comments: resolver and analysis cost

The first implementation initialized `ModernRefResolver` for a direct
ObjectPool string lookup. That resolver also allocated ref-to-cluster,
class/library/function, flags, and code-index tables and walked unrelated
metadata fills. A direct PP string lookup only needs `string_ref -> value` and
`string_ref -> payload address`, so `ModernDirectStringResolver` now owns just
those two arrays. It still loads VM base strings when resolving an isolate
snapshot, because isolate ObjectPool entries may reference canonical VM strings.

PP offsets are local to one ObjectPool. Isolate and VM maps must therefore not
be merged: the isolate ObjectPool is authoritative, and the VM ObjectPool is
only a fallback when no isolate pool can be decoded. Merging both can attach a
valid VM string to an unrelated isolate PP offset.

On uncompressed iOS snapshots, string clusters may use `ROData` allocation and
have no serialized fill payload. Their direct refs are resolved from the data
image object, with the string payload at `object_addr + 16`. This is why Runner
previously decoded a PP entry as `resolved_kind=string` but could not print its
value or annotate its load.

The instruction scan no longer requests OPEX JSON and reparses it once per
instruction. It asks r2 for `R_ARCH_OP_MASK_VAL` operands and uses the decoded
register/immediate values directly. ARM64 memory operands still use the already
generated mnemonic for the base/displacement because the current ARM backend
does not reliably set `RArchValue.memref`. ESIL is not useful in this hot path:
it costs more to generate and execute, and tagged-object PP entries contain no
runtime heap pointer in the serialized synthetic image. ESIL can propagate
`x27 + offset`, but it cannot reconstruct the missing object pointer; the
snapshot ref table remains the source of truth.

On the local fixtures this reduced `r2flutter -AAA` from about 1.61 s to 1.57 s
for Android `first/libapp.so` and from about 11.06 s to 10.43 s for iOS Runner,
while Runner gained 2,355 PP-string annotations that the old path missed.

## Parser naming and argument discipline

Public entrypoints keep the `dart_` namespace but use short subject/verb names:
`dart_pool_scan ()`, `dart_pool_dump_pool ()`, and `dart_dumper_dump_r2 ()`.
They should describe the operation without repeating implementation detail such
as "effective", "embedded", or "for radare2".

Private modern-snapshot helpers use the `modern_` prefix and compact terms that
are already established in the parser: `pp`, `strref`, and `sb` (snapshot
base). Do not export those helpers through `include/r2flutter/`; keep their
types and declarations in `dart_pool_parse_priv.h`.

Do not add argument-bundle structs merely to shorten a signature. First remove
inputs that the context or the request already determines. For example,
`dart_pool_scan ()` derives its base from `DartCtx`, `modern_build_pp ()`
derives the matching snapshot base from its cluster range, and the modern fill
callback derives its fill specification from the walker. This removed duplicate
arguments while retaining explicit parser state and ownership.

## radare2 released-version compatibility

The class metadata API changed after radare2 6.1: current git uses nested
`RBinAttr` members and adds `R_BIN_ATTR_MIXIN` and `R_BIN_ATTR_LATE`, while
6.1 stores the corresponding class, field, and symbol metadata directly.
Gate the enhanced metadata path on `R_BIN_ATTR_MIXIN`.  The fallback must keep
the older direct members (`instance_size`, `size`, `offset`, `kind`, and symbol
`size`) and emit the older `ic+` argument form.  This lets package builds use
released r2 versions while git builds retain the richer attributes.

The same gate applies when reading existing symbols: use `sym->size` on the
released API and `sym->attr.size` on the newer one.

Current git r2 derives a class-field offset from the command address.  Emit
field declarations as `'@0x<offset>'ic+Class..field <type>` rather than an
`offset=0x<offset>` attribute (or a trailing `@` modifier).  This keeps the
address separate from `ic+`'s metadata arguments and works for both script
emission and direct core-command application.
## Snapshot Header Fields Are Versioned Data

The clustered header after the feature string is not a stable five-value
tuple. Dart 2.10 writes four fields; 2.12-2.13 add a separate canonical-cluster
count; 2.14-2.15 carry a field-table length but no instruction-table data
offset; 2.16-2.17 write six fields; and 2.18+ use the modern five-field
`num_base_objects`, `num_objects`, `num_clusters`, `instructions_table_len`,
`instructions_table_rodata_offset` layout.

The parser must select the ordered header schema from the snapshot hash before
locating the first allocation cluster. Treating every header as the modern
five-field form consumes a cluster byte on 2.10, starts before the final header
field on 2.16-2.17, and mistakes the canonical-cluster count for the total on
2.12-2.13.

## Snapshot Reference IDs Changed in Dart 2.18

Dart 2.10 through 2.17 serialize object references with the same little-endian
seven-bit unsigned integer used for counts and lengths. The last byte has its
high bit set. Dart 2.18 introduced `ReadRefId`: seven-bit groups are accumulated
in big-endian order, the terminal byte is interpreted as signed, and 128 is
added to the result.

All cluster reference reads must use the snapshot profile's reference codec.
For example, Dart 2.17 encodes reference 300 as `2c 82`; interpreting those
bytes with the newer codec produces a different reference and can silently
misalign subsequent object fields.

## ObjectPool Entries Have Three Bit-Packing Eras

The ObjectPool cluster itself does not need separate parser implementations.
r2flutter's normalized pool-entry model remains useful, but the byte-to-model
translation must be selected independently from other legacy cluster rules.

Dart 2.10 through 3.1 put the entry type in bits 0-6 and patchability in bit 7;
type 0 is a tagged-object reference and type 1 an immediate. Dart 3.2 retains
that bit width but swaps those two type values. Dart 3.3 and later use the
modern layout: a four-bit type, bit 4 patchability, and bits 5-7 snapshot
behavior. A broad Dart-2-versus-Dart-3 check therefore misdecodes 3.0-3.2 and
may skip a serialized payload, shifting every following pool entry.

## Code Cluster Framing Has Independent Transitions

Code allocation and fill cannot be keyed only to a broad legacy flag. Dart
2.10-2.13 allocation writes the main count followed directly by the deferred
count. Dart 2.14 and later add a state word for every main and deferred Code.

The fill has seven object references through Dart 2.16 and six from Dart 2.17
onward. Dart 2.10-2.15 also put an instruction text-offset delta before each
main Code's payload info. Dart 3.13 adds two cluster-level references before
the per-Code records. These fields are profiled separately so a format change
in one dimension does not imply a change in another.

r2flutter keeps its existing normalized Code and instruction-table model. The
profile is applied while framing the Code stream and while recovering Code
owners; DAE's Dart 2.18 negative fill adjustment is intentionally not copied,
because it compensates for drift in DAE's own generic fill walker rather than
a serialized SDK field.

## Dart 3.13 Uses One Combined Snapshot

Dart 3.13 replaces the separate VM and isolate AOT snapshots with one full
snapshot (`kind=2`). Its exported symbols are `_kDartSnapshotData` and
`_kDartSnapshotText`. r2flutter stores those addresses in its existing isolate
slots internally so the parser APIs remain compatible, but reports a single
`Combined` snapshot and does not invent VM addresses in user-facing output.
Unknown hashes begin on the newest split-snapshot compatibility profile;
otherwise merely adding a 3.13 profile would silently reinterpret older dev
builds as combined snapshots. Exact hashes and explicit overrides are positive
evidence for the new topology. Structural probing can upgrade an unknown
`kind=2` snapshot to the single-snapshot profile only when discovery found one
data snapshot and the complete cluster stream validates.

The same release changes three cluster details independently: Class allocation
becomes a single fixed-size count, Code fill gains two leading references, and
Closure becomes variable-sized with an allocation length followed during fill
by one unsigned value, three fixed references, and that many variable
references. The Class nullable-field bitmap is omitted only for synthetic
top-level class IDs. That offset is itself versioned: `1 << 16` through Dart
2.18 and `1 << 20` from Dart 2.19 onward. Applying the newer threshold to a
2.18 snapshot, or the older threshold to 3.13, shifts subsequent fills for
ordinary high class IDs.

Keep partial cluster summaries when a fill is truncated. Earlier clusters are
still useful, while the failing cluster is marked `failed` and later clusters
remain `not_parsed`. This is more informative than rejecting the whole snapshot
and makes malformed-input behavior explicit to JSON consumers.

## Class Records Carry More Than Display Names

The modern Class fill's 13 references include the name at index 0, library at
index 7, and super Type at index 9. The following tagged values include the
class ID, instance size, next-field offset, type-argument offset, and type
parameter count. A nullable-field bitmap follows for ordinary classes but is
absent for synthetic top-level classes.

r2flutter keeps byte-based sizes and offsets in `DartClassInfo`, matching its
existing field and RBin APIs, while retaining the raw class ID, library and
super-Type references, and bitmap. The super-Type reference is not stored in
the older `super_class_ref` slot: that slot denotes a resolved Class object,
whereas the serialized value points to a Type object. JSON exposes both forms
without conflating them. A failed Class fill is discarded atomically, so a
truncated bitmap cannot leak partially initialized class metadata.

## Snapshot Values Are Best Resolved On Demand

DAE eagerly retains every serialized Instance, Array, Map, and Set. r2flutter
already resolves ObjectPool entries and inspects runtime heap addresses, so an
on-demand graph keyed by snapshot reference fits better: it avoids permanent
memory proportional to the whole snapshot and lets both `pp+offset` and
`ref:N` use the same inspector. Nodes cache their decoded fields during one
inspection. Rendering stops at cycles, a fixed recursion depth, and 128
children, while retaining the serialized collection length and truncation
status.

Array fills contain their length again, followed by a type-arguments reference
and element references. Modern Map and Set fills use five references:
type-arguments, hash mask, backing data Array, used-data count, and deleted-key
marker. Instance fills start with one cluster bitmap. Reference fields consume
one reference ID; bitmap-marked unboxed fields consume two tagged 32-bit
halves. The number of header words is `8 / compressed_word_size`, so it must
not be copied from DAE's fixed 64-bit profile assumptions.

Uncompressed snapshots store strings in the read-only data image rather than
the cluster fill. Recursive value inspection therefore has to enrich its
reference resolver from the matching snapshot's data image; otherwise iOS
graphs retain string references but incorrectly report their values as
incomplete. A truncated fill still produces a node with `complete=false` and
no partially trusted edges, and an invalid reference is reported as
`out_of_range`.

## Unknown Hashes Need Structural Evidence Before Layout Selection

The existing unknown-hash handling remains the safe final fallback, but it is
not enough to select a historical or single-snapshot layout. Snapshot discovery
now reads the invariant outer envelope (magic, bounded total length, kind,
32-byte hexadecimal hash, and terminated feature string) without first
guessing a versioned inner header. This avoids a circular dependency where the
fallback profile determines which unknown snapshots can be discovered.

For an unknown hash, r2flutter tries built-in profiles with the discovered
split/combined topology. Each candidate must decode a sane versioned header,
parse every allocation and fill cluster without drift, assign contiguous
reference ranges, stay within the declared snapshot extent, and finish at
exactly `num_objects + 1`. Structurally valid candidates are scored using the
same useful semantic signal as DAE: four times the Function count plus Class
and Library counts. Equal scores retain the earliest compatible range-start
profile, because the bytes prove a wire-layout family rather than an exact SDK
release; the displayed `~<version>+` is therefore an honest lower bound.

Unlike DAE, r2flutter validates the primary application/isolate snapshot rather
than requiring both VM and isolate fills. Its modern walker models the
application metadata needed by r2flutter but does not claim complete support
for every VM-only cluster found in Android snapshots, so making VM fill success
mandatory would reject otherwise clean candidates. A real Android Dart 3.9
snapshot narrows to the 3.9-3.12-compatible family, an iOS Dart 3.4 snapshot
narrows to the 3.4-3.5 family, the legacy fixture uniquely selects 2.17, and a
combined fixture selects the 3.13 family.

Malformed fills never replace the initial compatibility profile. Explicit
version/hash overrides and exact known hashes also bypass the probe, preserving
deterministic user control and fast known-version behavior. Verbose mode reports
candidate validity, scores, the selected range start, or the reason the parser
kept the fingerprint fallback.

## Keep Snapshot Fixtures Inside radare2

Small serialized snapshots can live directly in r2r records as `malloc://`
files populated with `wx`. For tests derived from real binaries, `o: $s` makes
an in-memory copy of the current file; subsequent `wx` or `wv8` commands mutate
that copy without touching the fixture on disk. Open real inputs with `-n` when
the test depends on physical offsets, and patch every occurrence that the old
whole-file replacement changed.

`o:` copies from the current seek, so seek to `0` before cloning a complete
mapped image. It creates and selects the malloc descriptor before filling its
bytes; after changing executable metadata, use `ooi` to parse the completed
in-memory image again. Plain `ob` only lists or selects an existing bin object
and leaves a clone without section or symbol information. For fat Mach-O, a
normal bin load maps the selected thin slice at virtual address zero, which
lets the stripped-discovery test clone and patch the slice without a temporary
file or a Python Mach-O rewriter.

r2r starts radare2 with `-NN` and `R2_NOPLUGINS=1`, so core-plugin tests must
load the local `core_flutter` library explicitly with `L`. Tests try the native
`.dylib` and `.so` names to remain portable. JSON-path (`~{path}`) and gron
(`~{=}`) filters replace most Python extraction pipelines and keep expected
output focused. Empty command output followed by `~{=}` exposed a radare2
console bug: the empty-buffer guard covered JSON formatting but not gron mode,
allowing `r_json_parsedup` to receive NULL. The guard and its `cons_grep`
regression test live in the sibling radare2 tree.

On macOS, a core plugin built with `-undefined dynamic_lookup` must resolve
radare2 APIs from the host process. Linking `R2_LIBS` as well can load a second
installation's `libr_*` dylibs when their install names point at another
prefix. The ABI number can still match while host structures cross library
instances, producing hangs or crashes in parser-heavy commands. The Darwin
plugin target therefore leaves radare2 symbols unresolved; Linux continues to
link the libraries reported by `r2 -H R2_LIBS`.

## Dart 3.13 Serializes Base Objects In Early Clusters

With the VM snapshot gone, Dart 3.13 no longer registers the VM singletons
(`empty_object_pool`, `empty_descriptors`, `empty_var_descriptors`, the
preallocated errors, ...) as base objects. `Serializer::CreateEarlyClusters`
writes them as ordinary clusters at the start of the combined snapshot, so a
real 3.13 app reports only a handful of base objects and its first clusters are
one-object Mint, ImmutableArray, ObjectPool, PcDescriptors, CompressedStackMaps
and LocalVarDescriptors clusters. The tiny synthetic fixtures never exercised
this; the first real 3.13 app (an iOS AuthPass build) desynced at cluster 5 and
left the global ObjectPool (cluster 1121) `not_parsed`, so `-p` reported
"PP not resolved".

Three cluster types gained serializers in 3.13 and had no CID kind here:

- `LocalVarDescriptors` (always `CompressedStackMaps + 1`): alloc is a count
  plus one entry count per object (the same shape as the 3.13 Closure alloc);
  fill is the entry count, one name ref per entry, then per entry four
  `Read<int32_t>` values (index_kind and three token positions) and one
  `Read<int64_t>` scope id. It is not an inline-bytes class, so widening the
  PcDescriptors..CompressedStackMaps RO-data window would be wrong.
- `ApiError` (`LanguageError - 1`): fixed-size alloc, fill is one ref.
- `UnwindError` (`UnhandledException + 1`): fixed-size alloc, fill is one ref
  plus a bool.

Those offsets hold for every class_id.h from 2.10 to 3.13, so the kinds were
added to all CID tables. Older serializers never emit these clusters.

The early empty ObjectPool also means "the first ObjectPool cluster" is no
longer the global pool. Pool walkers must skip zero-length pools instead of
stopping at the first pool they see.

## -AAA Scaling On Large Snapshots

A 37,863-function Dart 3.13 iOS app took 19 minutes in `r2flutter -AAA`; three
independent costs grew with the snapshot size. The fixes below brought it to
36 seconds with byte-identical flags, comments, xrefs, functions and
signatures.

- `read_mem` kept a single 1 MB window. `modern_load_rodata_strings`
  alternates between a cluster alloc stream and the RO data image megabytes
  away, so every string refilled the window twice (1 MB `read` plus the
  `0xff` fill `r_io_bank_read_at` does first). The cache now keeps four
  windows with LRU eviction. It also lives behind a pointer: `DartCtx` is
  copied by value (`flutter_model_load`, `dart_recovery_model_load`), and the
  old inline address fields went stale when a copy refilled the shared buffer.
  A failed refill now drops the window, because the failed read has already
  overwritten its buffer. `-f` went from 12.4s to 0.5s.
- `afs` stores a prototype through `r_anal_save_parsed_type`, which calls
  `r_anal_remove_parsed_type` for each type the parsed C declares. For an
  existing name that sorts and scans the whole type database, although
  `r_type_del` has already removed every key of a function type. Names repeat
  a lot: anonymous closures, and names the C parser cuts at `:`
  (`...dyn:call` is stored as the type `call`). The signature pass now parses
  the prototype with `r_anal_cparse` and `r_type_del`s those names first, so
  `afs` returns early.
- With `anal.trycatch` enabled (the radare2 6.2.2 default) every `af` walks all
  flags twice looking for `try.<addr>.catch|filter`. After -AAA creates its
  flags that is O(flags) per function. r2flutter disables the option around
  its `af` loops when no `try.` flag exists, which cannot change the result.

Two existing behaviours surfaced while checking equivalence and are kept as
they are: a second function with an already used name cannot be renamed by
`afs`, so it keeps no signature while the type of the first one is replaced;
and prototypes whose name contains `:` are parsed as a label, giving them a
shortened type name and a garbled return type.

## PP-slot comments: resolve inline and add xrefs

Task: after `r2flutter -AAA`, the disassembler showed many bare
`dart: PP slot +0x..` comments. Those slots resolve fine with `r2flutter -O
pp+0x..` by hand, so the analysis should inline what the slot holds (and add a
real xref) instead of leaving a hacky offset.

Reproduction (`test/bins/ios/.../App`, Dart 3.13, cws=8): `r2flutter -AAA` then
`CC*`. Before: string slots were inlined, but tens of thousands of slots stayed
as bare `dart: PP slot +0x..`. Decoding a sample with `-O` showed ~23% were
`code`/`function` refs (navigable!), the rest `canonical_set`/`instance`/
`type_arguments`/`array`/`native_function`/..., and ~1% strings whose bytes are
unrecoverable (`complete=false`, which `-O` cannot show either).

Root cause: `flutter_process_pp_load` only consulted the string-only
`pp_strings` map, so any non-string slot fell through to the bare comment, even
though the `-O` decode engine (`modern_resolve_pool_entry`) resolves every kind.
Fix: the new `modern_collect_direct_pool_refs` walks the pool once and reports
each entry's `{kind, name, cid, code_index, value_addr}`. The analysis builds a
pp_off->ref map plus a `code_index -> entrypoint` map from the instruction
table, then:
- string slot: inline the value (unchanged),
- function/code slot: comment with the resolved name and add an xref to the
  entrypoint (CALL for `blr`, DATA otherwise),
- any other slot: label it with its kind so no slot is left as a bare offset.

Tested in `test/db/cmd/pp-slot-resolve-ios` against the committed Runner and
AuthPass App binaries.

## PP-slot comments: fix the mis-identification of loaded pool values

With slots now resolved, the "maybe PP is not properly identified" note turned
out to be a real register-tracking bug. The tracker set `has_pp_off` on the
*destination* of a pool load, so a later `[dst, field]` deref was read as
another pool slot. The classic case: `ldr x30,[x27,0x18]` (loads a Code object)
then `ldur x30,[x30,7]` (extracts the entry point) produced a bogus
`PP slot +0x1f` (0x18+7), and the following `blr x30` reported
`indirect call via PP+0x1f`. Fixes:
- a loaded value is an object, not a PP pointer: `pp_load` tags the dest with
  `has_pp_slot`/`pp_slot` (the slot it came from), never `has_pp_off`;
- `flutter_process_pp_slot_deref` propagates that taint across the Code
  entry-point deref so the `blr` names the real slot (0x18) and can xref it;
- a hard invariant guard: valid slots live at `(index+2)*word_size` with
  `modern_target_word_size()==8`, so any computed `pp_off & 7` is a
  tagged-object field/unbox deref, not a pool access, and is rejected outright.

Result (task AuthPass binary, Dart 3.13): bare PP slots 72900 -> 1144 (the
residual are all word-aligned `complete=false` strings `-O` cannot resolve
either), bare indirect calls 1178 -> 1, ~150 misaligned `+0x..7` bogus comments
-> 0, and 64439 slots now carry a kind/name plus xrefs. Verified on iOS (Dart
3.13/3.2.5, cws=8) and Android (w0rdle, Dart 2.18, cws=4): 0 misaligned on both.

## Expose the ObjectPool as r2's global pointer (anal.gp) in r2flutter-A

x27 (PP) is the only Dart reserved register with a *static* address: the
ObjectPool lives in the snapshot, so we know its base. `r2flutter -p -r`
already emitted `e anal.gp=<base>` / `dr x27=<base>` / `e anal.roregs=...`, but
the analysis command never set them, and the `-R` script had a dead
`dr x27=\`e anal.gp\`` that depended on an unset value. `r2flutter -A` (every
depth) now calls `r2flutter_setup_pp_gp`, which seeds `anal.gp` with the pool
base, `anal.gpseed=x27`, `anal.roregs=x27,gp,zero` and an `f PP` flag, so plain
r2 analysis/ESIL resolves `[x27, off]` pool loads consistently.

Gotcha worth remembering: `dart_resolve_pp_info` populates the context read
cache (`ctx->rmem`) and can leave a stale layout pointer. `dart_app_new_from_core`
copies the `DartCtx` by value (`memcpy`), so resolving on the live session
context and then running the analysis double-freed that cache (SIGABRT after
"Loaded N functions"). The setup resolves on a shallow copy with its own
`rmem`/`layout` and frees only what it allocated, leaving the session context
pristine. x22 (NULL_REG) and x26 (THR) are runtime pointers with no static
address, so they are documented/annotated, never seeded as anal.gp.

## Annotate the NULL_REG (x22) null/true/false idioms

x22 is Dart AOT's `NULL_REG`, caching `Object::null()` program-wide (a sibling
of PP, not part of it). The VM lays null/true/false out as adjacent heap
objects (`runtime/vm/pointer_tagging.h`): `true = null + 4*word_size`, `false =
null + 6*word_size`. On arm64 AOT the object-alignment word is the 8-byte
target word regardless of pointer compression, so the offsets are a constant
0x20 / 0x30 on every Dart version - verified on cws=8 (AuthPass, Dart 3.13/3.2.5)
and cws=4 (w0rdle, Dart 2.18). The `-AAA` scan now annotates:
- `add d, x22, #0x20` -> `dart: true`, `#0x30` -> `dart: false`,
- `mov d, x22` -> `dart: null`,
- `cmp r, x22` -> `dart: compare with null`.

This is exactly the primitive the FatalSec talk's Frida bypass keys on
(`add x0, x22, #0x20` = "return true" from the certificate-pinning wrapper).
Verified count on AuthPass: ~6k true, ~7k false, ~31k null, ~23k null-compares.
x26 (THR, the thread register with a large fixed-offset table of runtime stubs)
is the natural next target but is version-specific and left as a follow-up.

## Apply data-image string references so axt resolves pool strings

A string loaded only through a const data structure (e.g. a `Uri` or a list of
endpoints) is never loaded by a `ldr [x27, off]` in code, so the -AAA scan,
which only walks disassembled functions, created no xref for it. `axt
0x<string>` came back empty even though the string is clearly used. Example
(an Android app): `https://pss.aakredit.in/` at 0x76a97 is referenced from a
const object at 0x13a945 in `.rodata`; the scan never visits `.rodata`.

The reference was already recoverable - `r2flutter -z`/`-xz -r` lists each
reliable ObjectPool string with its reference sites (`DartStringRef.source_addr`,
including data-image addresses) and emits `ax <string> <source>` - but only as a
script that nothing applied, and -AAA never ran it. -AAA now calls
`dart_pool_apply_xrefs`, which walks `dart_pool_extract_pool_strings` and sets a
real STRN xref from every `source_addr` to the string, so `axt` resolves
pool-referenced strings that no instruction loads directly (4195 such xrefs on
that app).

Gotcha: `-xz` resolves to the strings action (`z`), not xrefs (`x`) - the `ax`
lines come from `dart_pool_strings.c` (string references), not
`dart_pool_extract_xrefs` (which only yields metadata refs with no source
address). The apply runs on a shallow DartCtx copy with its own read cache for
the same reason as `r2flutter_setup_pp_gp`: the scan has already mutated
app->dctx, and extraction needs the pristine state the standalone command sees.

## String dump config (`r2flutter.str.*`)

`r2flutter.str.limit`, `.minlen`, `.maxlen` and `.filter` replace the old
hardcoded `DART_STRING_SCAN_LIMIT` (50000). The defaults are unlimited/empty:
no test sample reaches 50k carved strings (mafia ~41k in 0.7s), and the carved
regions are already capped by `DART_SNAPSHOT_SCAN_MAX`/`DART_DATA_IMAGE_SCAN_MAX`.
minlen/maxlen/filter only filter what `-z`/`-zz` print, because the carved list
also feeds enum recovery and string-ref population. `str.limit` caps printed
matches and only stops the `-zz` carving early (`ctx->str_scan_limit`) when no
filter is set; otherwise the scan would stop before reaching the matches.
Careful: `r_regex_check` returns `r_regex_exec` as-is, i.e. **false on match**;
compare `r_regex_exec (rx, s, 0, NULL, 0) == 0` explicitly.

## x86-64 Dart AOT support in the register scan

A Flutter app built for Android x86_64 ships an ELF with `e_machine = x86-64`,
and its Dart AOT code is x64, not arm64. The register-tracking scan was
arm64-only, so on x64 it found 0 PP refs: `axt` on a string showed only the
data-image ref applied by -AA, never the code that loads it.

The x64 Dart ABI differs: PP is `r15` (not x27), THR is `r14`, there is no
NULL_REG (the x22 true/false/null trick is arm64-only), r2 types a memory
`mov` as MOV rather than LOAD/STORE, and - the subtle part - `r15` carries the
heap tag, so a `[r15, off]` instruction offset is one less than the
collector/arm64 slot offset (`sr->source_addr = pp_base + pp_off` uses the
collector offset). Changes:
- `flutter_reg_index` maps x64 register names; `flutter_reg_is_pp` adds r15.
- the mem-operand parser accepts `[r15 + off]` alongside `[x27, off]`.
- x64 `mov reg,[mem]` / `mov [mem],reg` are reclassified to LOAD/STORE via an
  effective op type so the pool-load logic runs.
- the `(pp_off & 7)` alignment guard is dropped: it assumed arm64's even PP
  base and rejected x64's tagged-base odd offsets; the has_pp_slot fix already
  prevents the field-deref it guarded against.
- every pool load emits a code->pool-slot xref (pp_base + off), the "link code
  to the PP table" that was missing on both arches.
- on x64 the heap tag (+1) is added back to get the canonical slot offset, so
  the code xref lands on the same slot the string ref targets, pool strings
  resolve inline, and a real code->string xref is emitted.
- `anal.gpseed`/`anal.roregs` are seeded with r15 on x64, x27 on arm64.

Result on an Android x86_64 app: 0 -> 36467 PP refs, and `axt 0x76a97` shows
`method.DioManager.initParams ... mov rax, [r15 + str.https:__pss.aakredit.in_]`
with the value inlined. arm64 is unchanged (27388 PP refs on w0rdle, 0
misaligned). Not yet handled: the x64 ObjectPool *slot* decoder (`-O pp+off`)
still misreads compressed pool pointers, so a slot that the collector did not
already resolve stays a bare offset; and there is no committed x86_64 test
fixture.

## Dart 2.19 Type fill must not consume the legacy combined byte

The Flutter 3.7.12/Dart 2.19.0 snapshot hash
`adb4292f3ec25074ca70abcd2d5c7251` exposed a one-byte fill-stream drift:
`r2flutter -HHH` stopped after the `TypeArguments` cluster and reported the
later ObjectPool as `fill_not_parsed`. Consequently `-AAA` could not build the
synthetic PP image or apply ObjectPool string xrefs; `axt 0x31903` for
`https://www.game250522linecfg.xyz` was empty.

The cause was treating all Dart 2.x `Type::ReadFill` records alike. Through
2.18 their three references are followed by `ReadUnsigned(type_class_id)` and
a one-byte combined nullability/type-state field. Dart 2.19 replaces that pair
with one `ReadUnsigned(flags)`. Consuming the obsolete byte desynchronizes the
rest of the fill stream. Keep the old rule only before 2.19; with the corrected
rule the ObjectPool reaches cluster 652, `-p` reconstructs 44955 entries, and
`r2flutter -AAA` applies 11560 graph xrefs, including an `axt` result for
0x31903.

## Code xrefs need discarded instructions and correctly shifted PP offsets

The Dart 2.19 sample above has 29622 instruction-table entries, but only 7545
retained `Code` objects. `first_entry_with_code=22077` separates instructions
whose `Code` metadata was discarded from entries with retained metadata; it
does not separate non-executable stubs from application code. The VM writer
in `runtime/vm/app_snapshot.cc` orders discarded Code objects first. Both URL
loaders are in that prefix (IT indices 14623 and 15109).

An unlimited instruction-table extraction must use the table header's length,
not the clustered header's retained Code count. `-AAA` must collect all table
entrypoints in addition to named methods so these functions get basic blocks
and their PP loads are scanned. `has_code` still controls Code-index metadata
lookups; it must not decide whether instructions can be analyzed.

ARM64 decoders can return an already shifted `RArchValue.imm` for
`add x17, x27, 0x46, lsl 12`. Applying the text's shift to that value again
produces `0x46000000`, breaking the subsequent pool lookup. Read the unshifted
immediate from the instruction text and apply the shift exactly once.

Verified with `/tmp/mal/libapp.so` (identical to `libapp.so.noxrefs`):

- `0x85b028` in `fcn.0085afb0` loads `PP+0x46200` and now has a direct string
  xref to `0x73986` (`https://reg.gptreg0706.xyz`).
- `0x836f98` in `fcn.00836f4c` loads `PP+0x4e6c8` and now has a direct string
  xref to `0x31903` (`https://www.game250522linecfg.xyz`).

The unaligned `0x20022d` and `0x2086f5` sources are synthetic pool slots in
the serialized snapshot address range, not executable use sites. `-AA` keeps
those pool links; `-AAA` adds the instruction-to-string links. Regression tests
cover a cached discarded-Code table on Android, and real shifted PP loads on
Android w0rdle and iOS Runner without depending on the private samples.

## Dart 2.19 class metadata uses the modern fill walker

`-c` printed ~280 `size=0` classes for a Dart 2.19 Android sample because
`modern_can_extract_classes` only accepted `OBJECT_HEADER` (3.4+) snapshots.
The legacy class parser then failed on the first (unified `String`) cluster
and the string heuristic took over. The modern walker already handles
`CID_SHIFT1` (2.14-3.3) for `-H`, pools and xrefs, and the Class fill layout
(13 refs: name=0, library=7, super_type=9) matches 2.19 product snapshots.
Gating on `modern_supported` recovers 6914 classes, 1515 fields and 7398
methods on that sample.

## Class methods resolve entry points from InstructionTable slots

`Function` fills only carry a code index; `DartMethodInfo.entry_point` was
never set, so every class method printed `0x00000000` on all versions. The
index is the raw InstructionTable slot, not the `first_entry_with_code`
relative `DartInstructionTableEntry.code_index`. Slots below
`first_entry_with_code` belong to functions whose Code object was discarded
(`dwarf_stack_traces_mode`), but they still own real instructions, so they are
mapped too. On the 2.19 sample 22077 of 29622 slots are like that; `-f` used
to list only the 7545 Code-backed ones and now also gets the 4614 named
methods in the discarded range through `dart_app_merge_class_methods`.
InstructionTable names stay authoritative there: `dedup_instructions` makes
several methods share one body, so class-derived names only replace
placeholder (`func.*`, `method.fn_*`) names.

## Signed 64-bit varints use the 192 end-byte marker

`cs_read_tagged64` decoded the final varint byte as `raw - 64` instead of
`raw - 192` (`ReadStream::Read<T>` uses `kEndByteMarker`), adding
`128 << shift` to every Mint/Smi. Field offsets (`host_offset_or_field_id`)
came out as 128 + words, e.g. `_Closure._context` at `+0x428` instead of
`+0x28` on 64-bit, and the `SemanticsAction` const map key `tap` decoded as
129 instead of 1. `cs_read_tagged32` was already correct.

## ObjectPool instances can carry strings through their fields

`t/libapp_1.so` loads `PP+0x17200` at `0xfb4ae8`. The slot references
snapshot object 165628, a `Ubb` instance derived from `_Enum`; its string field
references object 33665 (`privilegedAccess`, payload `0xbcedf`). Blutter's
`pp.txt` confirms enum index 9 and the name at instance offset `0x10`.
A direct-String-only PP lookup consequently misses this use.

Analysis now collects direct strings and immediate string fields of pool
instances. `-AA` links the synthetic pool slot (`0x30a1b0` in this sample) to
the string, and `-AAA` links the loading instruction and adds a `contains
string` comment while retaining the `instance` label. Each slot can contain
multiple strings; they must not collapse to its first string field. This
analysis path stops at immediate fields rather than traversing metadata or
arbitrary object graphs.

Instance field counts include an eight-byte header expressed in compressed
words: two words on compressed Android snapshots, one on uncompressed iOS.
Using a fixed two-word header skips the enum name on iOS. The collector also
loads ROData strings for uncompressed snapshots and preserves VM base-object
strings. Regression tests use `Brightness.dark` in Android w0rdle and iOS
Runner to cover both layouts, pool xrefs, and instruction comments/xrefs.

PP resolution can initialize `ctx->layout` from a local stack buffer. Callers
that need to continue parsing after it returns must keep their own live
layout across resolution and free it afterward; otherwise the field-string
collector can silently miss all slots on either platform.

Instance fill offsets are indexed once per cluster while collecting strings.
Rescanning a cluster prefix for each PP slot makes large const collections
quadratic, even when only immediate fields are read.

## Reliable string extraction shares the PP instance-field collector

`-z` previously accepted only direct String ObjectPool entries, so it omitted
`privilegedAccess` even after analysis could recover its enum instance field.
Reliable extraction now uses the same direct-string and immediate-instance-field
collector as PP analysis. This also resolves uncompressed iOS ROData strings
and VM base-object strings through that collector.

Strings remain deduplicated by snapshot string reference. `-xz` distinguishes
`object_pool.entry` from `object_pool.instance_field`, recording the containing
pool entry and field index. Both reference kinds use the synthetic PP slot as
the xref source. The shared extraction makes the separate instance-field xref
pass redundant; `-AA` now applies the references from the extracted strings.
Regression cases cover the instance-only `AppLifecycleState.detached` name on
Android w0rdle and iOS Runner, plus a name (`dark`) reachable both directly and
through an instance to check that it is emitted once.

## Collection values propagate their strings into PP analysis

Android w0rdle `PP+0x5d0` and iOS Runner `PP+0x3d0` hold the ten
`PointerChange` enum instances. The value inspector decoded their names, but
the analysis collector rejected every collection before inspecting its
contents. The same restriction missed strings in map/set backing arrays.

The value collector now follows arrays, weak arrays, growable arrays, maps,
sets, and instances, while excluding Class/Function/type metadata. Map/set
storage adds an extra hop, so value traversal allows eight edges of depth
and at most 4096 reference visits per pool entry. Per-entry visited depths
stop cycles and allow revisiting a shared object reached by a shorter path.
Null references count toward the visit budget too.

Array and reference-object fill offsets are indexed once per cluster, as
instance offsets already were, to avoid repeatedly scanning array prefixes.
`-xz` marks strings reached through collections as `object_pool.collection`
and records their immediate leaf kind/index. `-AA` links their pool slots;
`-AAA` adds instruction xrefs and `contains string` comments while retaining
the collection's original kind. Regression fixtures cover both platforms and
cyclic arrays with shared elements behind mutable/const map and set storage.

## Field ObjectPool entries resolve their owner and name

W0rdle `PP+0x60` references Field object 52876 (`Platform.isAndroid`). The
field fill was decoded for class extraction but the PP resolver classified
Field by its generic allocation kind (`simple`) and retained no name/owner
references. iOS Runner `PP+0x120` similarly references
`Zone._current@4048458` (object 40563).

The shared resolver now records Field name/owner references while walking
fills and resolves owners through Class, Library, or bounded PatchClass
chains. Field labels use `Owner.name`, preserve private-name suffixes, and
apply the obfuscation map to both parts. Missing owners leave the field name
alone; missing names leave a `field` kind without a fabricated label. PP
inspection, cluster summaries, reference inspection, and analysis comments
share that resolution.

Uncompressed isolate field names are ROData strings. Loading those strings
in the shared resolver enables field labels on iOS as well as compressed
Android snapshots and replaces duplicate ROData loading in value graphs and
string collection. Regression fixtures cover both platforms, patched and
cyclic owners, missing names/owners, and deobfuscation.

## Direct Code pool references use Code allocation indices

ObjectPool resolution recognized Code objects but only assigned a target index
for Function references. Code-slot loads and indirect calls therefore had a
`code` annotation without a navigable instruction target.

The main Code allocation range has the same order as the Code-backed part of
the InstructionTable. Its zero-based index is `ref - cluster.start_ref`, which
matches `DartInstructionTableEntry.code_index`; the table extractor handles
`first_entry_with_code` when mapping that index to a payload address. Do not
reuse the serialized Function index here: that index is biased by one and
refers to the whole table. Deferred Code objects follow the main allocation
range but have no instructions in this loading unit, so they keep an unresolved
target. A discarded record in older Code clusters still occupies its ordinal.

On Android w0rdle, `PP+0x40` holds ref 33249 in the Code cluster starting at
22433, so it resolves to index 10816 and table address `0x3f1074`. Analysis now
adds a CALL xref from `blr x0` at `0x3f28cc`, preserving the PP association
through the Code entry-point load. `PP+0x48` resolves to the following index.
On iOS AuthPass, `PP+0x68` holds ref 168520 in the Code cluster starting at
132121, yielding index 36399 and table address `0x6d9620`. The synthetic
regression checks index zero, a discarded record, the following main record,
and an unresolved deferred record. These targets use the existing table
payload-address convention described above.

## Record inspection decodes the shape and field references

Record fills contain `ReadUnsigned (shape)` followed by one reference per
field. `RecordShape::NumFieldsBitField` in the VM is the low 16 bits; the upper
bits identify the registered array of named field names. Allocation records
separately store each Record's field count. Retain those counts and check each
fill against its own allocation instead of accepting only matching cluster
minimum, maximum, and total counts.

The value graph now decodes Record fields into the same bounded edges used by
other objects. JSON includes `shape`, `field_names_index`, `length`, and
`fields`; text output prints the shape, length, and child values. Labels remain
ordinal (`field_0`, etc.); the shape's named-field table index is preserved
rather than treated as a reference or used to invent names. Empty Records
report length zero. Cycles, depth limits, and the 128-child display limit use
the existing graph handling. An unreadable or inconsistent Record fill stays
`complete: false`.

In `t/libapp_1.so`, ref 146422 has shape 2 and fields referring to base object
996 and instance 164557; that instance exposes the string `DOUBLE_QUOTE`.
The public Android mafia fixture has the equivalent Record at ref 158051,
whose second field is an `XmlAttributeType` instance. Synthetic compressed and
uncompressed snapshots cover nested Records, named shapes, empty Records,
cycles, truncation, and a malformed field count. Existing iOS graph tests
continue to cover arrays, maps, and sets; those fixtures have no Record cluster.

## Standalone xrefs scan full instruction-table payloads

The `-x` ObjectPool-use scanner used to ignore entries without retained Code
metadata, stop after 4096 functions by default, and inspect at most 96
instructions per function. This missed real instructions in the discarded-Code
prefix and PP references late in a function or instruction table.

The scanner now visits every instruction-table entry with an address and scans
to the next distinct entry address. The last payload ends at the instructions
image size recorded in its header, checked against its IO mapping. Instruction
sizes must fit inside that range. Table extraction is unlimited even when
`-l` caps emitted xrefs, so an output limit cannot remove the boundary needed
for a scanned function. PP-use buckets use a hash lookup to keep the expanded
scan practical. Instruction addresses identify visited use sites directly,
avoiding collisions from the previous XOR of address and PP offset.

Android w0rdle now includes the string load at `0x1b675c`, instruction 389 of
IT entry 808 (`Base64Codec.normalize`), and the load at `0x3f4908` in entry
10906. iOS Runner includes `0x929d0`, instruction 107 of entry 2642
(`TextPainter.layout`), and `0xea070` in entry 4235 (`Layer.dispose`).
Regressions also mark the Android table entries as lacking Code metadata and
place matching PP loads in the last function and outside the image to check
coverage and bounds. This expands instruction coverage; operand decoding
continues to use the existing standalone scanner.

## Duplicate Dart method names need unique r2 flags and function names

Several functions can share a Dart name (e.g. many `Native._anon_closure`).
r2 flag and function names are unique, so `r_flag_set` on a repeated name
moves the flag to the later function. Older r2 left a stale per-address entry
behind, which let `af` still pick the moved `method.*` name; current r2 does
not, and `af` also prefers symbol-space flags such as Mach-O `sym.func.*`.

The first function keeps `method.<name>` and repeats get a `.0x<addr>` suffix,
computed once in app order and shared by the flags, the `afs` prototypes and
`dart_dumper_name_functions`, which renames analyzed functions after the `af`
pass. The signature `af` storm also disables `anal.vars`, `anal.calls` and
`anal.jmp.tbl` like `flutter_ensure_functions`; var recovery was about half
of its cost (AuthPass `-AAA` 47s -> 29s).

## Class Library URLs In Modern Snapshots

The modern class fill keeps `Class::library_` as a ref but nothing resolved it,
so `-jc` printed `"library":{"ref":N}` and xrefs showed `library#N`. The
Library fill starts with `name_` then `url_`; in AOT the name is usually empty
and the url is what identifies the code (`package:flutter/src/...`,
`dart:core`, the app's own `package:<app>/...`). The class extraction walk now
reads the Library cluster, keeps `url_` per library ref and sets
`library_name` after strings are loaded. w0rdle resolves every class
(`package:flutter` 1728, `package:flutterdle` 51), mafia and both iOS samples
too; Dart 2.18 `first` has no class clusters and stays without libraries.
Consumers can now tell app code from the SDK and packages by library.

## Methods Owned By A PatchClass

The modern class walk attached each Function to the Class its `owner_`
points to and dropped the rest. Patched SDK code (`dart:core`, `dart:async`,
`dart:isolate` internals, field initializers) and every function and closure
of a library's top-level `::` class in those libraries are owned by a
PatchClass instead, which wraps the real class in its first ref
(`wrapped_class`, `patched_class` before Dart 3.0). The walk now reads the
PatchClass fill and attaches those functions to the wrapped class. On w0rdle
the methods with an entry point go from 8517 to 9731, and every top-level
function (292) and top-level closure (74) left without a class now has one,
so consumers can place them by library. The `fn_N` entries that remain are
instruction-table code with no Function object (VM stubs such as context
allocation).

## Merging functions by entry address

Dart methods can share code. Map normalized addresses to vector indices
while merging, since the vector can move as it grows. Keep the first available
signature even when a stronger name wins. Reuse the full instruction table
for class methods. With `-l`, classes can reference slots beyond the limit.
Median CPU time for five `-f` runs fell from 1204 to 256 ms on Android mafia
and from 1338 to 392 ms on iOS AuthPass.

### Shared code and receiver signatures

Several Dart Function objects can refer to one code index. In Android first
at 0x768b8 the selected getter belongs to _Closure, while an earlier alias
belongs to _SocketControlMessageImpl. Resolve the signature through the
same Function ref used for naming, including fallback names.

### Function origins on radare2 ABI 212

Run `r2flutter -A` after defining the functions of interest. It labels
existing functions without forcing analysis. The full `-AAA` scan also
labels functions it creates. Inspect them with `aflo` and `afio`.

The instruction table owns the VM, allocation and type-test stub evidence
(`rt`). Copy the owner kind before the decoder frees its lookup table.
A unique top-level main library identifies the application URI or package
(`app`). Other packages are dependencies (`lib`) when the application
package is known. Dart SDK libraries use `sys`. Conflicting known origins
at a shared address remain unclassified. Preserve existing labels.

### Declaring libraries and classes

With radare2 ABI 213, inspect the Dart library URI with `afim` and its class
with `afic` after analysis. The top-level class marker is omitted. Class methods
may share an entry point even when the instruction table gives it a unique
name. Keep only the library and class common to all declarations. Preserve
explicit radare2 ownership and the snapshot's private class suffix.
