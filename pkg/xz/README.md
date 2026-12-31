# xz

Pure-Blood, zero-`unsafe` XZ stream codec with no capabilities (`caps: []`) and no FFI.

## Decoder

```blood
let bytes: Vec<u8> = xz.decompress(input, max_out)?
let decoded: xz.Decoded = xz.decompress_consumed(input, xz.Options { max_out: 16_777_216u64 })?
```

- `decompress(input: [u8], max_out: u64) -> Vec<u8> fails { Error }` — one-shot decode; `max_out` is a hard cap on decoded bytes appended (`0` admits only empty output).
- `decompress_with(input, options: Options) -> Vec<u8> fails { Error }` — explicit limits and policies.
- `decompress_into(input, options: Options, mut out: Vec<u8>) -> u64 fails { Error }` — appends to `out` and returns bytes appended; `max_out` bounds only the new bytes, and `out` is restored to its prior length on error.
- `decompress_consumed(input, options: Options = Options {}) -> Decoded fails { Error }` — one-shot decode returning `bytes`, `consumed` input bytes, and the first `unsupported_check` warning.
- `decompress_consumed_into(input, mut out: Vec<u8>, options: Options = Options {}) -> DecodedInto fails { Error }` — appends to `out` and returns `written`, `consumed`, and `unsupported_check`; `out` is restored on error.
- `Options.default()` — default options below.

`Options` defaults (hard caps and policies): `max_out = DEFAULT_MAX_OUT` (64 MiB, `0` admits only empty output), `max_dict = DEFAULT_MAX_DICT` (64 MiB), `max_blocks = DEFAULT_MAX_BLOCKS` (65,536), `max_memusage: Option<u64> = .None` (unlimited per-block decoder memory: base + LZMA2 fixed/dictionary + Delta/BCJ overhead), `single_stream = false` (stop after the first stream and ignore trailing bytes), and `check_policy: CheckPolicy = .Verify`.

`CheckPolicy` selects integrity-check handling: `.Verify` (default) verifies supported checks and fails `UnsupportedCheck` on unsupported check IDs; `.AllowUnsupported` verifies supported checks and decodes unsupported check IDs unverified, reporting the first ID in `unsupported_check`; `.Ignore` skips payload check verification for supported and unsupported check IDs, like `xz --ignore-check`, while stream header, block-header, index, and footer checks still apply and no warning is reported.

Decoding is in-memory and bounded: memory is proportional to decoded output plus LZMA2 probability state and filter history, and no allocation is made from declared sizes. History for LZMA matches lives in the output buffer, so `max_dict` is a policy cap on the filter's declared LZMA2 dictionary size; `xz -9` (64 MiB dictionary) fits the default.

### Supported XZ subset

- Stream header/footer magic, flags, header CRC32, footer CRC32, Backward Size, index CRC32, and footer/header stream-flag agreement.
- Single or concatenated XZ streams with optional four-byte-aligned zero stream padding between/after streams; trailing garbage and misaligned padding fail `TrailingData` unless `single_stream` stops at the first stream.
- Multi-block streams and multi-record indexes: block header CRC32, optional compressed/uncompressed sizes (nonzero declared Compressed Size is validated immediately after its VLI), reserved block flags/padding rejected as `UnsupportedFilter`, index record validation `unpadded_size = header + compressed + check`, and block bounds.
- Filter chains of 1..4 filters: a final LZMA2 filter (`0x21`, property 0..40) preceded by optional Delta (`0x03`, distance 1..256) and BCJ (x86, PowerPC, IA64, ARM, ARMThumb, SPARC, ARM64, RISC-V with aligned start offsets) filters. Invalid properties, unknown filters, misaligned starts, or bad chain order fail `UnsupportedFilter`. Stored and compressed LZMA2 chunks (reset modes 0..3) use bounded history; after LZMA2 decoding, Delta/BCJ filters are reversed in chain order before payload check verification.
- Integrity checks: `None` (0), `CRC32` (1), `CRC64` (4, CRC-64/XZ), and `SHA-256` (10). Unsupported check IDs fail `UnsupportedCheck` under `CheckPolicy.Verify`; `CheckPolicy.AllowUnsupported` and `CheckPolicy.Ignore` admit them as described above.

Refused explicitly with named `Error` variants: unknown check IDs (`UnsupportedCheck`), unsupported filters/options/reserved flags/padding (`UnsupportedFilter`), dictionary or memory caps (`DictionaryTooLarge`), output caps (`OutputTooLarge`), block caps (`TooManyBlocks`), declared/actual size mismatches (`SizeMismatch`), index/footer agreement (`IndexMismatch`, `FooterMismatch`), header/block/index/footer CRCs, block/buffer truncation (`Truncated`), malformed framing/VLIs (`Malformed`), corrupt LZMA2 streams (`Corrupt`), integrity mismatches (`ChecksumMismatch`), bad magic (`BadMagic`, `BadFooterMagic`), and trailing bytes/padding (`TrailingData`).

Not supported: streaming decode (input must be in memory), XZ streams larger than the caller's limits, or LZMA1 (`.lzma`) containers.

## Encoder

```blood
let archive: Vec<u8> = xz.compress(input)
let archive_crc32: Vec<u8> = xz.compress_with(input, xz.EncodeOptions { check: xz.Check.Crc32 })?
let filtered: xz.BlockFilters = xz.BlockFilters.from_filters([
    xz.Filter.delta(4u32)?,
    xz.Filter.bcj(xz.Bcj.X86, 0u32)?,
])?
let multi: xz.EncodeOptions = xz.EncodeOptions {
    check: xz.Check.Sha256,
    lzma: xz.preset(6u64)?,
    block_size: .Some(1_048_576u64),
    filters: filtered,
    header: xz.BlockHeaderMode.Sized,
}
let framed: Vec<u8> = xz.compress_with(input, multi)?
```

`compress(input)` stays infallible: one block for non-empty input with CRC64, LZMA2 preset 6, a sized header, and no prefix filters; inputs of 1–8 bytes and inputs above 4 GiB emit stored chunks in that block. `compress_with(input, options: EncodeOptions) -> Vec<u8> fails { EncodeError }` validates options, filters, block sizes, and framing and returns named `EncodeError` variants: `InvalidOptions(LzmaOptions.Error)`, `InvalidFilters(Filter.Error)`, `InvalidBlockSize`, `InvalidBlockRecord`, `InvalidIndexSize`. `EncodeError.InvalidOptions(.InputTooLarge)` also refuses a single block above 4,294,967,295 bytes, so split larger inputs with `block_size`.

`EncodeOptions` defaults (`EncodeOptions.default()` / `EncodeOptions {}`): `check: Check.Crc64`, `lzma: LzmaOptions {}` (preset 6), `block_size: .None` (one block for non-empty input; `.Some(n)` splits non-empty input into independently encoded blocks of at most `n` bytes; `.Some(0)` fails `InvalidBlockSize`), `filters: BlockFilters.empty()`, and `header: BlockHeaderMode.Sized`. `EncodeOptions` is not `Copy` (exceeds the 64-byte copy limit); `LzmaOptions`, `BlockFilters`, and the enums stay `Copy`. Existing `EncodeOptions { check: ... }` literals keep compiling; update exhaustive patterns without `..`.

Multi-block framing pieces are public: `encode_stream_header(check) -> [u8; 12]`, `encode_block(input, options) -> EncodedBlock fails { EncodeError }`, and `encode_stream_trailer(blocks: [BlockRecord], check) -> Vec<u8> fails { EncodeError }` assemble a stream from independent blocks; `EncodedBlock` carries `bytes` and `info: BlockRecord { unpadded_size, uncompressed_size }`. `encode_stream_trailer` refuses records with zero `unpadded_size`, `unpadded_size` above the XZ block unpadded limit (`0x7fff_ffff_ffff_fffc`), `uncompressed_size` at or above `2^63`, or a Stream Footer Backward Size above `u32.MAX` (`InvalidBlockRecord` / `InvalidIndexSize`). `BlockHeaderMode` selects `Unsized` (xz `-T1`, sizes omitted), `Sized` (default, sizes included with minimal padding), or `Reserved` (sizes included with xz multithreaded `-T0/-TN` reserved header space based on `block_size` or the LZMA2 dictionary size).

`BlockFilters.from_filters(filters)` accepts up to three Delta/BCJ prefix filters before LZMA2 (which is appended automatically) and returns a `Copy` `BlockFilters`; `BlockFilters.len(filters)` reports its count and `BlockFilters.empty()` is the empty constructor (its fields are private). `Filter.delta(distance)` accepts 1..=256, `Filter.bcj(kind, start_offset)` requires architecture alignment, and `Filter.lzma2(prop)` accepts 0..40; invalid properties, alignments, chains, or transforms fail `Filter.Error`. Checks cover the original uncompressed bytes even when prefix filters transform the payload.

```blood
let opts: xz.LzmaOptions = xz.preset(6u64)?
let fast: xz.LzmaOptions = xz.preset(3u64, .Extreme)?
let raw: Vec<u8> = xz.encode_lzma2_raw(input, opts)?
let raw1: Vec<u8> = xz.encode_lzma1_raw(input, opts)?
let alone: Vec<u8> = xz.encode_lzma_alone(input, opts)?
```

- `preset(level: u64, mode: PresetMode = .Normal)` returns the XZ Utils 5.8.4 preset table for levels `0..9`; `PresetMode.Extreme` selects the `0e..9e` variants. `LzmaOptions` defaults to preset 6 and fields are `dict_size` (4 KiB..1.5 GiB), `lc`/`lp`/`pb` (`0..4`, `lc + lp <= 4`), `nice_len` (`2..273`), `depth: Option<u32>` (`.None` selects the automatic XZ Utils depth for `match_finder` and `nice_len`; `.Some(1..=4294967295)` sets an explicit depth), `mode: LzmaMode` (`Fast`/`Normal`), and `match_finder: MatchFinder` (`Hc3`, `Hc4`, `Bt2`, `Bt3`, `Bt4`). Invalid fields and presets fail `LzmaOptions.Error` (`InvalidPreset`, `InvalidDictionary`, `InvalidLc`, `InvalidLp`, `InvalidPb`, `InvalidLcLpSum`, `InvalidNiceLen`, `InvalidDepth`; `.Some(0)` is invalid); `LzmaOptions.validate` checks the ranges.
- `encode_lzma2_raw`, `encode_lzma1_raw` (with end-of-payload marker), and `encode_lzma_alone` (13-byte unknown-size header plus LZMA1 end marker) accept `options: LzmaOptions = LzmaOptions {}` (preset 6 defaults); inputs above 4,294,967,295 bytes fail `LzmaOptions.Error.InputTooLarge`.
- The encoder uses adaptive LZMA2 chunks with dictionary/state/probability continuity, stored-run coalescing, and stored fallback when compression is not smaller. Inputs of 1–8 bytes and inputs above 4 GiB in `compress` emit stored chunks directly; all other inputs use the configured match finder and parser.
- Symbols are literals (normal and matched), new matches, long rep-distance matches (`rep0`..`rep3`), and short 1-byte `rep0` matches. Fast mode uses bounded greedy/lazy parsing with a one-position read-only lookahead cache; normal mode uses a bounded optimal parser. No allocations depend on untrusted size claims, and every output stream is standard XZ verified with XZ Utils `xz -t` and `xz -dc`.

## Checks and helpers

`crc64`, `crc64_from` (takes a seeded finalized CRC-64/XZ and input bytes, returns the finalized CRC-64/XZ, so `crc64(d) == crc64_from(0, d)`), `crc32`, `Check.{size,id,name_for_id,size_for_id}`, `lzma2_dict_size`, and `lzma2_dict_prop` are exported.

## Tests

`pkg/xz/xz_tests.blood` embeds real XZ Utils 5.8.4 fixtures: empty and stored streams, CRC64/CRC32/None/SHA-256, compressed LZMA2, multi-chunk state continuation over 3 MB output, 3-block indexes, non-default `lc=0, lp=2, pb=1`, malformed/truncated/limit/option cases, encoder compression/fallback roundtrips across chunk boundaries and checks, dictionary-continuity and rep-distance/reset-after-stored-chunk tests, and a byte truncation plus single-bit-flip sweep. `pkg/xz/preset_tests.blood` covers the preset table, option validation, dictionary rounding, and raw LZMA2/LZMA1/LZMA_Alone roundtrips across presets, match finders, contexts, dictionary sizes, and adaptive chunking. `pkg/xz/filters_tests.blood` covers Delta/BCJ transforms, streaming boundaries, properties, chain validation, and native xz 5.8.4 filter-chain archive decoding (Delta plus all eight BCJ filters, multi-block chains, max_memusage boundaries, unsupported check warnings, single-stream, and rollback). `pkg/xz/encode_tests.blood` covers multiblock framing and explicit split assembly, prefix filter properties/order and original-data checks, defaults/validation/`EncodeOptions` clone equality, and sized/unsized/reserved block headers. External verification also covered 70 KiB–3 MB raw/compressed/mixed streams, 46-block files, all checks, and `xz -t` / `xz -dc` on encoder output for repeated text, prose, binary runs, patterned/mixed data, chunk-boundary sizes, and random fallback.

```sh
blood check pkg/xz/
blood test pkg/xz/
blood lint pkg/xz/
```
