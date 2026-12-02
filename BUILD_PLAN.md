# Trawl build brief

A browser-based toolkit for file-based CTF categories and guarded web exploration. Drop a file,
paste a string, or connect the local Remora scanner to a target, and every relevant check runs.
File and string analysis stay on the machine.

This document began as the build plan and now records the product constraints and architecture for
an AI coding agent working on this project. Read all of it before writing code. Current feature
status lives in `ROADMAP.md`; this brief explains why the project is built the way it is.

---

## 1. Who I am, and what that means for how you work with me

I'm a high school CS student with a competitive security background:

- **CyberPatriot State Champion**, Windows Lead — I authored 1,800+ line PowerShell/Bash hardening scripts
- **Lockheed Martin CyberQuest** — 2nd place
- **UACTF** — 3rd place Division 2, 2nd place Division 1
- Active CTF player: picoCTF, boroCTF. At boroCTF 2026 I reverse-engineered a challenge written in
  an esoteric language called OmegaCode with no public documentation, and solved it independently.
- Digital forensics is my specific area: steganography, USB registry artifact analysis, reverse
  engineering
- I've shipped a hand-built regex tokenizer and plain-English explanation engine (EzRegex), so
  parsers and byte-level work are familiar territory

**What this means for you:**

- Do not simplify explanations. Use the real terminology. If you're implementing a chi-square
  attack, say "chi-square attack" and cite Westfeld & Pfitzmann.
- Do not reach for a library to avoid explaining something. I want to understand every line in this
  repo well enough to defend it in a code review, because I will have to.
- I have solved the problems this tool addresses, by hand, under time pressure. If a design decision
  doesn't match how these challenges actually work, push back on me — I'd rather argue about it than
  ship something that looks right and isn't.
- I'm learning Rust on this project. Explain Rust idioms as you use them. Don't write clever Rust.

---

## 2. The problem

The real workflow when a competition drops a suspicious PNG on you:

```
$ exiftool chal.png          # check metadata
$ strings chal.png | less    # eyeball for flags
$ binwalk chal.png           # look for appended files
$ zsteg -a chal.png          # brute-force LSB parameters
$ steghide extract -sf ...   # if it's JPEG and passworded
$ java -jar stegsolve.jar    # bit planes, in a 2011 Java applet
```

Six tools, five interfaces, three languages. Every one has to be installed first. `zsteg` is Ruby
and only handles PNG/BMP. StegSolve is an unmaintained Java applet with a UI from another era.
`binwalk` gives you a wall of false positives. None of them talk to each other, and none of them
tell you _where to look first_.

Crypto has the same shape. CyberChef in one tab, a Python REPL with pycryptodome in another,
RsaCtfTool in a third, and a bookmarked substitution solver you half remember how to drive.

For an experienced player that's fifteen minutes of muscle memory. For a beginner it's the reason
they skip these categories entirely. They don't know the tools exist, let alone which one to reach
for.

**Trawl is one interface that runs the applicable checks at once. Dropped files and pasted text never
leave the machine.**

That last part matters more than it sounds. CTF files are often from private or paid competitions,
and the existing web-based tools upload to someone's server. Trawl's file and text analysis runs in
the browser. Remora reaches only the web target the user names, through a local scanner rather than a
hosted backend.

## 3. Who it's for

1. **CTF players mid-competition** — needs to be fast, keyboard-driven, and information-dense. This
   person knows what a bit plane is and wants all 32 of them on screen at once.
2. **People learning forensics and crypto** — needs the tool to explain _why_ something is
   suspicious, not just flag it. Every detector should be able to say what it found in a sentence.
3. **Me, at the next CTF.** If I wouldn't open this instead of my terminal, it isn't done.

## 4. Product principles

**One input, everything runs.** No configure-then-analyze, and no category picker in the common
case. A dropped file routes to the container, pixel, and forensics pipelines. Pasted text routes to
the crypto pipeline. The user should not have to know which analysis to request, or which category
their challenge belongs to.

**Answer when you can prove it, rank when you can't.** If an extraction self-verifies, put the
answer at the top and get out of the way. Verification means printable ASCII above a length
threshold, a match against known flag formats, or a valid file signature. If nothing verifies, fall
back to ranked findings. Never assert a flag the tool cannot check.

**Rank the findings.** A full sweep produces dozens of results, most of them noise. The primary view
is a triage panel sorted by suspicion, with the boring results collapsed. "Chi-square indicates
sequential LSB embedding in the first 34% of the image" goes at the top. "File has an sRGB chunk"
goes at the bottom, collapsed.

**Explain the verdict.** Every finding states what was measured and what it means. A confidence
number with no explanation is worse than nothing, because it can't be argued with.

**No installation for offline analysis, no upload, no account.** The static page works offline after
first load and on a locked-down competition laptop. Remora is the one exception: web challenges need
the small local scanner because reaching the target is the work.

**Never modify the user's file.** Read-only, always.

---

## 5. Hard constraints

This section is not negotiable and is the reason this document exists. This project will be public
on GitHub and judged by other developers. It must not look like it was generated.

### Banned dependencies

**Nothing in the analysis path may come from a package.** The analysis _is_ the project.
Specifically banned:

- Any steganography package (`stegjs`, `steggy`, `stegcloak`)
- Any image manipulation library (`jimp`, `sharp`, `canvas`) — the browser decodes images natively
- Any EXIF library (`exif-js`, `exifreader`, `piexifjs`) — hand-roll the TIFF/IFD walker
- Any crypto or cipher library (`crypto-js`, `node-forge`, `sjcl`) — the attacks are the point
- Any hex viewer, entropy, encoding, or binary-parsing package
- CyberChef, in whole or in part

Zero runtime dependencies is the target, and it is achievable.

### Platform APIs are not dependencies

Browser built-ins are the runtime, not packages. They ship no code, add nothing to `package.json`,
and make no network request. These are allowed and expected:

- `ArrayBuffer` / `DataView` for raw bytes
- `createImageBitmap` for pixels
- `DecompressionStream` for inflate (needed to read PNG pixel data at all)
- `SubtleCrypto` for SHA-1 through SHA-512
- `BigInt` for RSA arithmetic

Calling `DecompressionStream` is no more a dependency than calling `Math.sqrt`. The line is simple:
plumbing may come from the platform, analysis may not. Every detector, cipher attack, estimator, and
parser is hand-written.

If a piece of plumbing has no platform equivalent (MD5, for instance), hand-write it. Do not add a
package for it.

### Banned UI stack

- **No Tailwind.** Hand-written CSS with custom properties, one tokens file.
- No shadcn/ui, Material, Bootstrap, DaisyUI, or any component library
- No CSS-in-JS
- No icon library — draw the handful of icons needed as inline SVG

### Banned visual patterns

These are the tells. Avoid all of them:

- Purple/indigo/violet gradients, anywhere
- Gradient text on a large headline
- A three-across grid of rounded cards with a soft shadow and a hover lift
- `border-radius` above 4px on anything that isn't a button
- Emoji used as interface icons. No sparkle emoji, ever.
- A marketing hero section above the actual tool
- Glassmorphism, blur-behind panels
- Any animation that exists because it looked nice rather than because it communicates state

### Banned copy patterns

- Exclamation marks in interface text
- "Seamlessly", "effortlessly", "unlock", "supercharge", "powered by"
- Feature descriptions that sell rather than describe
- Error messages that apologize. State what happened and what to do.

### Required

- Rust unit tests for every detector, using fixtures with a known payload at a known rate. Assert
  detection, assert rate estimation within tolerance, and assert **no false positive on clean
  inputs**. This is the single most credible artifact in the repo.
- Every detector's math carries a comment citing the paper it comes from
- Small, atomic, well-named commits. Conventional commit format.
- Keyboard accessible, visible focus states, `prefers-reduced-motion` respected

---

## 6. Architecture

```
┌─ SvelteKit (static, adapter-static) ──────────────────────┐
│                                                            │
│  UI layer — Svelte 5 runes, hand-written CSS               │
│      │                                                     │
│      │ postMessage                                         │
│      ▼                                                     │
│  Web Worker ──────────────────────────────────────────┐    │
│      │                                                │    │
│      │ calls                                          │    │
│      ▼                                                │    │
│  trawl-core (Rust → WASM)                             │    │
│    ├── bytes.rs    magic scan, entropy, strings,      │    │
│    │               checksums and carving              │    │
│    ├── cuttlefish/ image and audio steganography      │    │
│    ├── mantis/     encodings, ciphers, XOR, RSA       │    │
│    └── parsers     PNG, GIF, JPEG, WAV, ZIP and EXIF  │    │
└────────────────────────────────────────────────────────────┘

trawl-scan (native Rust process)
    └── Remora: guarded fetch, crawl, decode and active probes
```

The offline Rust crate is `trawl-core`. Cuttlefish and Mantis are modules inside it. Network access
belongs to the separate `trawl-scan` crate, which runs on the user's machine and exposes Remora to
the page through a token-protected loopback service.

**Shared code matters here.** Magic byte scanning, entropy windowing, string extraction, checksums,
and carving live in `bytes.rs` and are written once. Format parsers stay at the crate root or under
their format module rather than being duplicated under category folders.

**Why Rust/WASM and not just JavaScript:** RS analysis over a 12-megapixel image is roughly 100
million pixel-group evaluations, and the LSB parameter sweep multiplies that across ~64 parameter
combinations. Substitution cipher hill climbing runs tens of thousands of scored candidates. This is
real compute, and JS will stutter badly. This is an engineering justification I can defend, not
decoration.

**Why a Web Worker:** the UI stays responsive while a sweep runs. The current worker returns the
completed analysis in one response; if future work streams partial results, keep the same message
boundary rather than moving analysis onto the UI thread.

**Rust scope discipline:** the core is pure functions over `&[u8]` and `&str`. No async, no traits,
no generics unless genuinely needed, no lifetime gymnastics. Slice in, struct out. If a piece of
Rust starts needing lifetime annotations to compile, that's a signal the design is wrong.

**wasm-bindgen** is the one crate dependency. It generates the pointer/length marshalling that lets
a `&[u8]` cross the WASM boundary, which raw WASM signatures cannot express. It contains no analysis
code.

### The pixel-fidelity problem (read this before writing any pixel code)

Canvas `getImageData` will silently corrupt least-significant bits through color management and
alpha premultiplication. For a steganography tool this is fatal, because it destroys exactly the
data we're looking for.

PNG pixel analysis uses the hand-written Rust decoder in `trawl-core/src/png.rs`. The browser's
`DecompressionStream` supplies inflate, then Trawl unfilters and expands every sample itself. The
fidelity tests include bit 0 and translucent input, so canvas premultiplication cannot quietly enter
the PNG path.

Other formats still use `createImageBitmap` with color conversion and alpha premultiplication
disabled. That route is suitable for display and format coverage, but not for any detector that
claims the low bits of translucent pixels are exact.

---

## 7. Scope

Steganography, cryptography, and guarded web exploration are working today. Forensics has ZIP and
metadata coverage but remains the unfinished category. `ROADMAP.md` is the source of truth for what
is done and what remains.

### v1 — steganography (Cuttlefish)

**Container analysis** (operates on raw file bytes)

- Magic byte scan across the whole buffer: PK\x03\x04, \x1f\x8b, %PDF, \x89PNG, RIFF, \xFF\xD8
- Trailing data detection: bytes after PNG `IEND`, after JPEG `FFD9`, after ZIP EOCD
- PNG chunk walker: every chunk typed and sized, ancillary chunks flagged, `tEXt`/`zTXt`/`iTXt`
  decoded, anything after `IEND` flagged loudly
- JPEG segment walker: `COM` comments, `APPn` segments
- Shannon entropy over a sliding window, plotted. A high-entropy tail means appended compressed or
  encrypted data.
- String extraction, configurable minimum length, ASCII and UTF-16LE
- EXIF/TIFF IFD walker, hand-written

**Pixel analysis**

- Bit-plane extraction: 8 planes × up to 4 channels, each renderable as a 1-bit image
- LSB parameter sweep across channel order, bit order, bit plane, and traversal direction
- Palette analysis for PNG-8/GIF: duplicate entries, ordering anomalies
- All-frame GIF analysis: every composited displayed frame and each consecutive difference run through
  the same detectors, budgeted to 128 frames and capped counts

**Steganalysis**

- **Chi-square attack** (Westfeld & Pfitzmann, 1999). Sequential LSB embedding equalizes the
  frequencies of pairs-of-values (2i, 2i+1). Compute observed vs expected frequencies, chi-square
  goodness of fit, derive embedding probability. Run it over increasing prefixes so the point where
  embedding stops becomes visible as a cliff, which also estimates payload length.
- **RS analysis** (Fridrich, Goljan & Du, 2001). Partition into groups, apply flipping masks F₁,
  F₋₁, F₀, classify each group Regular/Singular/Unusable via a discrimination function on
  adjacent-pixel differences. In a clean image R_M ≈ R_₋M and S_M ≈ S_₋M; embedding makes them
  diverge. Solve the quadratic for embedding rate p.

### v2 — cryptography

- Encoding chain detection and automatic peeling: base64, base32, base85, hex, URL, HTML entities,
  ROT47, morse, binary. Detect, decode, repeat until the output stops scoring as encoded.
- Compression-aware peeling: when a layer peels to a gzip or zlib stream, the stream is inflated in
  the browser and peeled after, sharing the same six-layer budget; cycles and bomb bounds stop the walk.
- Caesar/ROT-N solved by scoring all 26 shifts against English quadgram log-probabilities
- Vigenère: key length from index of coincidence and Kasiski examination, then per-column solve
- Simple substitution by hill climbing against the quadgram model
- XOR: single byte by frequency scoring, repeating key with keysize from normalized Hamming distance
- RSA: cube root for small e, GCD across moduli for shared factors, Fermat factorization for close
  primes, Wiener's attack for small d
- Hash identification from length and alphabet

### v3 — forensics

- [x] File carving: locate by signature and extract to a downloadable blob
- [x] ZIP local-header and central-directory comparison, including hidden entries, mismatches,
      comments, recursive scanning, and inflate
- [x] Recursive embedded-file analysis: ZIP entries and carved files scanned with the same checks,
      budgeted to depth 3, 32 children, 1 MiB per child, and 8 MiB expanded in total
- [x] PDF object and stream walker
- [x] Windows registry hive parser aimed at USB artifacts: `USBSTOR`, mounted device GUIDs, timestamps

### v4: chaining, keys, and several files at once

Decided with Yuvi on 2026-12-02. The goal is that someone drops in a challenge's files and Trawl
finds the flag whenever the files themselves hold everything needed. Some flags need what the files
don't have, such as a passphrase in the challenge text or a wordlist crack. For those, Trawl says
what it found and where it stopped.

Build these slices in order, each one whole (Rust, worker, UI, tests) before the next starts.

1. **Benchmark runner.** Run the worker pipeline headless over a folder of real past challenges,
   in the browser test harness the worker specs already use, and print found or missed per
   category. The corpus stays outside the repo, because §9 forbids checked-in binaries with no
   provenance; the repo keeps the runner and a manifest. Run it before slice 2 to get a baseline.
   Every miss becomes a fixture. Built: `test/benchmark/manifest.json` lists each challenge with its
   source, file hashes and published flag, and `npm run benchmark` with `TRAWL_CORPUS` set to the
   corpus folder prints found, seen and missed per category.
2. **The loop.** Only ZIP entries and carved files become children today (`ChildSource` in
   `src/lib/worker/analysis.worker.ts`). Every other extractor stops where it is: the LSB sweep
   names a ZIP signature at the start of a hidden stream and never opens it, and a base64 string in
   an EXIF comment or a PNG text chunk is shown but reaches Mantis only if someone clicks Peel on
   it. Send every output back through one queue: LSB, JSteg, palette and audio LSB streams,
   inflated streams, metadata and text-chunk strings, reassembled TCP streams, SQLite cells, and
   what Mantis decodes. A file goes to the file pipeline and text goes to Mantis, all under the
   existing shared budget and clock. The solve path shows every step of the chain. The recursion
   budget in `ROADMAP.md`'s done list and in v3 above is stale (the code has depth 8, 256
   children, 64 MiB and a 30 second clock); rewrite both lines to the values the code has when
   this slice lands.

   **Design** (2026-12-02, before code; Codex attacks it before the build starts).

   - **One queue, breadth first.** The recursive `descend` becomes a FIFO queue owned by the
     walk's context. Breadth first, so one noisy branch can't spend the whole budget before its
     siblings are opened. A node's outputs join the queue in a fixed order: ZIP entries, carved
     signatures, derived streams, then text probes. Each output hangs under the node it came from.
   - **Two kinds of item.** A *node* is bytes. It runs the file readers `analyseInternal` runs
     today. A *probe* is a string: Mantis peels it, and `looksLikeRsa` text also goes through
     `attack`. A node whose bytes are text (`printableRatio` at least 0.85, no NUL, at most 256 KiB,
     Mantis's `MAX_INPUT`) is probed as well. The root is a node too, so a dropped text file reaches
     Mantis. Text over 256 KiB gets a note saying Mantis did not read it.
   - **What a probe leaves.** A probe whose peel finds nothing leaves no trace, so empty metadata
     costs no node. One that decodes, breaks a cipher, recovers RSA or finds a flag becomes a
     `mantis` node. Its findings are the flags in what Mantis produced, never ones already in the
     input, and its detector names the chain (`Mantis: base64 → gzip`, `RSA: cube root`). When the
     final bytes are a file, or are binary, that node runs the file readers. Text Mantis finished
     with is not probed again.
   - **Where outputs come from.** Pixel LSB (`lsb_extract`), JSteg (`jpeg_stego_extract`),
     palette (`palette_extract`) and audio LSB (`wav_lsb_extract`) candidates become nodes,
     extracted to 1 MiB (`EXTRACT_LIMIT`) while the decoded image is still alive. A stream whose
     survey finds a bounded signature at offset 0 is cut to that length, so a hidden PNG doesn't
     report the stream's tail as "bytes after IEND". A PDF stream whose inflated bytes identify as a
     file becomes a node. So does a TCP stream that isn't printable or has an `embeddedFile`, which
     needs a new Rust export, `pcap_stream`, since the JSON carries only a text window. SQLite text
     cells of 8 characters or more become probes, and hex blob cells that decode to a file become
     nodes. PNG text chunks, EXIF text values, JPEG comments and ZIP comments of 8 characters or
     more become probes. GIF frame streams wait: there is no per-frame extractor yet.
   - **Noise.** The sweeps' own gate stays first: a signature at offset 0, or a long, varied
     printable run. Past that, a node follows at most 16 derived streams, signatures first, then the
     longest readable runs. The rest are listed as skipped with the reason. Empty probes leave no
     node, as above.
   - **Dedupe and cycles.** Every node's bytes, the root's included, go into `seen` when they are
     materialised, not when they are analysed. A later identical stream is listed as a duplicate
     of the first. That ends cycles: a ZIP holding itself, or a decode that comes back to an
     ancestor. Depth still caps every chain at 8 hops, and a `mantis` node counts as one.
   - **Budget.** Depth 8, 256 nodes, 64 MiB and 30 seconds stay. Bytes are charged when a node
     is materialised, so the queue never holds more than 64 MiB. Probes have their own cap: 1,024
     per drop, each charged its length against the same 64 MiB. The clock is checked before every
     node and every probe. One sync reader or Mantis call can still run past it, as a reader can
     today, bounded by Mantis's 8 MiB search budget and the readers' own caps. The child pixel
     limit stays at 32 Mpx.
   - **The worker serialises requests.** Mantis's gzip and zlib come from `DecompressionStream`,
     so the walk now awaits. That would let a plane, extract or second analyse request run in the
     middle of a walk. The message handler chains each request on the one before it, so they run
     one at a time, as they effectively do today.
   - **Ids.** `childId` (`source-offset-depth`) can collide: two ZIPs at one depth can each have an
     entry at offset 0. Ids become a counter over the walk, which is deterministic for the same
     input.
   - **Protocol.** `NestedArtifact.source` gains `lsb`, `jpeg`, `palette`, `audio`, `pdf`, `tcp`,
     `sqlite` and `mantis`. `name` says how the node was reached (`pixels RGB bit 0 msb first`,
     `tEXt Comment`, `base64 → gzip`). `offset` is 0 where a stream has no single place in its
     parent. `NestedAnalysis` gains the probe count and whether the probe cap was reached.
   - **UI.** The Cod-end and solve paths already read nested findings, so a chain shows hop by
     hop with no change there. A compact list, "Followed from this file", shows root-level nodes
     that aren't ZIP entries or carved files, with the status chip and findings count MagicList
     uses. The writeup's inventory lists every node.
   - **Left for slice 3.** Picking encoded tokens out of prose ("the password is ZmxhZ3…") and
     strings next to "pass" or "key". XOR plaintexts that turn out to be files. Slice 2 peels whole
     strings only.
   - **Done when.** Generated fixtures, no new binaries: a PNG whose RGB bit 0 stream is a ZIP
     holding the flag; a PNG tEXt comment of base64 over gzip; an LSB text stream of base64; a text
     file holding RSA with e = 3; a ZIP that holds itself, which must end; an image whose every
     sweep combination passes the gate, which follows 16, lists the rest and finishes inside the
     clock; ids unique across the tree; a plane request sent mid-walk answered after it. The
     benchmark finds all three sample text drops and `tjctf-2023-baby-rsa`, loses no row it found
     before, and no corpus file's walk passes 30 seconds.
3. **The key pool.** Collect candidate keys from everything Trawl reads: metadata, comments, lines
   of a text file, strings next to words like "pass" or "key", and Mantis output. Try the pool on
   every lock: an encrypted ZIP, an AES blob, the Vigenère and XOR key box. This slice builds ZIP
   decryption itself, both ZipCrypto and WinZip AES, since `zip.rs` only flags an entry as
   encrypted today. steghide joins the pool when slice 5 builds it. Only a lock's own check proves
   a key: the ZIP's CRC or AES verifier, steghide's checksum, or a flag coming out. Readable
   output from a wrong key proves nothing. This widens what the AES probe already does with a key
   it finds in the file. The pool belongs to the whole drop, not to one file, so slice 4 extends it
   without a rebuild.
4. **Several files at once.** Take every file in a drop, paste or pick; today `+page.svelte` and
   `DropSurface.svelte` read only `files[0]`. A dropped folder and a handout ZIP count as the same
   kind of set. Work in two passes: read every file, then retry every lock with the full pool, so
   drop order never matters. Checks across files that aren't keys:
   - two files of the same format and size: their pixel or byte difference, and one XORed against
     the other
   - numbered pieces (`part1`, `.001`, `.z01`): joined in order, and the join analysed
   - RSA across files: a PEM key beside a ciphertext, moduli spread over files for the shared
     factor check, and three ciphertexts under e = 3 for Håstad's broadcast attack. This slice
     builds PEM and DER key reading, since `src/lib/analysis/rsa.ts` reads only pasted `n=`,
     `e=` and `c=` text today
   - SYSTEM, SOFTWARE and NTUSER hives together: one USB timeline

   Draw a link between two files only when one of these checks produced something, never from
   file names alone.

   **Open, for Yuvi before this slice:** is a batch one challenge's handout, or a whole
   competition's downloads folder? The plan builds the single challenge first. Folders as
   challenges, with each subfolder its own set and a first screen that says which ones hold a
   flag, would be a layer on top.

5. **Formats and techniques still missing**, in rough order of how often beginner and
   intermediate CTFs use them. Each item is a slice of its own, and the benchmark's misses may
   reorder them. That reordering applies inside this list only; slices 1 to 4 keep their order.
   - steghide extraction (JPEG, BMP, WAV, AU), with an empty passphrase and then the key pool.
     This is a large slice: its own PRNG, embedding and cipher, all written out here
   - QR codes and barcodes in images, including ones that only appear in a bit plane or a GIF frame
   - USB captures in pcaps (USBPcap and Linux usbmon link types): keyboard reports typed back out,
     mouse movement drawn. `link_name` in `trawl-core/src/pcap.rs` knows neither today
   - MP3, FLAC and OGG, decoded by the browser's `decodeAudioData` on the main thread (a worker has
     no `AudioContext`) and handed to the spectrogram, Morse and DTMF. Lossy decoding destroys low
     bits, so the LSB sweep stays off for these
   - zero-width characters and trailing whitespace hiding text
   - tar, bzip2 and xz opened like ZIP entries, with bzip2 and xz written out the way inflate is;
     7z and RAR stay detected only
   - the PNG colour-key `tRNS` gap: for colour types 0 and 2, `write_pixel` in
     `trawl-core/src/png.rs` sets alpha to 255 on every pixel, where a pixel matching the key
     should get alpha 0

### Later

- Sample Pair Analysis as a third estimator to cross-check chi-square and RS
- Embedding mode, to generate practice challenges

WAV LSB extraction, the FFT spectrogram, JSteg coefficient extraction, and the exact Rust PNG
decoder have shipped. F5 detection remains open because its published comparison needs a
re-compressed copy of the original; see `ROADMAP.md`.

### Explicitly out of scope

No accounts, no cloud storage, no history, and no sharing.

No pwn. It needs a persistent live target. Web challenges are covered only through Remora, a separate
scanner the user starts on their own machine, because a static page cannot reach an arbitrary target
safely on its own.

No wordlist attacks on steghide or encrypted archives. Those belong on hardware the user controls.
A password the challenge's own files contain is different: trying it is part of reading the files,
and v4 slice 3 does it (Yuvi's call, 2026-12-02).

---

## 8. Design direction

**The reference is a signal analyzer, not a SaaS dashboard.** Ghidra, Wireshark, a spectrum
analyzer. Dense, instrument-like, information over whitespace. The audience reads hex for fun.

**Palette** — grounded in the animal that named the steg module. Sepia is literally cuttlefish ink.
Ink and deep water, with chromatophore yellow reserved for one job only.

```css
--ground: #0f1417; /* deep water, page background */
--panel: #182126; /* raised surfaces */
--rule: #26343a; /* dividers, 1px only */
--ink: #7a4a2e; /* sepia — data traces, plot lines */
--signal: #e3b23c; /* chromatophore yellow — ONLY for flagged findings */
--text: #d8dedc; /* pale mantle */
--muted: #6b7b80; /* labels, units, secondary */
```

`--signal` is the discipline test. It marks anomalies and nothing else. If yellow appears on a
button, a border, or a heading, the palette has failed.

**Type** — IBM Plex Sans Condensed for interface chrome and labels, IBM Plex Mono for all data, hex,
and numbers. Institutional, dense, and specifically not Inter. Set a tight type scale; labels go
uppercase at small sizes with wide tracking, like instrument panel legends.

**Layout** — no hero, no landing page, and no category navigation as the primary interface. The
input surface _is_ the page, occupying the full viewport with nothing but the name and a one-line
description. It accepts both a dropped file and pasted text, and routes on what it receives.

On input it transforms in place into a three-region workbench. The center region changes by category;
the left and right rails stay put.

```
┌──────────────┬───────────────────────────┬──────────────┐
│  STRUCTURE   │      ANALYSIS             │   EXTRACT    │
│              │                           │              │
│  chunk tree  │   steg: bit-plane wall    │  hex dump    │
│  ─────────   │   crypto: candidate table │  ────────    │
│  TRIAGE      │   forensics: carve list   │  strings     │
│  ranked      │                           │              │
└──────────────┴───────────────────────────┴──────────────┘
```

Left rail is structure and ranked triage. Center is the analysis view for whatever category the
input routed to. Right is extracted output. This is a disassembler layout, because that's the
vernacular the audience already reads.

Category tabs exist, but as a secondary affordance for forcing a specific tool. They are not the
front door.

**Signature element** — the **bit-plane wall**: all 32 planes rendered simultaneously in a dense
grid, where an anomalous plane visually jumps out of a field of noise. Under it, the **suspicion
trace**: chi-square plotted against byte offset, drawn as an oscilloscope line in `--ink`, where
sequential embedding appears as a visible cliff at the payload boundary. Nothing else on the page
competes with these two things.

**Motion** — use it only for real state changes: loading, moving between tools, opening a dialog, or
drawing a trace whose position carries data. The current analysis arrives as one worker response, so
do not fake staggered detector completion. Everything else stays static.

**Copy** — plain and declarative. "34% of the image shows sequential LSB embedding." Not "Suspicious
activity detected". An empty triage panel says what was checked and found clean, not "No results".

---

## 9. Repo conventions

- Conventional commits, small and atomic. The commit log is part of what this project is judged on.
- `README.md` explains the math, not just the install steps. Diagrams over prose where possible.
- A `/fixtures` directory with the test inputs and a script that generates them, so anyone can
  reproduce the test results. Checked-in binaries with no provenance are not acceptable.
- `README.md` and `ROADMAP.md` carry the public project record. Do not invent a parallel docs tree
  unless a real document needs it.
- MIT license.

## 10. How I want you to work

- **Vertical slices, not scaffolding.** Don't generate the whole file tree and fill it in. Get one
  detector working end to end (Rust → WASM → worker → UI → visible on screen) before starting the
  next.
- **Ask before adding any dependency.** Name it, say what it does, say why hand-writing it is a bad
  trade. I'll usually say no. Platform APIs under §5 don't need asking.
- **Test first for the math.** Every detector gets its fixture and its assertion before it gets its
  implementation.
- **Show me the reasoning on the algorithms.** When you implement RS analysis, walk me through the
  discrimination function and why the quadratic has the form it does. I need to be able to explain
  this to someone else.
- **Push back on me.** If I ask for something that will produce false positives, or that doesn't
  match how these challenges actually work, say so.

## 11. Done means

- Drop a stego PNG with a payload at 25% embedding rate, and the triage panel names it correctly
  within three seconds, without a network request.
- Paste a triple-encoded base64 string and get the plaintext without choosing a decoder.
- The test suite proves detection works and proves it doesn't cry wolf on clean inputs.
- A stranger opens the deployed URL, drops a file, and understands the output without reading docs.
- I'd open it instead of my terminal at the next CTF.
