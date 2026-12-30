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
      budgeted to depth 8, 256 children, 64 MiB in total, and a 30 second clock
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
   budget lines in `ROADMAP.md`'s done list and in v3 above now give the values the code has:
   depth 8, 256 children, 64 MiB and a 30 second clock.

   **Design** (2026-12-02, before code; Codex attacks it before the build starts).

   - **One queue, breadth first.** The recursive `descend` becomes a FIFO queue owned by the
     walk's context. Breadth first, so one noisy branch can't spend the whole budget before its
     siblings are opened. A node's outputs join the queue interleaved, one from each class in
     turn (ZIP entries, carved signatures, derived streams, text probes), so a root ZIP of 300
     entries can't spend all 256 nodes before the root's carved file is admitted. Each output
     hangs under the node it came from.
   - **Two kinds of item.** A _node_ is bytes. It runs the file readers `analyseInternal` runs
     today. A _probe_ is a string: Mantis peels it, and `looksLikeRsa` text also goes through
     `attack`. A node whose bytes are text (`printableRatio` at least 0.85, no NUL) is probed as
     well. The root is a node too, so a dropped text file reaches Mantis. Every probe, whatever its
     source, is at most 256 KiB of UTF-8 (Mantis's `MAX_INPUT`); longer text gets a note saying
     Mantis did not read it.
   - **What a probe leaves.** A probe whose peel finds nothing leaves no trace, so empty metadata
     costs no node. A flag that sits in the probe's text as it stands is a finding of the node the
     probe came from, named by the probe (`tEXt Comment`), and makes no node. A probe becomes a
     `mantis` node only when Mantis transformed it (at least one step) or `attack` recovered RSA.
     That node's findings are the flags in what Mantis produced, never ones already in the input,
     and its detector names the chain (`Mantis: base64 → gzip`, `RSA: cube root`). When the final
     bytes are a file, or are binary, that node runs the file readers. Text Mantis finished with is
     not probed again.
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
     `SeenBytes` keys on a SHA-256 of the whole content (`crypto.subtle.digest`, computed once per
     item) instead of length plus the first and last 64 bytes, keeping the full compare for a
     matching digest. A root over 64 MiB is not hashed: `digest` copies its input, and no admitted
     node can be that long, so nothing could match it. Today's key lets a file pack hundreds of
     equal-length streams with the same head and tail into one bucket and force a full compare of
     each against all the others. The fix sits in `SeenBytes`, so `peelWithCompression`, its
     other caller, gets it too. Probes have their own `seen` set, keyed by their exact text and
     checked before they are charged, so a string repeated across cells and chunks is peeled once.
   - **Budget.** Depth 8, 256 nodes, 64 MiB and 30 seconds stay. The root counts toward none of
     them, as today. 64 MiB bounds the bytes the walk admits over the whole drop, charged when a
     node is materialised, so the queue never holds more than that. It is not a bound on the
     worker's whole memory, and this slice doesn't claim one. The root file, its decoded pixels
     (`ROOT_PIXEL_LIMIT`, Rust's `MAX_PIXELS`) and the existing readers' own caps stay as they are
     and as the v3 audit reviewed them. What this slice adds to the worker's peak is bounded item
     by item: the admitted bytes (64 MiB); one producer's working set at a time, which its own cap
     bounds (1 MiB per extracted stream, `DECOMPRESS_LIMIT` per inflate plus one chunk, Mantis's
     256 KiB input and 8 MiB search, 32 Mpx per child image); one digest's copy of its input, at
     most 64 MiB, while it runs; a digest and a map entry per `seen` item, for at most 257 nodes;
     and the probe `seen` set, at most 1,024 entries holding text already charged. Every
     extractor this slice calls, and the new `pcap_stream`, takes a byte limit of the smaller of
     1 MiB and what is left of the 64 MiB, so a stream past the budget is never built, and a test
     measures what each returns. Probe text
     is a slice of what a reader already returned; charging it bounds what the queue keeps. Probes
     have their own cap: 1,024 per drop, each charged its UTF-8 byte length (encoded once, which
     `string.length` would undercount up to threefold) against the same 64 MiB.
   - **What reaches the page.** A node sends no bytes and no Mantis output text: only its name,
     reason, format, size, status and findings. Every string a node or one of its findings sends
     is cut: names, reasons and each hop of a finding's `origin` to 160 characters, a finding's
     text to 512. On top of the existing 20,000-finding cap, every string the nested result sends
     (node names and reasons, and each finding's text, reason and origin) shares one budget of
     1 Mi characters. A finding that would cross it is left out, and the result says how many
     were.
   - **Two clocks.** The walk's 30 seconds is cooperative. It starts when the walk starts, after
     the root's own readers, and is checked before every node and every probe. One sync reader or
     Mantis call can run past it, as a reader can today. The hard limit is the page's watchdog in
     `+page.svelte` (`post`, `TIME_LIMIT`): after 180 seconds it terminates the worker and starts a
     fresh one, and a new drop, paste or key terminates a job still running. Today it watches only
     analyse, peel, key and IHDR patch requests. This slice makes it watch every request, plane
     and extractions included. The page counts requests pending: each `post` adds one, each answer
     takes one away (counted before the `ticket` filter drops a stale one), and the timer runs
     whenever the count is above zero, restarting at every answer. The worker runs requests
     strictly in order and answers each exactly once, so 180 seconds with no answer while anything
     is pending means the request at the head is hung, however many sit behind it. Then the page
     terminates the worker, sets the count to zero and starts fresh. The order and the count hold
     only within one worker, and an answer an old worker had already sent can still arrive after
     it is replaced. So each worker's `message` and `error` listeners first check that their
     worker is still the page's current one, and return without touching the count, the timer or
     the view if it isn't. A new long request also
     terminates the worker while anything is pending. A hung `DecompressionStream` or WASM call,
     in any request, ends there.
   - **The worker serialises requests.** Mantis's gzip and zlib come from `DecompressionStream`,
     so the walk now awaits. That would let a plane, extract or second analyse request run in the
     middle of a walk. The message handler chains each request on the one before it, so they run
     one at a time, as they effectively do today. Each link catches its own failure and posts that
     request's error, so the chain's tail never rejects and the next request still runs. Requests
     don't pile up: the page sends follow-ups only once an analysis is done, and terminates the
     worker before sending a new long request while anything is pending. A stale follow-up never
     reads another file's cache: the worker keeps the id of the analysis that built its cache, and
     a cache-backed request (plane, the four extractions, IHDR patch) with any other id gets a
     stale answer without touching it. The page also drops any answer whose id isn't its current
     `ticket`, as today.
   - **Attacker text.** Every name, detector chain, reason and Mantis output is text from the
     file. The UI renders worker strings only through Svelte text interpolation, never `{@html}`
     (the lint's `svelte/no-at-html-tags` already refuses it) or `innerHTML`.
   - **Ids.** `childId` (`source-offset-depth`) can collide: two ZIPs at one depth can each have an
     entry at offset 0. Ids become a counter over the walk, which is deterministic for the same
     input.
   - **Protocol.** `NestedArtifact.source` gains `lsb`, `jpeg`, `palette`, `audio`, `pdf`, `tcp`,
     `sqlite` and `mantis`. `name` says how the node was reached (`pixels RGB bit 0 msb first`,
     `tEXt Comment`, `base64 → gzip`). `offset` is 0 where a stream has no single place in its
     parent. `NestedAnalysis` counts each node exactly once, root excluded. A node is _admitted_
     when it passes depth, the 256 cap, the bytes and the clock; the cap counts admitted nodes.
     An admitted node ends `analysed`, even when a detector inside it failed (that is its
     `damage`), or `error`, when its run threw as a whole. A node never admitted ends `skipped`
     (duplicate, too deep, a budget, the clock). As today, `analysed` counts admitted nodes, both
     endings, and `skipped` counts the rest, listed or not; `unlisted` is the part of `skipped`
     past the listing limit, already inside `skipped`. It gains `probes` (peeled, duplicates
     excluded), `probesSkipped` (duplicate, over 256 KiB, or past the cap, each probe once) and
     `probesCapped`.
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
     clock; ids unique across the tree; a plane request sent mid-walk answered after it. Then the
     bounds: 300 equal-length streams that share their first and last 64 bytes and differ just
     before the tail, each analysed once and finishing well inside the clock; one string repeated
     in 500 places peeled once; a probe of multibyte text charged its UTF-8 length; with 100 KiB
     left in the budget, each extractor and `pcap_stream` returning at most 100 KiB, measured on
     what comes back; a node name of 10,000 characters arriving cut to 160; 20,000 findings at
     every field's longest, where the result stays inside 1 Mi characters and says how many it
     left out; a plane request that never answers ended by the watchdog, with the next drop
     analysed by a fresh worker; an analysis that answers while a plane request queued behind it
     never does, still ended by the watchdog; an answer from a replaced worker, arriving while
     the new worker's request never answers, which leaves the new count and timer alone; a plane
     request carrying an old analysis's id answered stale; a root ZIP of 300 entries beside an
     appended carved file, where the carved file is admitted; a chain exactly 8 hops deep that is
     followed and one of 9 that is not, and node 256 analysed where node 257 is skipped; a request
     that throws followed by one that is answered; a tEXt comment flag reported on the PNG, with
     no `mantis` node, beside a base64 one that makes a node; a tEXt keyword holding
     `<img src=x onerror=alert(1)>` shown as text in "Followed from this file", with no element
     created. The benchmark finds all three sample text drops and `tjctf-2023-baby-rsa`, loses no
     row it found before, and no corpus file's walk passes 30 seconds.
   - **Review.** Codex on Sol, high, 2026-12-02, round 1 (69.7k tokens). Taken: probe dedupe and
     a 256 KiB cap on every probe; SHA-256 keys in `SeenBytes`; 64 MiB restated as admission,
     with peak memory spelled out, extractors capped at what is left, and probes charged in UTF-8;
     each request's failure caught inside the chain; probe flags left with their source; counters
     defined; the attacker-text rule and its test. Answered from the code, not changed: the hard
     time limit already lives outside the worker in the page's watchdog; a per-analysis cache
     generation is unneeded, since every request carries the page's ticket and stale answers are
     dropped; pending analyses can't pile up, since the page terminates a running job before
     sending the next. Not taken: producers returning owned buffers with previews, since each
     producer's own cap already bounds its working set. Round 2 (30.9k tokens): taken, the
     watchdog now covers every request; the worker refuses a cache-backed request from another
     analysis, cheaper than arguing it further; strings sent to the page are cut; counters made
     exclusive; outputs interleaved by class; tests for each new boundary, measured on what comes
     back. Narrowed, not taken: a live-memory bound over the whole worker, with every existing
     reader taking an allowance. This slice changes none of those readers; the design now says
     what it adds to peak memory, item by item, and that the root and the existing readers keep
     the caps the v3 audit reviewed. Round 3 (49.7k tokens) accepted that narrowing and found
     three more, all taken: one timer cleared by any answer left a queued plane request unwatched,
     so the page now counts pending requests and restarts the timer at each answer; per-field cuts
     left the whole response unbounded, so all nested strings share 1 Mi characters; and hashing
     the root could copy a file of any size, so a root over 64 MiB isn't hashed. Round 4 (66.4k
     tokens) settled those and found one more, taken: an answer from a replaced worker could zero
     the new worker's count, so each listener now ignores a worker that is no longer current. A
     fresh thread on Sol at medium confirmed that fix (13.1k tokens): VERDICT: AGREE.
   - **Decided while building step 2** (2026-12-12, after two subagent reviews). A chain of only
     ROT steps that turns up no new flag makes no node: Mantis's scorer reads short prose such as
     "entry number 36" as ROT47, so a flagless ROT13 hint leaves no trace here and stays one paste
     away in the Peel tool. The walk tries RSA only when every number is under 8,192 bits, past
     any real key, since one longer number keeps a single `modpow` busy for an hour. A node's own
     bytes, probed as text, are not charged a second time. A probe still waiting when the clock
     runs out counts in `probesSkipped`. A file Mantis made has its chunks, comments and cells
     probed; only its own bytes are not handed back. Probes still run at depth 8, and what Mantis
     makes there is listed as skipped, more than 8 levels down, with its flags. Any line Mantis
     made carries its flags, admitted or not. Owed: a ZIP that holds itself needs a zip quine,
     which the no-new-binaries rule rules out for now. A Mantis decode that equals an earlier
     file stands in for it.
   - **Decided while building step 3** (2026-12-12, after a subagent review). A stream node also
     hands Mantis the printable text it starts with, since a message hidden in pixels runs on
     into whatever the cover held. A stream is extracted and charged when its file is read, and
     let go if it is never admitted, including when its file's own run throws. Not taken: a
     smaller share of the budget per file. Four images whose every combination reads can hold
     the budget before their siblings are opened, but that is the agreed bound doing its job,
     and the Astra review of the slice can weigh it. Streams past depth 8 are not listed, as
     entries and carved files there are not.
   - **Decided while building step 3b** (2026-12-13, after two subagent reviews). The walk also
     follows files the PDF, capture and database readers hold whole where their JSON shows only a
     start: an inflated PDF stream that opens as a file, a TCP direction that is binary or starts
     with a signature, and a blob that opens as a file. Each is read again from its parent when its
     turn comes: a TCP direction by its two endpoints, a blob by its page and cell. A TCP direction
     is laid out from where the shown window starts, so a stray early segment cannot bury the file's
     signature; the two can differ only once a capture's 64 MiB of windows run low. A held file
     gets a stream's 16 MiB rather than a sweep's 1 MiB, since a ZIP over a megabyte in an HTTP
     download is the usual case, and says how much of it was read when it was cut, unless the file
     ended inside what was. A PDF stream's own note, such as a cut at 16 MiB or a broken deflate,
     goes on the file it held (found by a Sonnet confirmation of these fixes). A database lists at most 64 such blobs and says when it left some out,
     which marks the walk capped. Only filtered PDF streams get a format; an unfiltered one sits in
     the file as it is, where carving finds it. A held file is not probed for the text it starts
     with, since it is a file and not a message running on into a cover. Not taken: listing a blob
     that fits its page beside its carve (carving follows only PNG, BMP, GIF, RIFF, JPEG, ZIP and
     PDF, so a gzip, capture, SQLite or 7z blob that fits a page is reachable only through `files`,
     and a bounded twin shows as a duplicate); looking for blobs past row 200 that fit their page
     (they sit whole in the file, where carving finds what it follows); charging `values_of` (the
     same bound as `record_flags`); and grouping `pcap_stream` calls, which re-parse the capture per
     lead (16 at most, each the linear parse the reader already did once). Measure `stream` on 500K
     frames in release first, and group only if it is slow.
   - **Decided while building step 4** (2026-12-20, after a Sonnet review). What the walk followed
     from the file is listed at the end of the flag scan pane, as "Followed from this file": every
     root node except ZIP entries and carved files, which the archive and signature tools already
     list, each with its status and how many findings sit beneath it. Past 20 rows, the ones with
     findings go first and the rest are counted; the writeup lists every node.

3. **The key pool.** Collect candidate keys from everything Trawl reads: metadata, comments, lines
   of a text file, strings next to words like "pass" or "key", and Mantis output. Try the pool on
   every lock: an encrypted ZIP, an AES blob, the Vigenère and XOR key box. This slice builds ZIP
   decryption itself, both ZipCrypto and WinZip AES, since `zip.rs` only flags an entry as
   encrypted today. steghide joined the pool in slice 5. Only a lock's own check proves
   a key: the ZIP's CRC or AES verifier, steghide's checksum, or a flag coming out. Readable
   output from a wrong key proves nothing. This widens what the AES probe already does with a key
   it finds in the file. The pool belongs to the whole drop, not to one file, so slice 4 extends it
   without a rebuild. Built 2026-12-22. Benchmark after
   slices 2 and 3 on that day: 3 of 37 self-contained challenges found, up from 2, 0 of 6 others,
   32 of 32 samples, none failed.

   **Design** (2026-12-22, before code).

   - **When.** The walk collects keys and locks while its queue drains, then tries every lock with
     every key. What opens goes back on the queue, may hold more keys, and the walk goes round
     again until nothing new opens. Each lock remembers how far down the pool it got, so a pair is
     tried once and the loop ends. It all runs under the walk's own 30 second clock, 64 MiB and
     256 nodes, with the clock read between batches of keys.
   - **The pool.** At most 1,024 keys, each one line of 1 to 64 characters, deduplicated, each with
     where it came from. Two ranks. Strong: on a line holding pass, password, passphrase, pwd, key,
     secret or pin, what follows the separator and each word on the line; in a binary file, a
     printable run holding one of those words counts as a line, over the first 16 MiB. Weak, and
     only while the pool is under 512: other lines of a text, whole metadata values and comments,
     and what Mantis decoded. A trailing full stop or quote is tried on and off. Keys past the cap
     are counted and the page says so.
   - **Encoded tokens in prose.** A run of 12 or more base64 or hex characters inside a longer text
     is handed to Mantis on its own, 16 to a text, under the existing probe budget. What it decodes
     joins the pool.
   - **Locks.**
     - An encrypted ZIP entry, at any depth. ZipCrypto: the 12-byte header's check byte is a first
       filter, right for about one wrong key in 128, and the CRC-32 of the whole unpacked entry is
       the proof. WinZip AES (128, 192, 256; AE-1 and AE-2): the 2-byte verifier filters, and the
       HMAC-SHA1 code over the ciphertext is the proof. Entries over 64 MiB, methods other than
       stored and deflate, and PKWARE strong encryption are listed with the reason.
     - Text up to 64 KiB, taken as it stands and as the base64 and hex runs in it. As it stands:
       Vigenère, Beaufort and Playfair, only when it holds a brace pair. Decoded: XOR with the key
       repeated, and AES in CBC and ECB, with keys of 16, 24 or 32 bytes read as text, hex or
       base64, and the IV from the pool, zero, or the ciphertext's own first block.
     - A binary file no reader recognises: the same XOR and AES, plus XOR with each single byte.
   - **Proof.** A flag, or for the binary case a file whose signature sits at offset 0 and whose own
     structure gives its length. The flag has to carry a known or configured tag. Vigenère and its
     kin keep braces in place, so a wrong key makes some tag by chance: three letters come up once
     in 17,576 tries, and 1,024 keys under three ciphers is 3,072. So under those ciphers the whole
     word before the brace must be a known tag of four letters or more, or the text must also read
     as English. Nothing else is reported, however readable.
   - **Where it lives.** ZipCrypto, SHA-1, HMAC, PBKDF2 and AES encryption are written in Rust, with
     published test vectors. `zip_try_keys` reads an entry's first bytes and returns the keys that
     pass the filter; `zip_open` takes one key and returns the entry only when the proof holds. The
     pool is a small TypeScript class the walk owns, so slice 4 can hand one pool to several walks.
   - **What a person sees.** The node's name says what opened it and where the key was:
     `flag.txt, opened with "hunter2" from PNG text Comment`. That one string reaches the solve
     path, the followed list and the writeup. The archive view shows the same on the entry. A lock that stays
     shut says how many keys were tried.
   - **Not in this slice.** OpenSSL's salted format, keys derived by hashing a pool string, case
     changes or any other mangling of a key, passwords in CP437, and encrypted PDFs.
   - **Done when.** Generated fixtures, no new binaries: a ZipCrypto entry and an AES-256 entry each
     opened by a password in a text entry beside them; the same with the password base64 in prose;
     a password inside a first locked entry that opens a second; a PNG text chunk's password opening
     a ZIP appended to the PNG; a hex AES-CBC blob and a key in different entries; a Vigenère flag
     and a XORed PNG whose keys sit in a comment; an entry whose password is nowhere, listed with
     the count; a wrong key that passes the check byte refused by the CRC; a tampered AES entry
     refused by its HMAC; a pool of 5,000 lines capped and said so; 300 locked entries against a
     full pool finishing inside the clock; a Vigenère text under 1,024 wrong keys reporting nothing.

   **After the design review** (Codex Sol, high, 2026-12-22). These replace what they contradict above.

   - Under the classical ciphers a flag needs a whole known tag of four letters or more, and only
     the first 64 strong keys are tried on the tag alone: 64 keys, 3 ciphers and 2 such tags against
     26^4 is one false flag in about 1,200 texts. Any other key also needs the text to read as
     English. Playfair is left out: it drops the braces, so nothing it gives can be proved. XOR
     and AES need a named flag in output that is at least 85% printable.
   - An IV comes only from a line that names one (`iv`, `nonce`), zero, or the first block. At most
     8, so a blob costs keys times 10 and never keys times keys.
   - At most 256 locked entries are kept, and 64 enciphered texts or files beside them. The rest of
     the entries are listed as not tried.
   - Locks are tried after every 16 nodes as well as when the queue drains, and what opens is read
     at once, so ordinary files can't use up the nodes first. While files are still waiting, locks
     get at most 10 of the 30 seconds. Enciphered texts and files wait for the queue to drain and
     for the entries, since only an archive can say a key is wrong. The entries leave them 5 seconds. The page's own watchdog
     (`supervisor.ts`) already ends a worker that stops answering.
   - The pool only grows at its end and drops nothing, so a lock's place in it stays true. Strong
     and weak keys have 512 places each, so neither crowds the other out.
   - `zip_open` unpacks under the room left in the walk's 64 MiB, whatever size the entry claims.
   - Under ZipCrypto a wrong key passes both the check byte and the CRC about once in 5 x 10^11
     tries, or 6 in 10 million for 300 entries against 1,024 keys. That is accepted, and the first
     key that passes is the one shown. An entry that unpacks to nothing proves nothing.
   - Keys are UTF-8 as written, with no normalisation, 1 to 64 characters.
   - A run of base64 or hex inside a longer text goes to Mantis only when it decodes to readable
     text or a file Trawl knows. Mantis's solvers spent the walk's whole 30 seconds on 16 runs of noise.
   - A key close to the right one can give a flag too: under XOR `hunter3` turns `xor_again` into
     `xnr_agaio`, and a Vigenère key sharing four letters keeps the tag. So a message is
     tried with every key and the answer that reads best is shown, with how many there were. Two
     answers that differ only in digits score the same, and the key written first wins. Among files, a PNG
     whose checksums hold wins; a ZIP, JPEG or PDF is not checked that far. With only
     the near miss in the file, that is what gets reported.
   - The 300-entry test means no hang and an honest reason. AES costs about 1,024 key derivations an
     entry at most, so on a slower PC the later entries say time ran out and after how many.
   - Messages are looked for in up to 1 MiB of unrecognised bytes. Longer ones are only tried as files.
     A message sees the whole pool in one call, which can run past the 30 seconds by itself: about 3
     seconds in the browser at worst, for 1 MiB under 1,024 keys.
   - Reviewed by two subagents on different models: Codex Astra declined the topic.
   - Added to "Done when": a locked entry listed before 250 ordinary ones still opens; a forged size
     on a deflate bomb stops at the limit; the 300-entry test runs on AES-256; 300 locks show the cap.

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

   **Decided** (Yuvi, 2026-12-22): a batch is one challenge's handout. Folders as challenges, each
   subfolder its own set, stays out.

   **Design** (2026-12-22, before code). Four steps, each committed on its own.

   - **Step 1, the set.** Rewritten after the design review (Codex Sol, high, 2026-12-22): the first
     draft read the whole set in one worker request on one walk, so one hostile file could hang,
     starve or outspend the rest.
     - **One job a file.** The page runs the set, one file at a time, each an ordinary `analyse`
       request with its own walk, budgets and watchdog. Each result is kept as it arrives, so a
       file that crashes or hangs costs only itself. A single file takes today's path, and its
       result doesn't change.
     - **Keys go round.** An answer also carries the keys its file gave up, and whether it still
       wants some: an entry stayed shut, or it held something that may be enciphered. Once every
       file is read, each file that wants keys runs again from the start with the other files'
       keys, and again when a later round finds more. It stops when nothing new
       turns up, or 5 minutes after the first read of every file ended, and says so if keys were left
       untried. Every file gets that first read, however long the others took. A cipher solved with a
       near-miss key in round one is judged again in round two against every key.
     - **Fair and in order.** Files run in order of path, then size, then date, so drop order can't matter. Other files' keys
       get 512 places beside a file's own 1,024, half of them for labelled keys, taken in turn
       from each file so none crowds out the rest. At most 32 of the 64 keys sure enough to
       prove a letter cipher on the tag alone come from other files. The file's own keys go first.
     - **Origins.** A key from another file says so: `"hunter2" from line in notes.txt`.
     - **Limits.** 64 files a set, and 256 MiB for each. There is no limit on the total, which would let one
       large file shut out the rest. Any past a limit, any empty one and any the browser can't read are
       listed with the reason. The page keeps `File` handles, not bytes, and reads one
       file at a time.
     - **Identity.** Each run has its own request id, and the worker's cache and every answer already
       carry it. An answer goes to the file its id belongs to, or nowhere. The plane and extract
       buttons need the file's pixels, so choosing another file and pressing one first sends that
       file's bytes in a `hold` request, which decodes them under that file's id. It queues behind the
       job running and never ends it. The watchdog times it like any other request.
     - **Getting files in.** Drop, paste and the picker take every file. A dropped folder is read
       through `webkitGetAsEntry`, with paths kept in the names, at most 1,000 entries and 8 levels,
       and a line says when it stopped short. A browser without it says folders can't be read.
       `.DS_Store`, `Thumbs.db`, `desktop.ini` and `__MACOSX` are left out.
     - **The page.** A list of the files above the rack, each with its state, its format and what was
       found, filling in as they finish. It opens on the first file with a find, and leaves a
       person's own choice alone after that. Flags from every file show together at the top, each
       naming its file. The writeup covers the set. The tool rack stays per file.
     - **IHDR repair** opens the repaired image as a file of its own and keeps the list. It doesn't
       replace the original or join the keys.
     - **Built 2026-12-22.** `src/lib/worker/batch.ts` runs the set, `src/lib/dropped.ts` reads the drop
       and `FileList.svelte` shows it. An entry opened from an archive joins the list the way a repaired
       image does. All 55 repo samples give the same single-file result as before, and the benchmark
       reads 3 of 37, 0 of 6 and 32 of 32, unchanged. Two reviews changed four things: a file's own keys
       are all tried before another file's, quick files are read again before slow ones, a request that
       is lost takes only itself down, and decoding a text leaves the set loaded with a way back to it.
   - **Steps 2 to 4** each get their own design and limits here before code, held to these:
     - **Step 2, checks between files,** also run over the entries of one archive, so a handout ZIP
       gets the same. Two images of one size: their XOR and difference go to the sweeps. Two other
       files of one length: their XOR, kept only when it is a known file, readable text or a flag.
       Pairs are taken by same format, then size, then name, 64 at most, and the rest are counted.
       No source over 32 MiB, one derived buffer at a time, 128 MiB derived in all, 30 seconds.
       Numbered pieces: names that differ only in a number, running from 0 or 1 with no gap, joined
       in number order, 256 MiB at most, and kept only when the join is a file no single piece is.
       **Design** (2026-12-22, before code, rewritten after a review found 13 faults in the first draft).
       It replaces the pair order above.
       - **A made file is a file.** Whatever a check makes joins the list as a file of its own, read by the
         ordinary `analyse` request with its own budgets and watchdog. Its row names the files it came
         from, which is the only link shown. Made files are never used to make more, so a handout cut
         into pieces is joined and read but its entries are not paired. At most 16 are kept.
       - **Sources.** The files of the set, and the entries of any ZIP among them that the page holds
         whole: `entry.bytes` as long as the archive says, with no read error. Others are counted in the
         notes. A ZIP dropped alone counts. The list appears only if something was made, and the ZIP is
         read again only when a made file gives it a key. At most 256 sources, in the set's order.
       - **When.** After every file's first read and before keys go round, so a joined ZIP is tried with
         the set's keys and gives its own. Once keys have gone round, the checks run once more for
         entries that opened since, and keys go round again, with their own 5 minutes, if that made
         anything. The checks' own limits cover both passes together. `readSet` asks for made files
         through a callback that answers with their names, and works out its order again.
       - **Who does what.** `src/lib/worker/combine.ts` picks pairs and joins from names, sizes and
         headers. A `combine` request hands the worker two files, both transferred, and is answered
         `made` with one file or none. The page waits for it in `runs` like an analysis. A pair that
         crashes, hangs or will not decode counts as none, is not asked again, and is counted in the
         notes; what was queued behind it is. The
         worker lets go of its cached pixels first, so the page marks nothing as held.
       - **Images,** PNG, BMP and GIF of one width and height, read from the header, and 16 million
         pixels at most, refused before anything is inflated. Rust makes the XOR and the difference
         modulo 256 of the red, green and blue values. Two measures over horizontal neighbours: how many differ,
         and by how much on average, going the short way round 256. Unrelated pictures combine into
         something at least as busy as the busier one. So a result is kept when the first measure is
         under three quarters of the two sources' average, or the second under half of it, and the
         plainer of the two results is the one shown. Each source is in one picture kept this way at
         most. Otherwise the LSB sweep runs on both and one is kept only for a flag. It is written as a
         24-bit BMP, which Trawl already reads. Alpha is left out.
       - **Other files** of one length: the XOR is kept when it is a known file, at least 85% printable,
         or holds a flag, and equals neither source.
       - **The bytes that differ,** of the decoded pixels for images and of the file for others: the
         first 1 MiB of each side's, their XOR and both differences, in order, kept only for a flag.
       - **Joins.** Two pieces or more, from one folder of one source, with names alike but for one number,
         running from 0 or 1 with no gap; or `.z01` onward followed by the `.zip` of that name. Kept
         when the first piece starts a known file and no later piece does. A ZIP may be cut between
         entries, so there the test is that the first piece has no end record. Also kept when
         reading the join shows a flag, or text that decodes to a known file, that no piece shows.
         Numbered screenshots each start a file, so they are not joined.
       - **A flag alone** keeps a made file only when no source already shows that flag.
       - **Order.** Joins first, then image pairs and other pairs in turn, so many files of one kind
         can't keep the rest out. Pairs whose first bytes match go first, which settles copies before
         anything is compared with them, then those nearest each other in the set's order. A pair may
         cross formats, and may cross from one archive to another. A copy uses up no pair.
       - **Limits.** 64 pairs, 32 MiB a source, 128 MiB made from pairs, and 30 seconds, looked at before each
         pair. A join may be 256 MiB, since it is only read. What a limit left out is said in the notes.
       - **Done when.** Fixtures: two noise images whose XOR is a picture, and two whose difference is; a
         photo and its copy with text written over it or in its low bits; a flag spelled by byte
         differences; a one-time pad beside its ciphertext; a PNG and a locked ZIP in pieces, the ZIP's
         password in a third file; all of them again inside one ZIP. Nothing made from unrelated photos,
         two unrelated text pages, identical files, a file of zeros, numbered whole files, or pieces
         with a gap. Each in either drop order, a malformed image in a pair, a pair that hangs, and a
         pair past each limit. The benchmark loses no row.
     - **Step 3, RSA across files.** PEM and DER keys and certificates, with lengths, algorithm and key
       size checked before use. Moduli are checked for a shared factor, and three ciphertexts under
       e = 3 get Hastad's attack. A result counts only when the root is exact and encrypts back.
       Keys over 64 KiB and numbers over 8,192 bits are refused before they are parsed as integers.
       At most 64 moduli, 16 ciphertexts to an exponent, 512 combinations and 10 seconds.
       **Design** (2026-12-24, before code; one reviewer, two rounds, 21 findings, all taken).
       - **A recovery is a made file,** as in step 2: it joins the list, says which files it came from,
         is read by `analyse`, counts toward the 16 kept, and is never used to make more. With a
         ciphertext it holds the message. With none, it is a short text of n, e, p, q and d.
       - **Who does what.** `Combiner.pass` sends one `rsa` request after the joins and before the pairs, so
         a set of pictures can't use up the 16 first. It holds every source of 256 KiB or less, 16 MiB
         in all. `src/lib/analysis/rsa-set.ts` does the work in the worker, on the attacks in `rsa.ts`,
         and stays in TypeScript for `BigInt`. The page reads no key and no number. The second pass
         asks again only when it has a new source, and a recovery made once is not made twice.
       - **What is read from a source.** (1) PEM blocks: `PUBLIC KEY`, `RSA PUBLIC KEY`, `PRIVATE KEY`,
         `RSA PRIVATE KEY` and `CERTIFICATE`; the same five as bare DER. (2) Text that names numbers:
         n, e, c, ct, ciphertext, d, p and q, in either case, quoted as in JSON or not, with an optional
         number after the name (`n1`, `c_2`), or a list in brackets, decimal or 0x hex. (3) Otherwise, a
         file as long as a modulus on hand, as it stands or after hex or base64, or a file that is one
         integer. That is a loose ciphertext: it goes with every modulus larger than it, those of its
         own byte length first. Loose ones count within the 16.
       - **Reading text.** One pass forward over the text. A list ends at the next `]`, found with `indexOf`;
         with none ahead, no later list is looked for. A number too long for 8,192 bits is refused by
         its digits, before `BigInt` sees it.
       - **DER.** A reader of nested lengths over one buffer: definite lengths only, each inside its
         parent, no recursion past the fixed shapes above. `PUBLIC KEY`, `PRIVATE KEY` and `CERTIFICATE`
         must carry the rsaEncryption identifier. The two PKCS #1 shapes have none, so without a PEM
         header they need a modulus of 512 bits or more and an odd e between 1 and n. An integer is
         positive and under 8,192 bits by value. A modulus is odd and at least 16 bits. Encrypted and
         OpenSSH keys are not read, and the notes say so.
       - **What goes with what.** Numbers with one suffix in one source belong together, lists by
         position. One plain n, e and c in one source were already tried by the walk, so here they are
         tried only with something from another source.
       - **Order of attack,** cheapest first: key files, d, or p and q; a factor shared by two moduli;
         the exact root of a ciphertext under a small e; Hastad; Wiener; and Fermat last. Wiener and
         Fermat run on each modulus that has a ciphertext, loose ones included. A shared factor counts
         only between moduli of 256 bits or more, and when it is at least a quarter as long as they are.
       - **Changes in `rsa.ts`.** `wiener` builds its convergents as it goes and stops once the denominator
         is longer than a quarter of n, in place of 256 steps, which miss a 700-bit d under a 4,096-bit
         key. `fermat` looks at the clock every round, and takes 2 seconds or what is left, if less.
         `known` uses a given d. `parse` reads names in either case and in quotes, and `toBytes` takes off
         right PKCS #1 v1.5 padding or the zeros in front, and nothing else. It drops everything up to
         the first printable byte today, which spoils a PNG. The walk and the Peel tool gain all of this.
       - **Hastad.** Three ciphertexts under e = 3 whose moduli are pairwise coprime and which are not all
         equal: joined by the remainder theorem, then the exact cube root, which must be over 1.
         16 ciphertexts make 560 threes, so the last 48 are left out and counted.
         A loose ciphertext joins in only when the number in its file name is that of one key alone.
       - **When a result counts.** Each test applies when its numbers are there: p times q is n and they
         differ; a private exponent takes 2 back to itself through e; and a message raised to e gives its
         ciphertext, under every modulus used. The message of a loose ciphertext, or of a d with no e,
         must also have right PKCS #1 v1.5 padding, which is removed, or be at least
         85% printable, a known file, or hold a flag. OAEP is left out.
       - **Limits.** The numbers above, each checked before the arithmetic it bounds, with the 10 seconds looked at
         between operations and covering both passes. The largest single operation, a private exponent
         of 8,192 bits, took 0.4 s here. A repeated modulus counts once. A pairing
         the clock left untried is counted in the notes. What a limit or a refused key
         left out is counted in the notes, and so is a source over 256 KiB whose first bytes are a PEM
         header or a named number.
       - **Settled while building.** A lone file of 256 KiB or less is checked too, since one file can
         hold several keys. A list of ciphertexts under one modulus is one message in pieces. A lone c
         beside several moduli is tried under each, like a loose one. A file with only a d, or only one
         prime, is not matched to a key in another file. A list is read to 512 numbers, and a message with
         a piece past that, or a piece too long, is not made, since it would have a hole. Only moduli of
         256 bits or more are tried on a loose ciphertext.
       - **Done when.** Fixtures: a private key beside a padded ciphertext, raw, hex, base64 and one integer; a
         public key with close primes beside one, and one with a small d; a public key with e = 3 beside
         an unpadded one; a message that is a PNG; n, d and c with no e; one JSON file with a small d; three
         keys and three raw ciphertexts numbered alike; two certificates that share a prime, with and without
         a ciphertext; three `n, e, c` files under e = 3; the same three in one file as lists, as numbered
         names and as JSON; all of them inside a ZIP, and in either drop order. Nothing made from
         unrelated keys, an EC key, an ECDSA signature, small numbers named n that share a factor, one key
         given twice, a modulus that is a square, a ciphertext of the wrong length, or three ciphertexts
         under two moduli. Malformed: a length past the end, an indefinite length, an integer over the
         limit, zero and even moduli, and 256 KiB each of `n` and spaces, of unclosed `n=[` and of digits
         and commas in a list, none of which may hold the worker. Each limit is hit once and named in the
         notes. The benchmark loses no row.
     - **Step 4, hives together.** SYSTEM, SOFTWARE and NTUSER in one set make one USB timeline. At
       most 8 hives, each under its own reader's limits, 2,000 rows and 10 seconds.
       - **What it adds.** No single hive says which user opened a stick. SYSTEM ties a volume ID to a
         device, and NTUSER.DAT keeps the volume IDs a user opened, each with a time. SOFTWARE keeps
         the name a volume was given. The timeline joins the three on the device's serial.
       - **What Rust reads more of,** in `registry.rs`, reported for a single hive too. From SYSTEM,
         `MountedDevices`: values named `\??\Volume{id}` or `\DosDevices\X:` whose data is UTF-16 text
         naming a `USBSTOR` device, read raw up to 1,024 bytes, since a value's data is only a preview
         today. From a user's hive, the `MountPoints2` keys named `{id}`. From SOFTWARE,
         `Microsoft\Windows Portable Devices\Devices`: the keys that name a `USBSTOR` device, with
         their `FriendlyName`. At most 4,096 of each, and what is past that is counted.
       - **Who does what.** The combiner sends every source whose first bytes are `regf`, up to 8 and
         64 MB each, in one `hives` request, after the RSA step and only when a new hive has arrived.
         Two are needed. The worker reads each with `registry_hive`, checks the clock between hives, and
         a pure function in `src/lib/analysis/usb-timeline.ts` joins the reports. A hive that will not
         read is counted and leaves the others.
       - **How devices match.** By serial, ignoring case and, on a real serial, one ending `&` and
         digit, which `USBSTOR` adds and `USB` does not. A serial Windows made up names a port on one machine, so it matches
         only through one SYSTEM hive. A volume ID that two SYSTEM hives give to different devices is
         tied to neither.
       - **What is made.** One text file, `USB timeline, 3 hives`, made from the hives it used, and only
         where a stick is in two of them, by its serial or by a volume ID that SYSTEM ties to it. What
         `USB` alone lists, such as a keyboard, is counted and left out. It joins the list like any
         made file, so it is searched for flags, saved and written up. A row is a time, what was written then, the device, its serial,
         the volume's letter or name, and the hive's file name. Rows run oldest first, and those with no
         time come last. Each says that a key was written, never that a stick was plugged in, for the
         reason `registry.rs` gives. A tab or line break inside a name is shown as a space.
       - **When a later hive arrives,** from an archive opened with a key, the timeline is made again and
         joins the list beside the first, and a note says each names the hives it came from.
       - **Not in this step.** The install, arrival and removal times under a device's `Properties` key,
         `setupapi.dev.log`, and transaction logs.
       - **Done when.** Fixtures built in code, by Rust's test builder and one in the page tests: the
         three hives of one machine in either order and inside one ZIP; a volume ID tied to a stick and
         to a user; a serial in different case; two users. Nothing made from: one hive, two hives with no
         device in common, one hive given twice, two machines that share only a made-up serial, a SAM
         beside a SYSTEM. Malformed: a truncated hive beside a good pair, `MountedDevices` data of odd
         length, empty, over 1,024 bytes and with no `#`. Each limit hit once and named in the notes. A
         flag in a volume name is found. Benchmark loses no row.
     - Whatever a limit leaves out is said on the page. Each has fixtures that work, that must not, that hit a limit, that arrive in another order
       and that are malformed.
   - **Links.** A link between two files is shown only where a key, a check or a join used both.
   - **Done when, for step 1.** Generated fixtures: a locked ZIP and a text holding its password
     open in either drop order; one password opens two ZIPs; a password inside the first ZIP opens the
     second; a Vigenere text whose own file holds a near miss and whose neighbour holds the key reads
     right; a file with 5,000 lines can't keep another file's password out; a set nobody can open
     ends; a hang in the first file still leaves every other file read. Every repo sample gives the same single-file result as before, field for field. A file
     that crashes, hangs, is empty or can't be read leaves the others whole; 65 files list the last
     with its reason. Planes and extracts read the file chosen, during a run and after a restart, and
     a late answer never lands on another file. Keyboard use of the list; 375, 768 and 1440 px. The
     benchmark runs each challenge's files as one set and loses no row.

5. **Formats and techniques still missing**, in rough order of how often beginner and
   intermediate CTFs use them. Each item is a slice of its own, and the benchmark's misses may
   reorder them. That reordering applies inside this list only; slices 1 to 4 keep their order.
   - done: steghide extraction (JPEG, BMP, WAV, AU), with an empty passphrase and then the key pool.
     Trawl opens unencrypted files and steghide's default cipher, and names the other ciphers.
     It doesn't open hidden files over 1 MiB, or look in more than 64 covers in one file.
   - done: QR codes, Code 128, Code 39 and EAN barcodes in PNG, BMP, GIF, JPEG and WebP images, as
     the picture looks and in each bit plane or GIF frame. Still unread: Data Matrix, Aztec, PDF417,
     Micro QR and tilted barcodes. Kanji in a QR code are not decoded; each shows as a mark.
     Work is capped, so a picture built to be slow can hide a code, and past 16 megapixels the top
     bits go unread
   - done: USB captures in pcaps (USBPcap and Linux usbmon link types): keyboard reports typed back
     out on a US layout, mouse movement drawn, and what a USB stick sent joined up and searched.
     Report descriptors are not read, so tablets, mice that pack two distances into three bytes and
     keyboards that send one bit per key are left as streams. A mouse in a capture inside another
     file is not drawn. Tested on captures built by hand, not yet on one from a real device
   - done: MP3, FLAC and OGG, decoded by the browser's `decodeAudioData` on the main thread (a worker
     has no `AudioContext`) and handed to the spectrogram, Morse and DTMF. Lossy decoding destroys low
     bits, so the LSB sweep runs only on 16-bit FLAC at 8 to 96 kHz, which decodes exactly. Reads at most
     57.6 million samples, ten minutes of 48 kHz stereo. Still unread: the low bits of 24-bit FLAC,
     sound inside another file, and whatever format the browser itself cannot decode
   - done: zero-width characters, Unicode tags, variation selectors and trailing whitespace hiding
     text, in a file or a paste. Still unread: stegsnow with `-C` or a password, and UTF-16 files
   - done: gzip, bzip2, xz and tar opened, with bzip2 and xz written out the way inflate is, and
     ZIP entries packed with either. A packed file gives its first 32 MB. Still unread: xz filters
     other than LZMA2, encrypted ZIP entries over bzip2 or xz, and bzip2 or xz in a paste. 7z and
     RAR stay detected only
   - done: the PNG colour-key `tRNS` gap. For colour types 0 and 2 a pixel matching the key now
     decodes to alpha 0. The planes and the sweep read only red, green and blue there, so nothing
     on screen changes

### TLS opened with its key log

Asked for on 2026-12-30. A capture handed out with an `SSLKEYLOGFILE` has everything needed to
read its TLS. Trawl uses the secrets it is given and never guesses one.

- **What comes out.** A classic pcap of raw IP packets holding the decrypted bytes, between the same
  addresses and ports, in the order the records finished arriving. Every capture reader then works on
  it unchanged.
- **Where the keys come from.** (1) A key log among the files of a set, matched to a capture by the
  client random both hold. (2) Inside the capture itself: a pcapng decryption secrets block, or key
  log lines sent over a readable stream.
- **What is opened.** TLS 1.3 with AES-GCM or ChaCha20-Poly1305, including early data and key
  updates. TLS 1.2 with the same ciphers. A record counts only when its tag checks, so nothing wrong
  is shown.
- **What is not.** The older CBC suites, the 8-byte-tag CCM ones, QUIC, DTLS, and RSA key exchange
  opened with the server's private key. A connection with a key and an unread suite is counted and
  said.
- **Finding a connection.** Each unbroken run of a TCP direction is searched for a ClientHello whose
  random the key log names, so STARTTLS and proxies work and a reused port is two connections.
  A lost packet ends that direction, since the record after it can't be found or numbered. A
  connection that opened only in part is counted and said.
- **Limits.** 64 MB of plaintext a capture, 65,536 hellos, and captures up to 64 MB in the set checks.
- **Steps.** 1: hashes, key derivation and ciphers, each against published vectors. 2: records to
  capture. 3: a key log in the set. 4: keys inside the capture. Later: HTTP/2 headers and compressed
  bodies. The sample speaks HTTP/2, and its bodies read without them.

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
