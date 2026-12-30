# Roadmap

Where Trawl is. Checked means built, tested, and working today: in the browser,
or on your own machine for Remora's scanner.

## Done

### Reading things

- [x] PNG, all colour types and bit depths, interlaced or not
- [x] BMP and GIF, every frame of an animation and the difference between each
      pair, each one run through the steganography detectors as an image of
      its own. A BMP that holds more rows than its header declares can have
      its height put right and be read again
- [x] WAV, 8 through 32-bit, mono or multichannel
- [x] FLAC, MP3 and Ogg, decoded by your browser, up to 57.6 million samples (ten
      minutes of 48 kHz stereo)
- [x] JPEG structure, and the compressed numbers underneath it, baseline or
      progressive
- [x] A string you paste, which needs no file at all
- [x] Finding files buried inside other files, and saving them out
- [x] Text, metadata, entropy, and checksums on anything you drop

- [x] ZIP archives, read twice and compared. A zip describes itself in a local
      header before each file and again in a central directory at the end, and
      readers only consult the directory, so a disagreement between the two is
      how an archive hides something. Trawl reports entries the directory never
      lists, sizes and checksums the two copies argue about, bytes before the
      first header, bytes appended past the end, and the comments nothing shows
- [x] Reading inside the archive too: each entry inflated and scanned, so a flag
      in a file inside the zip, including one appended to a PNG, shows in place
      without saving it out and unzipping it first
- [x] Recursive embedded-file analysis: ZIP entries and carved files go through
      the same pipelines automatically. A shared budget limits depth (8), total
      children (256), aggregate bytes (64 MiB), and time (30 seconds).
      Skipped and errored children are reported in place.
- [x] PDF documents, walked the way a ZIP is: every object found independent of
      the cross-reference table, then the table read separately and compared.
      An object the table no longer points at is a leftover from an earlier
      revision that a reader would never open. Streams are inflated the same
      way a compressed PNG chunk is, so a flag hiding in one gets read, not
      just reported as unread. The document's own `/Info` metadata, whether it
      is encrypted, and what it attaches are read too. A cross-reference stream
      in place of the classic table is detected but not decoded, so an object's
      standing against it stays unmarked and Trawl does not guess

- [x] ELF binaries, read for what their own tables declare: the header, the
      section table, the segments the loader maps, the libraries needed, and
      the dynamic symbols split into what the file calls and what it offers.
      The defences are read the same way, from the headers that carry them,
      and a protection the file never mentions is reported as undeclared
      rather than as off, since a missing `PT_GNU_STACK` is the kernel's
      decision to make and not a claim the binary made. Nothing is
      disassembled: what the code does is a different question, and answering
      it wants a tool built around a session that outlasts one file
- [x] PE binaries, the Windows half of the same reading, brought to the same
      shape so one panel reads both. Where ELF names a table by where it sits
      in the file, PE names almost everything by where it lands in memory, so
      every read goes through the section table to translate between the two.
      What one format carries and the other has no counterpart for is reported
      as absent and never filled in: a PE has nothing RELRO would describe, and
      saying "none" there would report a defence as missing that was never
      available to it

- [x] Windows registry hives, for tracing which USB stick was plugged in
      when. Every other format here describes itself in a table; a hive is a
      tree of cells pointing at each other by byte offset, so it is walked
      from the root rather than listed. Every key carries the time it was last
      written, which is what makes a hive worth reading: the keys Windows
      touches when a device is connected are the best evidence in the file for
      when a stick was last plugged in. Trawl reports them as that and no more.
      A hive is not a connection log, nothing says a device was ever removed,
      and a driver can rewrite a key without anyone touching a port. The one
      thing inferred outright is the serial, because the rule is exact, not
      probabilistic: an ampersand in the second position of an instance
      identifier means the device reported no serial and Windows generated one,
      so that serial names the port, not the stick, and does not follow the
      stick between machines
- [x] SQLite databases, read for their tables and rows, and for the rows that
      were deleted but never left. A raw scan already finds a flag sitting in
      a database; this says which table a row was in, and whether it is one a
      query would still return. Each table's pages are walked twice, the way a
      ZIP is: once down the live cell list, and once through the free space,
      where a deleted row's bytes sit until something reuses them. Deleting a
      row overwrites its first four bytes with the freeblock's own header, so
      the leading column is usually gone, but the surviving column types and
      values exactly fill the freed space, and that fit is the handle used to
      carve the record back out
- [x] Packet captures, classic pcap and pcapng, read for the protocol mix, the
      conversations, the DNS questions asked, and the reassembled TCP streams. A
      raw scan already finds a flag that sits whole inside one packet; this finds
      the one that does not. TCP breaks a stream into segments, and in the file
      one segment's payload is followed by the next packet's headers, so a flag
      crossing that boundary is interrupted by bytes that are not part of it.
      Following the sequence numbers and laying the payloads back in order is the
      only way it reads again, and the same reassembly finds a whole file carried
      over a connection, its signature sitting mid-packet
- [x] What each UDP sender sent to each receiver, joined in capture order, with
      packets that carry the evil bit of RFC 3514 kept apart
- [x] TLS 1.3 and 1.2 decrypted with a key log, from another file of the set or
      from inside the capture. It opens AES-GCM and ChaCha20-Poly1305, and what
      was sealed comes out as a capture of its own that the other checks read

### Cuttlefish, the steganography half

- [x] Bit-plane wall: every layer of an image shown at once
- [x] LSB sweep: up to 84 ways of reading hidden bits, tried in one go
- [x] Chi-square attack (Westfeld and Pfitzmann, 1999)
- [x] RS analysis (Fridrich, Goljan and Du, 2001)
- [x] Palette: reads messages hidden in the choice between identical colours
- [x] Audio LSB sweep
- [x] Spectrogram, for pictures drawn into sound
- [x] JSteg extraction from JPEG coefficients
- [x] Coefficient statistics, with the value counts shown
- [x] AES-CBC run on a file that carries its own key. The hex key and IV come
      out of the metadata and the base64 payload from nearby, tried across the
      key sizes and shown only when the result reads as text. A wrong key turns
      AES into noise, so a file with no key in it stays silent. The cipher is
      written out here the same as every other, with nothing pulled in
- [x] Windows Group Policy passwords, the `cpassword` in files such as
      `Groups.xml`, decrypted with the key Microsoft published
- [x] A file whose bits all sit a few places late, which hides its signature,
      moved back and opened like any other

### Mantis, the cryptography half

- [x] Spot an encoding and peel it, over and over, until plain text falls out.
      Compression does not stop it: a layer that peels to a gzip or zlib stream
      is inflated in the browser and peeled in turn, within the same layer
      budget
- [x] Sixteen encodings: base64, base58, base32, ascii85, hex, morse, binary,
      uuencode, quoted-printable and the rest
- [x] Bacon and Polybius, the classical ciphers that need no key: five A/B
      symbols to a letter, or pairs of one-to-five digits through the 5x5
      square. To a letter scorer their ciphertext reads as plainly as the
      plaintext, so they go to the same greedy unwrap the structural encodings
      use rather than the readability search. The unwrap stops once it lands on
      a word, so a short decode is not eaten again as base64
- [x] Brainfuck, run and not decoded: the program is the ciphertext and what it
      prints is the answer, on a bounded tape with a cap on steps and output
- [x] JSFuck, on its own or inside a page: the values its six symbols make are
      worked out, and the script they spell is shown and never run
- [x] Caesar, solved without being given a shift: every shift tried, the
      readable one kept
- [x] XOR key recovery, single byte and repeating key, with the key length
      worked out and never asked for
- [x] Hash identification, which names every format a shape allows instead of
      picking one and sounding sure
- [x] A crib attack on flag shapes. No cipher here enciphers punctuation, so the
      braces of `flag{...}` survive being encrypted and the letters in front of
      them are a tag. Assuming a tag anyone would recognise settles those key
      positions by subtraction and leaves a handful to search exhaustively, which
      reaches keys no amount of counting or climbing could: a six letter key out
      of twelve letters, two per position
- [x] Cribs ranked by what they had to get right, never by how the answer reads.
      A tag longer than the key reaches some position twice and has to agree
      with itself, and a wrong guess almost never does. That check is the only
      part of a crib that could have failed, so it is the only part that is
      evidence, and it decides. Readability cannot: `testCTF{W3lc0me2DaD@sh}` is
      a correct answer that reads like nothing at all
- [x] Layers, one key at a time. Two keys applied in turn are one cipher with a
      longer key, so they can never be recovered separately from the text alone.
      Given the first, the second is an ordinary problem again: applying a key
      that leaves something still enciphered now offers keys for what is under it
- [x] Vigenère keys worked out by climbing rather than counting. A column is
      solved by counting the letters in it, and a short text leaves two or three
      per column, which is nothing. Climbing judges a key letter by every trigram
      its letters touch instead, and on the shortest texts by the words the whole
      thing spells, since the spaces are evidence a letters-only view throws
      away. That took recovery from twelve letters per key position down to five:
      a seven letter key now comes back exactly from thirty-seven letters, and
      within one letter from seventeen
- [x] Vigenère, with the key and its length both worked out from the text,
      including keys stacked one on another: enciphering three times with keys of
      three, five and two letters is one cipher with a thirty letter key, and
      thirty letters is an ordinary key given a page to find it in
- [x] Autokey, where a keyword starts the shifts and the message carries them on.
      Keys up to twenty letters, with at least eight letters of text for each
- [x] Affine, all 312 keys tried, of which Caesar is twenty-six
- [x] Hill, the 2x2 case: every invertible key mod 26 tried, roughly 211,000 of
      them, the same brute force affine's smaller space gets. A 3x3 key is 26⁹
      and stays out of reach
- [x] Playfair's grid, enciphered and deciphered, but not solved blind: a single
      swap in the key square changes almost every digraph it produces, so
      nothing short of the exact grid reads, and no realistic search finds one
      grid out of 25! by trying swaps. That was measured, not assumed. A grid is
      applied in the key box instead, the same as a Vigenère guess
- [x] Transposition, rail fence and columnar, where the letters were never
      changed and only moved
- [x] Columnar transposition wider than eight columns, where trying every
      arrangement stops being possible: the order is built up instead, a few
      chunks at a time by which trigrams continue best, with several candidate
      starts kept alive and no commitment to the first one, then polished by
      the same kind of swap a narrower grid solves outright. It needs enough
      rows per column to say anything at all, and below that it says nothing
      and does not guess
- [x] Simple substitution, solved by climbing and not by counting, against a
      trigram census of English measured from a corpus and committed as text.
      The ciphertext can be in another alphabet, such as Greek
- [x] The ciphers that need no key, tried on dropped text files too, when the
      file holds an enciphered flag's shape. What they read counts only when
      there is a flag in it
- [x] A letter frequency table, with the index of coincidence and every repeated
      pair and triple, for when no attack fires and the shape is the answer
- [x] A list of keys worked out of the text when you have none. Each is what
      falls out of splitting the letters into that many columns and counting
      each one, with no list of common keys behind it, so a different ciphertext
      gives entirely different keys. Keys are shown with how many letters each
      column had, since that decides whether a key is worth anything. Clicking
      one applies it
- [x] A key box, for the keys no amount of text would give up. Vigenère needs
      about sixty letters before its columns say anything, and a short puzzle has
      neither that nor an answer a scorer could confirm, so a supplied key is
      applied across Vigenère, Beaufort and XOR and every result shown unjudged
- [x] A short wordlist tried automatically, filling the gap between forty letters
      and sixty where a guess can be checked but a key cannot be counted out
- [x] Every rotation laid out when nothing reads, letters, digits and letters
      together, Atbash and reversed, ordered by which of them decode onward.
      Answers that are tokens or keys read like nothing, and against those the
      scorer is blind, not wrong, so it stops guessing and hands over the list
- [x] RSA: small exponent, two or three close primes, a shared prime between two
      keys, and a private exponent chosen too small. With e up to 7, a message known
      but for a few bytes, from the text its script joins to the secret
- [x] A flag cut in two and multiplied into one number, in a file of its own
- [x] NTFS disk images: their files, alternate data streams and deleted files, with streams
      numbered in a row joined as one. An image of a whole partitioned disk isn't opened yet
- [x] Punctuation in Morse, written out, or in sound among mostly letters and digits

### Remora, the web-exploration half

- [x] A guard on where the scanner may reach, refusing loopback, private and
      link-local addresses, the cloud metadata endpoint among them, resolved once
      and connected to the vetted address so a name cannot answer public and turn
      private a moment later
- [x] A guarded fetch that follows redirects by hand, so every hop meets the
      guard again instead of being trusted by the HTTP client
- [x] A scanner started with one line per system, which downloads a prebuilt
      binary, checks it against a published checksum, and runs it on your own
      machine; the page finds it on its own and switches to a box for the target.
      It takes no repository and no toolchain, and nothing is uploaded
- [x] A token and a single allowed origin, both chosen when the scanner starts,
      required on every request. The scanner is a service on your loopback, and
      this keeps another page on the same machine from turning it into a proxy of
      its own, which matters most once local targets are allowed
- [x] A crawl one level deep: the links, scripts, robots and sitemap followed to
      the pages nothing advertises, and a short list of the places a file gets
      left where it should not be tried by name, the /.git and /.env and a source
      backup among them
- [x] Every page read for a flag in plain sight: in the source, in a comment, in
      a linked filename, and in a response header, the plain `X-Flag` and the
      base64 cookie included
- [x] Encoded flags dug out of the source and headers and kept only when a flag
      falls out of the decoding: base64, hex, ROT13, a reversed-then-base64 ETag,
      a colour written as CSS escapes, and an array of numbers XORed against a
      byte with every byte tried. The same flag-shape filter the offline half uses
      keeps all of it quiet on a page that hid nothing
- [x] Images handed to Cuttlefish. Each is fetched through the scanner and opened
      in a new tab against the same tools a dropped picture gets, so the offline
      half reads a picture off a URL exactly as it reads one off a disk and still
      never touches the network itself
- [x] Active checks, off until you affirm you may test the target, since this
      half sends where the rest only reads: a quote in a parameter to draw out
      an error, a privilege field into an update, the current time into a window
      that only opens for now, an internal marker into a header. They are
      wordlist-driven, held to the target's own host, and bounded by a timeout
      so a stalling endpoint cannot hang the scan
- [x] A box for your own leads, each woven into every position at once, an
      endpoint, a parameter, a field and a header, on top of the built-in list, so
      a name you suspect is tried wherever it might belong without your having to
      say which it is
- [x] Signed tokens forged. A JWT found in a response has its key recovered the
      one way that cannot be fooled, the candidate whose HMAC reproduces the
      token's own signature, whether the site leaked the key in the token's own
      payload or left a weak one a short list guesses. With the key in hand a
      fresh token that names an administrator is signed and replayed against the
      endpoints that answered. SHA-256 and HMAC are written out here too, with
      nothing borrowed
- [x] Flows that take more than one request. Every other active check is one
      request in and one response out, so a flag behind a session stays out of
      reach: the endpoint that holds it answers only to something another
      endpoint handed over first. This reads each response for a value the site
      issued, a cookie it set or a token it named, and carries it to every
      endpoint that answered, as a cookie and as a bearer credential both, since
      a site takes one where another expects the other. It has the same shape as
      the forging pass and runs beside it, except the site gave this value out,
      where the forging pass makes one from a key the site leaked. A JWT is left
      to the forging pass, which reaches further than replaying the token as
      sent

### Onboarding and reporting

- [x] A short guided tour on first load, walking through what to drop in and
      what to look for, using example files it builds in your browser
- [x] A library of 57 demo and practice files in twelve labelled groups,
      runnable or downloadable anytime from the page: three generated flag
      samples, a picture drawn into a WAV spectrogram, that WAV with text in its
      low bits, a clean/modified PNG pair for checking duplicate palette
      entries, and the rest of the corpus under `static/samples/`
- [x] A list of flag shapes that detectors report against, `flag{`, `CTF{`,
      `key{` and more, edited in the header and saved with the page
- [x] A Markdown writeup of the whole analysis, taken to the clipboard or saved
      as a file, with every candidate and finding listed. It is generated on
      your machine and nothing is uploaded

## Next

### Chaining, and several files at once

- [x] Everything one check pulls out goes back through every other check. A
      ZIP hidden in an image's low bits is opened, and a base64 string in a
      photo's metadata is decoded, with each step shown in the solve path
- [x] Passwords found in the files tried on the locks in the files. A password
      in a comment, a metadata field or a text file is tried on every encrypted
      ZIP, steghide payload and cipher Trawl finds, and the lock's own checksum
      decides whether it fit. Wordlists stay out: these are passwords the
      challenge itself handed over
- [x] Several files at once. Drop a challenge's whole handout, as files, a
      folder or a zip, and Trawl reads them together: a password in one opens
      another, two near-identical images are compared, numbered pieces are
      joined, and an RSA key in one file meets the ciphertext in the next
- [x] A run over real past challenges that counts what Trawl finds and what it
      misses, so every miss becomes a test

### Remora

- [ ] A wider wordlist and a deeper crawl, so more of a site's routes and
      parameters are found without a hint to point at them

### Forensics

- [x] USB keyboard and mouse captures in pcaps: the keystrokes typed back out
      and the mouse's path drawn
- [x] gzip, bzip2, xz and tar files unpacked, and every file in them read

### Mantis

- [x] RSA keys read from PEM files

### Steganography still open

- [x] steghide, with no passphrase or one found in the files
- [x] QR codes and barcodes in images, also in a single bit plane or GIF frame
- [x] MP3, FLAC and OGG, for the spectrogram, Morse and DTMF
- [x] Zero-width characters and whitespace that hide text
- [x] Text a program builds in its code, a value at a time, and flags or hex built
      that way under a one-byte XOR
- [x] Flags checked a piece at a time in unoptimised 64-bit GCC builds, put back in order
- [x] Flags a .NET program joins from strings in its code or its fields, plain or
      in hex or base64
- [x] The source of the macros in Office files, apart from old `.ppt` ones
- [ ] F5 detection. The published method needs a re-compressed copy of the
      original to compare against, and Trawl does not have one. Until it does,
      the coefficient counts are shown and you draw the conclusion.
- [ ] Audio hidden by echo or phase rather than by low bits
- [ ] WebP and TIFF, which no CTF has asked for yet

## Not planned

Trawl will not get accounts, cloud storage, history or sharing.

No pwn. It needs a live server to hold onto, which a page in your browser cannot
give it. Web challenges are in reach now, through Remora, but only because Remora
is a separate scanner you run yourself: reaching a site is the one thing the
browser will not do for you.

No password cracking. That belongs on hardware you control, running something
built for it. Trying a password the challenge's own files contain is a
different thing, and is planned above.
