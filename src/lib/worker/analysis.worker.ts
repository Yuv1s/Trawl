import init, {
	aes_probe,
	combine_files,
	combine_images,
	type Combined,
	DecodedPixels,
	file_survey,
	bmp_held_rows,
	bmp_patch_height,
	find_flags_for_tags,
	hidden_text,
	autokey_text,
	gif_codes,
	picture_codes,
	identify_format,
	inflate_stream,
	png_dimensions,
	png_idat,
	png_palette,
	png_patch_ihdr,
	png_structure,
	jpeg_stego,
	jpeg_stego_extract,
	palette_extract,
	palette_stego,
	mantis_with_key_for_tags,
	mantis_packed_pass,
	pdf_stream,
	peel_encodings_for_tags,
	wav_lsb_extract,
	wav_lsb_sweep,
	wav_spectrogram,
	wav_structure,
	key_trial,
	zip_open,
	zip_structure,
	zip_try_keys,
	pdf_structure,
	binary_structure,
	registry_hive,
	sqlite_database,
	steghide_open,
	sqlite_blob,
	ntfs_entries,
	tar_entries,
	unpack_stream,
	pcap_capture,
	pcap_drawing,
	pcap_stream,
	gif_frame_analysis,
	tls_open
} from '$lib/wasm/trawl_core';
import type {
	AnalysisRequest,
	AnalysisResponse,
	AudioSweep,
	ChiSquare,
	DerivedFinding,
	Found,
	GifAnalysis,
	JpegError,
	JpegStego,
	KeyAttempt,
	Made,
	NestedArtifact,
	PaletteStego,
	PdfStructure,
	BinaryStructure,
	RegistryHive,
	SqliteDatabase,
	PcapCapture,
	PeelResult,
	Rotation,
	PeelStep,
	PlaneWall,
	RsAnalysis,
	Sound,
	Spectrogram,
	Structure,
	Survey,
	Sweep,
	WavError,
	WavStructure,
	ZipArchive,
	ZipEntry,
	AesSolved,
	TlsDecrypted
} from './protocol';
import { shiftBack } from '$lib/bits';
import { multiplied } from '$lib/analysis/product';
import { attack, looksLikeRsa, parse, RSA_LIMIT } from '$lib/analysis/rsa';
import { solveSet } from '$lib/analysis/rsa-set';
import { usbTimeline } from '$lib/analysis/usb-timeline';
import { isJpegError, isUdpStream, isUsbStream, isWavError } from './protocol';
import { KEYS_KEPT, KeyPool, type Key, type Known } from './keys';
import { joins, PAIR_PIXELS } from './combine';
import { assertZlibHeader, boundedInflate, compressionOf, isGzip, SeenBytes } from './decompress';

const ready = init();

const SWEEP_BYTES = 4096;
const THUMB_WIDTH = 220;
const CHI_STEPS = 64;

/** 1024 samples is the usual compromise: fine enough in time to read letters,
 *  fine enough in frequency to keep them from smearing together. */
const FFT_WINDOW = 1024;
const SPECTROGRAM_WIDTH = 900;
const CHI_STEPS_JPEG = 64;

/** Kept so a plane or extraction request does not re-send the whole file, and does not
 *  decode the image a sixth time. `id` is the analysis that built it. */
let cached: {
	id: number;
	bytes: Uint8Array;
	inflated: Uint8Array;
	image: DecodedPixels | null;
	/** The WAV the page decoded a compressed sound file to, whose low bits are asked for. */
	sound: Uint8Array | null;
} | null = null;

/** Fraction of bytes a person could read, to tell text content from binary. */
function printableRatio(bytes: Uint8Array): number {
	if (bytes.length === 0) return 0;
	let readable = 0;
	for (const b of bytes) {
		if ((b >= 0x20 && b <= 0x7e) || b === 9 || b === 10 || b === 13) readable += 1;
	}
	return readable / bytes.length;
}

/**
 * What one file may spend inflating, across every stream it holds.
 *
 * A deflate stream turns a kilobyte into a megabyte, so a file under a megabyte can ask
 * for more than a tab holds. Bytes read get scanned for flags and go no further; the much
 * smaller share kept is what crosses to the page.
 */
const INFLATE_WORK_LIMIT = 128 << 20;
const INFLATE_KEPT_LIMIT = 16 << 20;
/** The most one stream gives, so one bomb cannot take what the rest of the file gets. */
const STREAM_LIMIT = 16 << 20;
/** What a gzip, bzip2 or xz file gives, which is often a tar of everything: half what the walk
 *  holds, so the files in it have the other half. */
const PACKED_LIMIT = 32 << 20;
/** Charged for opening a stream however little came out, so thousands of empty ones spend
 *  this budget as well. It leaves room for some thirty thousand of them. */
const STREAM_FLOOR = 4096;
/** Streams can overlap, so bytes alone do not bound the time: one megabyte of input read
 *  by ten thousand entries gives out nothing and takes minutes. */
const INFLATE_TIME_LIMIT = 15_000;
/** Flags kept from inflated streams across one file. */
const STREAM_FLAGS_KEPT = 20_000;

/** How much of an inflated stream the page gets as text. */
const TEXT_PREVIEW = 64 << 10;
const ZIP_TEXT_PREVIEW = 8192;

class InflateBudget {
	private work = INFLATE_WORK_LIMIT;
	private kept = INFLATE_KEPT_LIMIT;
	private flags = STREAM_FLAGS_KEPT;
	private readonly deadline = performance.now() + INFLATE_TIME_LIMIT;
	/** True once a scan had more flags than it or this could keep. */
	flagsTruncated = false;

	get spent(): boolean {
		return this.work <= 0 || performance.now() > this.deadline;
	}

	get streamLimit(): number {
		return Math.min(STREAM_LIMIT, Math.max(this.work, 0));
	}

	charge(bytes: number): void {
		this.work -= Math.max(bytes, STREAM_FLOOR);
	}

	/** Whether this many more bytes may go to the page. */
	keep(bytes: number): boolean {
		if (bytes > this.kept) return false;
		this.kept -= bytes;
		return true;
	}

	/** The flags in a stream, as far as there is room for them. */
	scan(raw: Uint8Array, flagTags: string): Found[] {
		const { flags, truncated } = scanFlags(raw, flagTags);
		const kept = flags.slice(0, Math.max(this.flags, 0));
		this.flags -= kept.length;
		this.flagsTruncated ||= truncated || kept.length < flags.length;
		return kept;
	}
}

const NOT_OPENED = 'the whole-file inflate budget had run out';

/** Recursion limits, one per-root context so nested ZIPs and carved files share a budget. */
const RECURSION_MAX_DEPTH = 8; // below the root file
const RECURSION_MAX_CHILDREN = 256; // total children analysed across the tree
const RECURSION_AGGREGATE_LIMIT = 64 << 20; // bytes across the children analysed
/** What the budgets above count is not what a child costs, since a small file can be built
 *  to take any detector as long as it is allowed. So the walk has a clock as well. */
const RECURSION_TIME_LIMIT = 30_000;
/** Time all the numbers of one file get to be taken apart. */
const FACTOR_TIME_LIMIT = 8_000;
/** Time the RSA keys of one file get before Trawl stops working out half-known messages. */
const RSA_TIME_LIMIT = 8_000;
/** Skipped children written out, past which they are counted and no more. */
const RECURSION_SKIPS_LISTED = 512;
/** Findings kept from across the tree. A nested file can hold as many as a root can. */
const RECURSION_FINDINGS_KEPT = 20_000;

/** Locked ZIP entries kept to try passwords on, and pieces of enciphered text or bytes. */
const ENTRY_LOCKS = 256;
const CIPHER_LOCKS = 64;
/** Files read between one round of trying locks and the next, and what those rounds may take
 *  of the clock while there are files waiting. */
const UNLOCK_EVERY = 16;
const UNLOCK_TIME = 10_000;
/** Pictures and sounds steghide could have hidden a file in, each decoded to look. */
const COVERS = 64;
const COVER_STARTS = [/^\xff\xd8\xff/, /^BM/, /^RIFF.{4}WAVE/s, /^\.snd/];
const HIDDEN_BY = ', hidden by steghide';
/** What locked entries leave of the clock while an enciphered text or file is untried. */
const CIPHER_TIME = 5_000;
/** Least room left worth unpacking a locked entry into: `zip_open` wants this much to tell. */
const UNLOCK_ROOM = 1 << 16;
/** `MESSAGE_CAP` in key_trial.rs. */
const MESSAGE_LIMIT = 1 << 20;

const BUDGET_SPENT = 'recursion budget exhausted';
const CLOCK_SPENT = 'the time budget for nested files ran out';
const TOO_DEEP = `more than ${RECURSION_MAX_DEPTH} levels down`;

/** The file someone actually dropped gets far more room than a child inside it: a
 *  1000x1000 RGB image is already 3 MB of pixels. Still bounded, since a tiny PNG can
 *  claim to inflate to anything. */
const ROOT_PIXEL_LIMIT = 256 << 20;
const CHILD_PIXEL_LIMIT = 32 << 20;
/** The largest picture the browser is asked to decode, and what it is drawn down to: a code fills
 *  far more of a photo than one point in four. */
const BROWSER_PIXELS = 100_000_000;
const DRAWN_PIXELS = 4_000_000;

/** The whole stream for one combination, not the preview the sweep quoted. */
const EXTRACT_LIMIT = 1 << 20;

/** What came out of an inflate, whatever else happened to it. */
type Opened = { output: Uint8Array; error: string | null; capped: boolean; trailing: number };

function unpackOpened(packed: Uint8Array): Opened {
	const headerLength = new DataView(packed.buffer, packed.byteOffset, 4).getUint32(0, true);
	const json = new TextDecoder().decode(packed.subarray(4, 4 + headerLength));
	return { ...JSON.parse(json), output: packed.subarray(4 + headerLength) };
}

function inflate(bytes: Uint8Array, wrapper: 'zlib' | 'raw', limit: number): Opened {
	return unpackOpened(inflate_stream(bytes, wrapper, limit));
}

/** What to say about a stream that did not simply end where it should. */
function damageOf({ output, error, capped, trailing }: Opened): string | null {
	const said: string[] = [];
	if (error) said.push(error);
	if (capped) said.push(`only the first ${output.length.toLocaleString()} bytes were read`);
	if (trailing > 0) {
		said.push(
			`${trailing.toLocaleString()} ${trailing === 1 ? 'byte follows' : 'bytes follow'} the end of the stream`
		);
	}
	return said.length > 0 ? said.join('; ') : null;
}

/** A stream's start as text, marked when there was more. */
function preview(raw: Uint8Array, length: number): string {
	const text = new TextDecoder('utf-8', { fatal: false }).decode(raw.subarray(0, length));
	return raw.length > length ? `${text}\n…` : text;
}

function scanFlags(raw: Uint8Array, flagTags: string): { flags: Found[]; truncated: boolean } {
	return JSON.parse(find_flags_for_tags(raw, flagTags));
}

function readWall(packed: Uint8Array): PlaneWall {
	const headerLength = new DataView(packed.buffer, packed.byteOffset, 4).getUint32(0, true);
	const json = new TextDecoder().decode(packed.subarray(4, 4 + headerLength));
	const meta = JSON.parse(json) as Omit<PlaneWall, 'thumbnails'>;

	return { ...meta, thumbnails: packed.slice(4 + headerLength) };
}

function readSpectrogram(packed: Uint8Array): Spectrogram {
	const headerLength = new DataView(packed.buffer, packed.byteOffset, 4).getUint32(0, true);
	const json = new TextDecoder().decode(packed.subarray(4, 4 + headerLength));
	const meta = JSON.parse(json) as Omit<Spectrogram, 'pixels'>;

	return { ...meta, pixels: packed.slice(4 + headerLength) };
}

function normaliseGifAnalysis(value: unknown): GifAnalysis | null {
	if (value === null || typeof value !== 'object') return null;
	const gif = value as GifAnalysis;
	for (const source of gif.sources ?? []) {
		const legacy = source as typeof source & { lsb: Sweep | Sweep['candidates'] };
		if (Array.isArray(legacy.lsb)) {
			legacy.lsb = {
				pixels: gif.width * gif.height,
				combinations: 0,
				candidates: legacy.lsb
			};
		}
	}
	return gif;
}

/**
 * The inflated pixel data, as much of it as could be read. Only PNG hands its pixel data
 * to an inflate; the rest carry their own.
 *
 * A browser shows the rows it reached when the stream is damaged, so a file can look
 * whole to a person and carry its flag in those rows. Only a stream with nothing in it
 * is an error.
 */
function pixelInput(
	bytes: Uint8Array,
	isPng: boolean,
	limit: number
): { inflated: Uint8Array; damage: string | null; error: string | null } {
	if (!isPng) return { inflated: new Uint8Array(), damage: null, error: null };

	const found = inflate(png_idat(bytes), 'zlib', limit);
	if (found.output.length === 0 && found.error) {
		return { inflated: found.output, damage: null, error: found.error };
	}
	return { inflated: found.output, damage: damageOf(found), error: null };
}

/**
 * Fills in the text of compressed chunks.
 *
 * Rust locates the zlib stream without inflating it, because what comes out has to be
 * budgeted across the whole file. Reporting "content unread" was honest and useless; a
 * flag can sit in a zTXt chunk indefinitely.
 *
 * @return how many chunks were not opened
 */
function inflateTextChunks(
	bytes: Uint8Array,
	structure: Structure,
	flagTags: string,
	budget: InflateBudget
): number {
	let unopened = (structure.textCount ?? structure.text.length) - structure.text.length;

	for (const chunk of structure.text) {
		if (!chunk.compressed || chunk.payloadLength === 0) continue;
		if (budget.spent) {
			chunk.error = NOT_OPENED;
			unopened += 1;
			continue;
		}

		const stream = bytes.subarray(chunk.payloadOffset, chunk.payloadOffset + chunk.payloadLength);
		const found = inflate(stream, 'zlib', budget.streamLimit);
		budget.charge(found.output.length);

		chunk.error = damageOf(found) ?? undefined;
		if (found.output.length === 0) continue;

		chunk.compressed = false;
		if (budget.keep(Math.min(found.output.length, TEXT_PREVIEW))) {
			chunk.text = preview(found.output, TEXT_PREVIEW);
		}

		// The byte-level scan ran before this text existed, so anything hiding
		// in a compressed chunk is only visible now.
		for (const flag of budget.scan(found.output, flagTags)) {
			structure.flags.push({
				offset: chunk.payloadOffset,
				text: flag.text,
				region: `inside ${chunk.kind}, after inflating`,
				credible: true
			});
		}
	}

	return unopened;
}

/** Filters that hold a picture, which a stream is opened for by the magic scan or not at all. */
const IMAGE_FILTERS = new Set(['DCTDecode', 'JPXDecode', 'CCITTFaxDecode', 'JBIG2Decode']);

/**
 * Undoes the filter chain on every stream a PDF's objects carry, and flag-scans the
 * result.
 *
 * A flag or a signature living inside a compressed stream is invisible to the raw
 * byte-level survey, which runs before any of this, so this is the only place it is
 * ever found.
 *
 * @return how many streams were not opened
 */
function inflatePdfStreams(
	bytes: Uint8Array,
	pdf: PdfStructure,
	flagTags: string,
	budget: InflateBudget
): number {
	let unopened = 0;

	for (const object of pdf.objects) {
		const stream = object.stream;
		if (!stream || !stream.filter || stream.length === 0) continue;
		if (IMAGE_FILTERS.has(stream.filter.split(' then ')[0])) continue;
		if (budget.spent) {
			stream.error = NOT_OPENED;
			unopened += 1;
			continue;
		}

		const packed = bytes.subarray(stream.offset, stream.offset + stream.length);
		const found = unpackOpened(pdf_stream(packed, stream.filter, budget.streamLimit));
		budget.charge(found.output.length);

		stream.error = damageOf(found) ?? undefined;
		if (found.output.length === 0) continue;

		stream.decoded = found.output.length;
		stream.file = formatOf(found.output, flagTags) ?? undefined;
		if (budget.keep(Math.min(found.output.length, TEXT_PREVIEW))) {
			stream.text = preview(found.output, TEXT_PREVIEW);
		}

		const flags = budget.scan(found.output, flagTags);
		if (flags.length > 0) object.flags = flags.map((f) => f.text);
	}

	return unopened;
}

/** The format `bytes` open with, read from their start alone. */
function formatOf(bytes: Uint8Array, flagTags: string): string | null {
	return (JSON.parse(file_survey(bytes.subarray(0, 64), flagTags)) as Survey).format;
}

/**
 * The flags in a database, with where they were.
 *
 * The core searched every live value whole, since what a cell shows stops at 240 bytes.
 * A deleted row is only ever what could be carved out of a page, so that is what gets
 * read here, a cell at a time, since the columns of a row sit side by side in the file and
 * a flag with a word before it stops looking like a flag.
 */
function flagSqliteCells(db: SqliteDatabase, flagTags: string): void {
	const encoder = new TextEncoder();
	const flags: NonNullable<SqliteDatabase['flags']> = [];

	for (const table of db.tables) {
		for (const text of table.flags ?? []) {
			flags.push({ text, table: table.name, deleted: false });
		}
		for (const cell of table.deleted.flat()) {
			if (!cell.text.includes('{')) continue;
			for (const { text } of scanFlags(encoder.encode(cell.text), flagTags).flags) {
				flags.push({ text, table: table.name, deleted: true });
			}
		}
	}

	db.flags = flags;
}

/**
 * The file bytes, with every text chunk's content appended.
 *
 * A compressed chunk holds text the raw bytes do not, and the AES probe pairs
 * hex and base64 it finds lying around. Appending the inflated text puts a key
 * or IV that was compressed back where the probe can see it, next to a payload
 * that was in the clear.
 */
function withInflatedText(bytes: Uint8Array, structure: Structure | null): Uint8Array {
	if (!structure) return bytes;
	const extra = structure.text
		.map((chunk) => chunk.text)
		.filter(Boolean)
		.join('\n');
	if (!extra) return bytes;

	const tail = new TextEncoder().encode(`\n${extra}`);
	const combined = new Uint8Array(bytes.length + tail.length);
	combined.set(bytes, 0);
	combined.set(tail, bytes.length);
	return combined;
}

/** Refused as it stands, though a password from the file may still open it. */
const ENCRYPTED = 'encrypted';

/** How much data a locked entry may have: what the directory says, and the longest either
 *  description makes possible. Any past the limit is left out. */
function lockLengths(entry: ZipEntry, fileLength: number): number[] {
	const fits = entry.compressed > 0 && entry.dataOffset! + entry.compressed <= fileLength;
	const longest = entry.readLength ?? entry.compressed;
	const lengths = new Set(fits ? [entry.compressed, longest] : [longest]);
	return [...lengths].filter((length) => length <= RECURSION_AGGREGATE_LIMIT);
}

/** Why an entry cannot be opened whatever the budgets say, if it cannot. */
function whyNotOpened(entry: ZipEntry, fileLength: number): string | null {
	if (entry.dataOffset === null) return 'the directory points here, but there is no header';
	if (entry.encrypted) {
		if (!entry.lock) return 'encrypted, in a way Trawl does not open';
		if (!readableMethod(entry.lock.method)) {
			return `encrypted, over ${entry.lock.method} compression, which Trawl does not read`;
		}
		if (lockLengths(entry, fileLength).length === 0) {
			return 'encrypted, and larger than Trawl opens';
		}
		return entry.dataOffset < fileLength ? ENCRYPTED : 'encrypted, with its data cut off';
	}
	if (![entry.method, entry.localMethod].some((said) => readableMethod(said) || unpackable(said))) {
		return `${entry.method} compression, which Trawl does not read`;
	}
	if (entry.dataOffset >= fileLength && (entry.readLength ?? 0) > 0) {
		return 'its data would start past the end of the file';
	}
	return null;
}

/** The methods an encrypted entry can be opened over too. */
function readableMethod(method: string | null | undefined): boolean {
	return method === 'stored' || method === 'deflate';
}

function unpackable(method: string | null | undefined): boolean {
	return method === 'bzip2' || method === 'XZ';
}

/**
 * An entry's content, by whichever method was claimed that can be read.
 *
 * Where the two descriptions disagree, a packed stream that reads cleanly settles it,
 * since stored bytes almost never pass for one, and a reader taking the other's word
 * would come away with noise.
 */
function readEntry(bytes: Uint8Array, entry: ZipEntry, limit: number): Opened {
	const start = entry.dataOffset ?? bytes.length;
	const data = bytes.subarray(start, start + (entry.readLength ?? entry.compressed));
	const said = [entry.method, entry.localMethod];

	let broken: Opened | null = null;
	for (const method of said) {
		if (method !== 'deflate' && !unpackable(method)) continue;
		const found =
			method === 'deflate'
				? inflate(data, 'raw', limit)
				: unpackOpened(unpack_stream(data, method!, limit));
		if (!found.error) return found;
		broken ??= found;
	}
	if (broken && !said.includes('stored')) return broken;
	return {
		output: data.subarray(0, limit),
		error: null,
		capped: data.length > limit,
		trailing: 0
	};
}

/**
 * Opens what entries it can, keeps what it can of that for the page, and writes on each
 * one that was not opened why not.
 *
 * @return how many entries the budget left unopened
 */
function inflateZipEntries(
	bytes: Uint8Array,
	zip: ZipArchive,
	flagTags: string,
	budget: InflateBudget
): number {
	let unopened = 0;

	for (const entry of zip.entries) {
		const refused = whyNotOpened(entry, bytes.length);
		if (refused) {
			entry.notOpened = refused;
			continue;
		}
		if ((entry.readLength ?? entry.compressed) === 0) continue;
		if (budget.spent) {
			entry.notOpened = NOT_OPENED;
			unopened += 1;
			continue;
		}

		const found = readEntry(bytes, entry, budget.streamLimit);
		const raw = found.output;
		budget.charge(raw.length);

		entry.readError = damageOf(found) ?? undefined;
		if (raw.length !== entry.uncompressed && !found.capped && !found.error) {
			const said = `declares ${entry.uncompressed.toLocaleString()} bytes and holds ${raw.length.toLocaleString()}`;
			entry.disagreement = entry.disagreement ? `${entry.disagreement}; ${said}` : said;
		}
		if (raw.length === 0) continue;

		if (budget.keep(raw.length)) entry.bytes = raw.slice();
		entry.flags = budget.scan(raw, flagTags).map((f) => f.text);
		if (printableRatio(raw) >= 0.85 && budget.keep(Math.min(raw.length, ZIP_TEXT_PREVIEW))) {
			entry.text = preview(raw, ZIP_TEXT_PREVIEW);
		}
	}

	return unopened;
}

/** What Mantis reads at most, in UTF-8 bytes (`MAX_INPUT` in trawl-core's mantis.rs). */
const PROBE_MAX = 1 << 18;
/** Shorter than this is a word, not an encoding. */
const PROBE_MIN = 8;
/** Strings handed to Mantis in one drop. */
const PROBES_KEPT = 1024;
/** Characters the nested result may send, across every name, reason and finding in it. */
const NESTED_CHARS = 1 << 20;
/** Longest a name, a reason or a detector runs, since each can quote the file. */
const NAME_LENGTH = 160;
const FINDING_LENGTH = 512;
/** What is shown of a message beside its name. Its whole text is searched. */
const SAYS_LENGTH = 200;
/** Codes in a picture that are each followed by themselves. */
const CODES_APART = 4;
/** Longest a node's damage runs: what opening it said, then up to three of its readers. */
const DAMAGE_LENGTH = 4 * NAME_LENGTH;

function rsaSized(text: string): boolean {
	return Object.values(parse(text)).every((value) => value === undefined || value < RSA_LIMIT);
}

/** At most `length` characters of `text`, marked when there was more. */
function cut(text: string, length: number): string {
	return text.length > length ? `${text.slice(0, length - 1)}…` : text;
}

/** Cut in the middle, for a key from another file, whose name is at the end. */
function shorten(text: string, length: number): string {
	const start = length >> 2;
	return text.length > length ? `${text.slice(0, start)}…${text.slice(start + 1 - length)}` : text;
}

function messageOf(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

/** Whether bytes read as text, judged on as much as Mantis reads and a byte more. */
function looksLikeText(bytes: Uint8Array): boolean {
	const head = bytes.subarray(0, PROBE_MAX + 1);
	return head.length > 0 && !head.includes(0) && printableRatio(head) >= 0.85;
}

/** The printable ASCII a stream starts with, up to the first byte that is not. */
function leadingText(bytes: Uint8Array): Uint8Array {
	const end = bytes.findIndex((byte) => (byte < 0x20 ? ![9, 10, 13].includes(byte) : byte > 0x7e));
	return end < 0 ? bytes : bytes.subarray(0, end);
}

/** Text longer than this is prose. */
const CIPHER_TEXT = 1 << 16;
const ENCODED_RUNS = 16;
/** Longest text, and how many in a file, the ciphers that need no key are tried on. Each takes
 *  seconds. */
const SOLVE_TEXT = 1 << 13;
const SOLVES = 3;
/** The ciphers `peel_encodings` can break without a key, and what to call each. */
const SOLVED = [
	['vigenere', 'Vigenère'],
	['affine', 'affine cipher'],
	['hill', 'Hill cipher'],
	['transposition', 'transposition'],
	['substitution', 'substitution']
] as const;

/** Whether a text has a flag's braces, or a run long enough to be an encoded cipher. */
function maybeCipher(text: string): boolean {
	const brace = text.indexOf('{');
	return (brace >= 0 && text.includes('}', brace)) || /[A-Za-z0-9+/=_-]{16}/.test(text);
}

/** Text in any script, which `looksLikeText` turns down for not being ASCII. */
function isForeignText(bytes: Uint8Array): boolean {
	if (bytes.length > SOLVE_TEXT) return false;
	try {
		const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
		return /\p{L}/u.test(text) && !/[^\P{Cc}\t\r\n]/u.test(text);
	} catch {
		return false;
	}
}

/** The words shaped like a flag's tag that stand before a flag's braces, and whether each is one. */
function flagShapes(text: string, flagTags: string): boolean[] {
	const tags = flagTags.toLowerCase().split(',');
	const shape = (word: string) => word.replace(/\p{L}/gu, 'a');
	const shapes = new Set(tags.map(shape));
	// A backslash makes it a LaTeX command.
	const words = text.matchAll(/(?<![\p{L}\d_\\])([\p{L}\d_]{2,20})\{[^\s{}:;]{4,}\}/gu);
	return [...words]
		.map(([, word]) => word.toLowerCase())
		.filter((word) => shapes.has(shape(word)))
		.map((word) => tags.includes(word));
}

function decodeRun(run: string): Uint8Array {
	if (/^(?:[0-9a-f]{2})+$/i.test(run)) {
		return Uint8Array.from(run.match(/../g)!, (pair) => parseInt(pair, 16));
	}
	try {
		return Uint8Array.from(atob(run), (char) => char.charCodeAt(0));
	} catch {
		return new Uint8Array();
	}
}

/** Runs of base64, hex or JSFuck inside a longer text, which Mantis can't see for the words around
 *  them. Only base64 and hex that decode to something: its solvers take seconds over noise. */
function encodedRuns(bytes: Uint8Array, flagTags: string): string[] {
	const text = new TextDecoder('latin1').decode(bytes.subarray(0, PROBE_MAX));
	const whole = text.trim();
	// JSFuck takes about this many symbols to call anything, and a ruled line has no brackets.
	const program = whole.replace(/;$/, '');
	const runs = [...text.matchAll(/[[\]()!+]{200,}/g)]
		.map(([run]) => run)
		.filter((run) => run !== program && run.includes('[') && run.includes('('))
		.slice(0, ENCODED_RUNS);
	for (const [run] of text.matchAll(/[A-Za-z0-9+/]{10,}={0,2}/g)) {
		if (runs.length >= ENCODED_RUNS) break;
		if (run.length < 12 || run === whole || /^\d+$/.test(run)) continue;
		const inside = decodeRun(run);
		if (!looksLikeText(inside) && formatOf(inside, flagTags) === null) continue;
		runs.push(run);
	}
	return runs;
}

/** One from each list in turn, then the rest of the longer ones. */
function interleave<T>(...lists: T[][]): T[] {
	const out: T[] = [];
	const longest = Math.max(0, ...lists.map((list) => list.length));
	for (let i = 0; i < longest; i += 1) {
		for (const list of lists) if (i < list.length) out.push(list[i]);
	}
	return out;
}

/** A node's bytes, or why there are none. Null when there was nothing to open. */
type Opening =
	| { bytes: Uint8Array; damage: string | null }
	| { status: 'skipped' | 'error'; reason: string }
	| null;

/** A file the walk will open, read only when its turn comes. */
type NodeItem = {
	kind: 'node';
	parent: NestedArtifact;
	/** The parent's path from the root, empty for the root itself. */
	origin: string;
	name: string;
	source: NestedArtifact['source'];
	offset: number;
	/** What the parent claims, until the bytes say otherwise. */
	size: number;
	/** Why it can never be opened, whatever the budgets say. */
	refused?: string;
	/** True once it turns out to have been read already, inside something else. */
	gone?: () => boolean;
	open: () => Opening;
	/** What was enciphered, to tell the flags a key brought out from those there already. */
	original?: Uint8Array;
	/** What it says, for a message short enough to show beside its name. */
	says?: string;
	/** Bytes charged when it was extracted, before its turn came. */
	held?: number;
	/** Set on an encrypted ZIP entry, which waits for a password instead of being opened. */
	lock?: Lock;
	/** For a node Mantis made: how it was made, and the flags it holds that its input did not. */
	mantis?: { detector: string; reason: string; flags: string[] };
};

/** What a key made of a lock, or why it stays shut under the right one. */
type Unlocked = {
	key: Key | null;
	how: string;
	bytes: Uint8Array;
	damage: string | null;
	refused?: string;
};

/** Something only a key opens, waiting for one. */
type Lock = {
	item: NodeItem;
	/** The ZIP entry, whose listing says what became of it. Text and bytes only might be locked,
	 *  so one that stays shut goes unsaid. */
	entry?: ZipEntry;
	/** Keys tried in one go, few enough that the clock is read often. */
	batch: number;
	/** How far down the pool, and down the keys that opened something else, this has got. */
	tried: number;
	provenTried: number;
	attempted: boolean;
	open: (keys: Key[], first: boolean, room: number) => Unlocked | null;
};

/** A stream a sweep found worth reading in full, while what it comes from is still alive. */
type Lead = {
	name: string;
	source: NestedArtifact['source'];
	signature: boolean;
	/** Text with something encoded in it. */
	encoded?: boolean;
	/** Followed only once every other lead has had its turn, unless it has one of those. */
	last?: boolean;
	readable: number;
	/** The whole file's length, for one a reader held: it gets a stream's room, not a sweep's. */
	size?: number;
	/** What its reader already said went wrong with it, such as a PDF stream cut short. */
	damage?: string;
	says?: string;
	extract: (limit: number) => Uint8Array;
};

/** A stream already extracted, waiting to be hung under the node it came from. */
type Stream = Pick<NodeItem, 'name' | 'source' | 'size' | 'refused' | 'says' | 'held' | 'open'>;

/** Streams followed from one file. The sweep's own gate comes first; this bounds the noise. */
const STREAMS_FOLLOWED = 16;
const STREAM_SOURCES: NestedArtifact['source'][] = [
	'lsb',
	'jpeg',
	'palette',
	'audio',
	'hidden',
	'code',
	'usb'
];

/** Mice whose paths are drawn, at up to four megabytes a picture. */
const MICE_DRAWN = 4;

/** A string the walk hands to Mantis. */
type ProbeItem = {
	kind: 'probe';
	parent: NestedArtifact;
	origin: string;
	name: string;
	text: string;
	bytes: Uint8Array;
};

/** The readers of a file that say what it holds. */
type Followed = {
	survey: Survey;
	structure: Structure | null;
	zip: ZipArchive | null;
	pdf: PdfStructure | null;
	sqlite: SqliteDatabase | null;
	streams: Stream[];
};

/**
 * The walk over everything a file holds, breadth first, so one noisy branch can't spend the
 * budget before its siblings are opened. Budgets, dedupe and the clock are shared by all of it.
 */
class Walk {
	readonly inflate = new InflateBudget();
	/** Every node's bytes, by the path they were first found at. */
	readonly seen = new SeenBytes<string>();
	private readonly peeled = new Set<string>();
	/** Streams extracted for a file that `follow` has not queued yet. */
	private loose: Stream[] = [];
	private readonly queue: (NodeItem | ProbeItem | null)[] = [];
	private ids = 0;
	readonly pool = new KeyPool();
	/** Keys that opened an entry, tried on the others first: an archive tends to share one. */
	private readonly proven: Key[] = [];
	/** Keys from other files that opened something in this one. */
	readonly opened = new Set<string>();
	private readonly locks: Lock[] = [];
	private ciphers = 0;
	private covers = 0;
	private solves = 0;
	private entryLocks = 0;
	private unlockTime = 0;
	private factorTime = 0;
	private rsaTime = 0;
	/** Nodes admitted, whether their run ended analysed or in an error. */
	analysed = 0;
	/** Nodes never admitted, listed or not. */
	skipped = 0;
	unlisted = 0;
	expandedBytes = 0;
	probes = 0;
	probesSkipped = 0;
	probesCapped = 0;
	/** Strings past what Mantis reads. */
	tooLong = 0;
	findingsOmitted = 0;
	capped = false;
	depthReached = false;
	clockRanOut = false;
	/** Compressed streams inside nested files that the budget left unopened. */
	unopened = 0;
	findingsDropped = false;
	private skipsListed = 0;
	private findingsLeft = RECURSION_FINDINGS_KEPT;
	private charsLeft = NESTED_CHARS;
	private readonly deadline = performance.now() + RECURSION_TIME_LIMIT;

	constructor(readonly flagTags: string) {}

	id(): string {
		return `n${(this.ids += 1)}`;
	}

	async run(known?: Known): Promise<void> {
		let head = 0;
		// Only once every locked entry has had the file's own keys, which have to come first.
		const seeded = () => {
			if (!known) return false;
			this.pool.seed(known);
			known = undefined;
			return true;
		};
		// What a key opens can queue more, and hold the key to something else.
		do {
			for (; head < this.queue.length; head += 1) {
				const item = this.queue[head]!;
				this.queue[head] = null;
				if (item.kind === 'node') await this.visit(item);
				else await this.probe(item).catch((error: unknown) => this.failed(item, error));
				if (head % UNLOCK_EVERY === UNLOCK_EVERY - 1) await this.unlock(true, UNLOCK_TIME);
			}
		} while (
			(await this.unlock(true)) ||
			seeded() ||
			(await this.unlock(false)) ||
			(await this.unlock(true))
		);
		for (const { item, entry, tried } of this.locks) {
			if (entry) this.stayShut(item, entry, this.stillShut(tried));
		}
	}

	/** Whether a key found somewhere else could still change what this file gives. */
	get wantsKeys(): boolean {
		return this.ciphers > 0 || this.locks.length > 0;
	}

	private stillShut(tried: number): string {
		const where = this.pool.keys.some((key) => key.foreign) ? 'these files' : 'this file';
		if (RECURSION_AGGREGATE_LIMIT - this.expandedBytes < UNLOCK_ROOM)
			return 'encrypted, and the recursion budget is exhausted';
		const { length } = this.pool.keys;
		if (length === 0) return 'encrypted, and Trawl found no password in this file';
		const keys = `${length.toLocaleString()} possible ${length === 1 ? 'password' : 'passwords'}`;
		if (tried < length)
			return `encrypted, and time ran out after ${tried.toLocaleString()} of ${keys} in ${where}`;
		return length === 1
			? `encrypted, and the one possible password in ${where} did not open it`
			: `encrypted, and none of ${keys} in ${where} opened it`;
	}

	private stayShut(item: NodeItem, entry: ZipEntry, reason: string): void {
		entry.notOpened = reason;
		this.skip(item, 'skipped', reason);
	}

	/**
	 * Tries every locked entry, or everything that may be enciphered, with each key it has not
	 * had yet, for as long as `allowed` lasts, and reads what opens at once. Returns whether
	 * anything did. Only an archive says when a key is wrong: a near miss can decipher to a
	 * flag, so those wait until every file has been read, and see every key together.
	 */
	private async unlock(entries: boolean, allowed = Infinity): Promise<boolean> {
		const started = performance.now();
		let opened = false;
		const cover = ({ item }: Lock) => item.source === 'steghide';
		const locks = this.locks.filter(({ entry }) => !!entry === entries);
		// A cover is decoded again each time, so enciphered text goes first.
		for (const lock of [...locks.filter((lock) => !cover(lock)), ...locks.filter(cover)]) {
			for (;;) {
				const fresh = entries && this.proven.length > lock.provenTried;
				if (lock.attempted && !fresh && lock.tried >= this.pool.keys.length) break;
				const spent = this.unlockTime + performance.now() - started;
				// Counted each time, since what an entry held can be waiting too.
				const waiting = entries && this.locks.some((other) => !other.entry && !other.attempted);
				const reserve = waiting ? CIPHER_TIME : 0;
				if (this.late() || spent > allowed || performance.now() > this.deadline - reserve) {
					this.unlockTime = spent;
					return opened;
				}
				const room = RECURSION_AGGREGATE_LIMIT - this.expandedBytes;
				if (room < UNLOCK_ROOM) break;
				const from = fresh ? this.proven : this.pool.keys;
				const at = fresh ? lock.provenTried : lock.tried;
				const keys = from.slice(at, at + lock.batch);
				if (fresh) lock.provenTried += keys.length;
				else lock.tried += keys.length;
				const first = !lock.attempted;
				lock.attempted = true;

				let found: Unlocked | null;
				try {
					found = lock.open(keys, first, room);
				} catch {
					this.locks.splice(this.locks.indexOf(lock), 1);
					const reason = 'encrypted, and Trawl failed while trying passwords on it';
					if (lock.entry) this.stayShut(lock.item, lock.entry, reason);
					break;
				}
				if (!found) {
					// Stopped part way through these keys, so they don't count as tried.
					if (this.clockRanOut && !fresh) lock.tried = at;
					continue;
				}
				this.locks.splice(this.locks.indexOf(lock), 1);
				opened = true;
				const reading = performance.now();
				await this.read(lock, found);
				this.unlockTime -= performance.now() - reading;
				break;
			}
			// What opened can hold a key the next ciphertext should see with the rest.
			if (opened && !entries && !cover(lock)) break;
		}
		this.unlockTime += performance.now() - started;
		return opened;
	}

	/** Hangs what a key opened where the lock was. */
	private async read({ item, entry }: Lock, found: Unlocked): Promise<void> {
		const { key, how, bytes, damage } = found;
		if (key?.foreign || key?.lent) this.opened.add(key.text);
		// The page splits a path on ' / ', so a name can't hold one.
		const source = key
			? `"${key.text}" from ${key.foreign ? shorten(key.origin, 48) : cut(key.origin, 48)}`.replaceAll(
					' / ',
					'\u00a0/ '
				)
			: '';
		// An archive and steghide both keep a checksum, which proves the key.
		const proves = item.source !== 'mantis';
		if (proves && key) {
			if (!this.proven.includes(key)) this.proven.push(key);
			key.used = true;
		}
		if (entry && key) {
			entry.openedWith = { key: key.text, origin: key.origin };
			entry.notOpened = undefined;
			entry.readError = damage ?? undefined;
			if (item.parent.depth === 0) this.show(entry, bytes);
		} else if (!proves && (await this.seen.find(bytes)) !== undefined) {
			// Something else read the same thing without a key.
			return;
		}

		const written = proves ? [] : scanFlags(item.original!, this.flagTags).flags.map((f) => f.text);
		const flags = proves ? [] : scanFlags(bytes, this.flagTags).flags.map((f) => f.text);
		const name = entry
			? `${cut(item.name, 32)}, opened with ${source}`
			: `${proves ? '' : `${cut(item.name, 32)}: `}${how}${key ? ` with ${source}` : ''}`;
		await this.visit({
			...item,
			lock: undefined,
			name: cut(name, NAME_LENGTH),
			size: bytes.length,
			refused: found.refused,
			open: () => ({ bytes, damage }),
			mantis: proves
				? undefined
				: {
						detector: how,
						reason: key ? `key ${source}` : 'every single byte was tried',
						flags: [...new Set(flags)].filter((text) => !written.includes(text))
					}
		});
	}

	/** Puts an opened entry's content where the archive view shows any other entry's. */
	private show(entry: ZipEntry, raw: Uint8Array): void {
		if (raw.length === 0) return;
		if (this.inflate.keep(raw.length)) entry.bytes = raw.slice();
		entry.flags = this.inflate.scan(raw, this.flagTags).map((flag) => flag.text);
		if (printableRatio(raw) >= 0.85 && this.inflate.keep(Math.min(raw.length, ZIP_TEXT_PREVIEW))) {
			entry.text = preview(raw, ZIP_TEXT_PREVIEW);
		}
	}

	/** An encrypted entry's lock, over the data its sizes describe, or each way they do. */
	private entryLock(bytes: Uint8Array, entry: ZipEntry, item: NodeItem): Lock {
		const { strength, check, method } = entry.lock!;
		const start = entry.dataOffset!;
		const lengths = lockLengths(entry, bytes.length);
		const head = bytes.subarray(start, start + Math.max(...lengths)).subarray(0, 18);
		return {
			item,
			entry,
			batch: strength === 0 ? 1024 : 32,
			tried: 0,
			provenTried: 0,
			attempted: false,
			open: (keys, _first, room) => {
				const texts = keys.map((key) => key.text);
				const deflated = method === 'deflate';
				const crc = parseInt(entry.crc, 16);
				const limit = Math.min(STREAM_LIMIT, room);
				for (const index of zip_try_keys(head, strength, check, texts)) {
					for (const length of lengths) {
						if (this.late()) return null;
						const data = bytes.subarray(start, start + length);
						const packed = zip_open(data, strength, check, deflated, crc, texts[index], limit);
						if (packed.length === 0) continue;
						const found = unpackOpened(packed);
						// An empty entry passes its checksum under any password.
						if (found.output.length === 0) continue;
						return { key: keys[index], how: '', bytes: found.output, damage: damageOf(found) };
					}
				}
				return null;
			}
		};
	}

	/** Text or bytes that may be enciphered under a key written somewhere else in the file. */
	cipher(parent: NestedArtifact, origin: string, name: string, bytes: Uint8Array): void {
		if (parent.depth >= RECURSION_MAX_DEPTH || this.ciphers >= CIPHER_LOCKS) return;
		const text = looksLikeText(bytes);
		if (bytes.length < 8 || bytes.length > (text ? CIPHER_TEXT : STREAM_LIMIT)) return;
		if (text && !maybeCipher(new TextDecoder('latin1').decode(bytes))) return;
		this.ciphers += 1;
		this.locks.push({
			item: {
				kind: 'node',
				parent,
				origin,
				name,
				source: 'mantis',
				offset: 0,
				size: bytes.length,
				original: bytes,
				open: () => null
			},
			// A message is judged against every key at once, since a near miss can look right alone.
			// Past this length `key_trial` looks only for files, which prove themselves.
			batch: bytes.length <= MESSAGE_LIMIT ? Infinity : 32,
			tried: 0,
			provenTried: 0,
			attempted: false,
			open: (keys, first) => {
				const packed = key_trial(
					bytes,
					text,
					keys.map((key) => key.text),
					Uint8Array.from(keys, (key) => Number(key.sure)),
					this.pool.ivs,
					first,
					this.flagTags
				);
				if (packed.length === 0) return null;
				const { key, how, output } = unpackOpened(packed) as Opened & {
					key: number | null;
					how: string;
				};
				return { key: key === null ? null : keys[key], how, bytes: output, damage: null };
			}
		});
	}

	/** A picture or sound that may hold a file steghide put there, tried with no passphrase first. */
	cover(parent: NestedArtifact, origin: string, bytes: Uint8Array): void {
		const start = String.fromCharCode(...bytes.subarray(0, 12));
		if (!COVER_STARTS.some((magic) => magic.test(start))) return;
		if (parent.depth >= RECURSION_MAX_DEPTH) return;
		if (this.covers >= COVERS) {
			this.capped = true;
			return;
		}
		this.covers += 1;
		this.locks.push({
			item: {
				kind: 'node',
				parent,
				origin,
				name: 'steghide',
				source: 'steghide',
				offset: 0,
				size: 0,
				open: () => null
			},
			batch: Infinity,
			tried: 0,
			provenTried: 0,
			attempted: false,
			open: (keys, first, room) => {
				const tried = [...(first ? [null] : []), ...keys];
				const texts = tried.map((key) => key?.text ?? '');
				const packed = steghide_open(bytes, texts, Math.min(STREAM_LIMIT, room));
				if (packed.length === 0) return null;
				const found = unpackOpened(packed) as Opened & {
					key: number;
					name: string;
					shut: string | null;
				};
				// The page splits a path on ' / ', so a name can't hold one.
				const name = cut(found.name, 32).replaceAll(' / ', '\u00a0/ ') || 'a file';
				return {
					key: tried[found.key],
					how: name + HIDDEN_BY,
					bytes: found.output,
					damage: damageOf(found),
					refused: found.shut ?? undefined
				};
			}
		});
	}

	/** A probe that threw is listed where its node would have been, so the rest still run. */
	private failed(item: ProbeItem, error: unknown): void {
		const { parent, origin, name } = item;
		const size = item.bytes.length;
		const node: NodeItem = {
			kind: 'node',
			parent,
			origin,
			name,
			source: 'mantis',
			offset: 0,
			size,
			open: () => null
		};
		this.skip(node, 'error', `Mantis failed: ${messageOf(error)}`);
	}

	private late(): boolean {
		if (performance.now() <= this.deadline) return false;
		this.capped = true;
		this.clockRanOut = true;
		return true;
	}

	/** What stops another node from being opened at all, if anything does. */
	private refusal(item: NodeItem): string | null {
		// Only what Mantis made gets here this deep: nothing else is queued past the depth.
		if (item.parent.depth >= RECURSION_MAX_DEPTH) {
			this.capped = true;
			this.depthReached = true;
			return TOO_DEEP;
		}
		if (this.late()) return CLOCK_SPENT;
		if (this.analysed >= RECURSION_MAX_CHILDREN) {
			this.capped = true;
			return BUDGET_SPENT;
		}
		return null;
	}

	private line(
		item: NodeItem,
		size: number,
		status: 'skipped' | 'error',
		reason: string,
		format: string
	): NestedArtifact {
		const line = this.charge({
			id: this.id(),
			name: item.name,
			source: item.source,
			offset: item.offset,
			format,
			size,
			depth: item.parent.depth + 1,
			status,
			reason: cut(reason, NAME_LENGTH),
			says: item.says,
			findings: [],
			children: []
		});
		line.findings = this.keep(this.made(item));
		return line;
	}

	/** The flags in what Mantis made that its input did not hold, kept whatever the node's end. */
	made(item: NodeItem): DerivedFinding[] {
		if (!item.mantis) return [];
		const { detector, reason, flags } = item.mantis;
		const origin = item.origin ? `${item.origin} / ${item.name}` : item.name;
		return flags.map((text) => ({ text, detector, origin, reason }));
	}

	/** A node that was not admitted, listed while there is room for it. */
	private skip(
		item: NodeItem,
		status: 'skipped' | 'error',
		reason: string,
		size = item.size,
		format: string = status
	): void {
		// What was extracted for it is let go.
		this.expandedBytes -= item.held ?? 0;
		this.skipped += 1;
		if (this.skipsListed >= RECURSION_SKIPS_LISTED) {
			this.unlisted += 1;
			const lost = item.mantis?.flags.length ?? 0;
			this.findingsOmitted += lost;
			this.findingsDropped ||= lost > 0;
			return;
		}
		this.skipsListed += 1;
		item.parent.children.push(this.line(item, size, status, reason, format));
	}

	/**
	 * Room held back for the lines of nodes still to come, which always go. Each sends a name and
	 * a format; an admitted one damage as well, a skipped one a reason.
	 */
	private reserve(): number {
		const admitted = RECURSION_MAX_CHILDREN - this.analysed;
		const listed = RECURSION_SKIPS_LISTED - this.skipsListed;
		return admitted * (2 * NAME_LENGTH + DAMAGE_LENGTH) + listed * 3 * NAME_LENGTH;
	}

	/** A node's own strings always go, and count against what findings may use. */
	charge(artifact: NestedArtifact): NestedArtifact {
		this.charsLeft -=
			artifact.name.length +
			(artifact.reason?.length ?? 0) +
			(artifact.says?.length ?? 0) +
			(artifact.damage?.length ?? 0) +
			(artifact.format?.length ?? 0);
		return artifact;
	}

	/** The findings there is room for, each cut to length, and a count of the rest. */
	keep(findings: DerivedFinding[]): DerivedFinding[] {
		const kept: DerivedFinding[] = [];
		for (const finding of findings) {
			const shown = {
				text: cut(finding.text, FINDING_LENGTH),
				detector: cut(finding.detector, NAME_LENGTH),
				origin: finding.origin,
				reason: cut(finding.reason, NAME_LENGTH)
			};
			const cost =
				shown.text.length + shown.detector.length + shown.origin.length + shown.reason.length;
			if (this.findingsLeft <= 0 || cost > this.charsLeft - this.reserve()) {
				this.findingsOmitted += 1;
				this.findingsDropped = true;
				continue;
			}
			this.findingsLeft -= 1;
			this.charsLeft -= cost;
			kept.push(shown);
		}
		return kept;
	}

	private async visit(item: NodeItem): Promise<void> {
		if (item.gone?.()) return;
		if (item.lock) {
			if (this.entryLocks < ENTRY_LOCKS) {
				this.entryLocks += 1;
				this.locks.push(item.lock);
			} else {
				const reason = `encrypted, and past the ${ENTRY_LOCKS} locked entries Trawl tries`;
				this.stayShut(item, item.lock.entry!, reason);
			}
			return;
		}
		const stopped = item.refused ?? this.refusal(item);
		if (stopped) return this.skip(item, 'skipped', stopped);

		let opened: Opening;
		try {
			opened = item.open();
		} catch (error: unknown) {
			return this.skip(item, 'error', messageOf(error));
		}
		if (opened === null) return;
		if (!('bytes' in opened)) return this.skip(item, opened.status, opened.reason);

		const { bytes, damage } = opened;
		// One the budget can no longer take is skipped either way, and hashing it would copy
		// all of it first.
		const held = item.held ?? 0;
		const room = RECURSION_AGGREGATE_LIMIT - this.expandedBytes + held;
		const earlier = bytes.length > room ? undefined : await this.seen.find(bytes);
		if (earlier !== undefined) {
			return this.skip(item, 'skipped', `duplicate of ${earlier}`, bytes.length, 'duplicate');
		}
		if (bytes.length > room) {
			this.capped = true;
			return this.skip(item, 'skipped', BUDGET_SPENT, bytes.length);
		}
		this.analysed += 1;
		this.expandedBytes += bytes.length - held;

		const origin = item.origin ? `${item.origin} / ${item.name}` : item.name;
		await this.seen.add(bytes, origin);

		let artifact: NestedArtifact;
		try {
			artifact = await readNode(this, item, bytes, origin, damage);
		} catch (error: unknown) {
			// Streams it had extracted were never queued, so nothing else would let them go.
			for (const stream of this.loose) this.expandedBytes -= stream.held ?? 0;
			this.loose = [];
			artifact = this.line(item, bytes.length, 'error', messageOf(error), 'error');
		}
		item.parent.children.push(artifact);
	}

	/**
	 * A string for Mantis, unless it was peeled already or there is no room for it. Checked
	 * here rather than when its turn comes, so a string repeated a thousand times costs once.
	 */
	private offer(
		parent: NestedArtifact,
		origin: string,
		name: string,
		content: string | Uint8Array,
		own: boolean
	): ProbeItem | null {
		if (content.length < PROBE_MIN) return null;
		// Past the limit in characters is past it in bytes, so a long string is never encoded.
		if (content.length > PROBE_MAX) {
			this.probesSkipped += 1;
			this.tooLong += 1;
			return null;
		}
		// Latin-1 keeps every byte apart, where UTF-8 would read all invalid ones as one.
		const key = typeof content === 'string' ? content : new TextDecoder('latin1').decode(content);
		if (this.peeled.has(key)) {
			this.probesSkipped += 1;
			return null;
		}
		const bytes = typeof content === 'string' ? new TextEncoder().encode(content) : content;
		if (bytes.length > PROBE_MAX) {
			this.probesSkipped += 1;
			this.tooLong += 1;
			return null;
		}
		// A node's own bytes were charged when it was admitted, and the root's count toward nothing.
		const cost = own ? 0 : bytes.length;
		if (this.peeled.size >= PROBES_KEPT || cost > RECURSION_AGGREGATE_LIMIT - this.expandedBytes) {
			this.probesSkipped += 1;
			this.probesCapped += 1;
			return null;
		}
		this.peeled.add(key);
		this.expandedBytes += cost;
		const text = typeof content === 'string' ? content : new TextDecoder().decode(content);
		return { kind: 'probe', parent, origin, name: cut(name, NAME_LENGTH), text, bytes };
	}

	/**
	 * A probe that decodes to nothing leaves no trace. A flag in its text as it stands is its
	 * parent's, named by where the text was. What Mantis or an RSA attack makes of it becomes a
	 * node, holding only the flags its input did not.
	 */
	private async probe(item: ProbeItem): Promise<void> {
		if (this.late()) {
			this.probesSkipped += 1;
			return;
		}
		this.probes += 1;

		const { flagTags } = this;
		const written = new Set(scanFlags(item.bytes, flagTags).flags.map((flag) => flag.text));
		// The root's own readers already report what its text says as it stands.
		if (item.parent.depth > 0) {
			const known = new Set(item.parent.findings.map((finding) => finding.text));
			const fresh = [...written].filter((text) => !known.has(text));
			item.parent.findings.push(
				...this.keep(
					fresh.map((text) => ({
						text,
						detector: item.name,
						origin: item.origin,
						reason: 'in the text as it stands'
					}))
				)
			);
		}

		let made: { name: string; detector: string; bytes: Uint8Array; flags: string[] };
		let rotated = false;
		let doubt = '';
		const left = (limit: number) => Math.min(limit, this.deadline - performance.now());
		let started = performance.now();
		const rsa =
			looksLikeRsa(item.text) && rsaSized(item.text)
				? attack(
						item.text,
						flagTags.split(','),
						left(RSA_TIME_LIMIT - this.rsaTime)
					).recovered.find((found) => found.message !== undefined)
				: undefined;
		this.rsaTime += performance.now() - started;
		started = performance.now();
		const product =
			rsa === undefined
				? multiplied(
						item.text,
						(bytes) => scanFlags(bytes, flagTags).flags.length > 0,
						left(FACTOR_TIME_LIMIT - this.factorTime)
					)
				: null;
		this.factorTime += performance.now() - started;
		if (rsa?.message !== undefined) {
			made = {
				name: `${item.name}: ${rsa.attack}`,
				detector: `RSA: ${rsa.attack}`,
				bytes: Uint8Array.from(rsa.message, (char) => char.charCodeAt(0)),
				flags: []
			};
		} else if (product) {
			const how = 'two numbers multiplied together';
			made = { name: `${item.name}: ${how}`, detector: how, bytes: product, flags: [] };
		} else {
			const { steps, bytes } = await unwrapText(item.bytes, flagTags);
			const solved = steps.length === 0 ? this.solve(item) : null;
			if (steps.length === 0 && !solved) return;
			rotated = !solved && steps.every((step) => step.encoding.startsWith('ROT'));
			if (solved?.cipher === 'substitution') doubt = ', where a rare letter can still be wrong';
			if (solved?.cipher === 'autokey') doubt = ', where a key letter can still be wrong';
			const chain = solved?.cipher ?? steps.map((step) => step.encoding).join(' → ');
			const final = solved
				? null
				: (JSON.parse(peel_encodings_for_tags(bytes, flagTags)) as PeelResult);
			made = {
				name: `${item.name}: ${chain}`,
				detector: `Mantis: ${chain}`,
				bytes: solved?.bytes ?? bytes,
				flags: final?.xor.flatMap((candidate) => candidate.flags) ?? []
			};
		}

		const flags = [
			...new Set([...scanFlags(made.bytes, flagTags).flags.map((flag) => flag.text), ...made.flags])
		].filter((text) => !written.has(text));
		// A rotation that turns up no flag is the scorer guessing on a short run of prose.
		if (rotated && flags.length === 0) return;
		const { bytes } = made;
		await this.visit({
			kind: 'node',
			parent: item.parent,
			origin: item.origin,
			name: cut(made.name, NAME_LENGTH),
			source: 'mantis',
			offset: 0,
			size: bytes.length,
			open: () => ({ bytes, damage: null }),
			mantis: {
				detector: made.detector,
				reason: item.name + doubt,
				flags
			}
		});
	}

	/** A cipher worked out from the text alone. Only a flag in what it reads proves it right. */
	private solve({ text, bytes }: ProbeItem): { cipher: string; bytes: Uint8Array } | null {
		if (bytes.length > SOLVE_TEXT) return null;
		const tagged = flagShapes(text, this.flagTags);
		if (tagged.length === 0) return null;
		if (performance.now() > this.deadline - CIPHER_TIME) {
			this.probesSkipped += 1;
			this.capped = true;
			this.clockRanOut = true;
			return null;
		}
		// Autokey can leave a tag readable, and is quick enough to try on every one.
		const plain = autokey_text(bytes);
		if (scanFlags(plain, this.flagTags).flags.length > 0) {
			return { cipher: 'autokey', bytes: plain };
		}
		if (this.solves >= SOLVES || tagged.every(Boolean)) return null;
		this.solves += 1;
		const read = JSON.parse(peel_encodings_for_tags(bytes, this.flagTags)) as PeelResult;
		for (const [kind, cipher] of SOLVED) {
			const plain = Uint8Array.from(read[kind]?.plaintext ?? '', (char) => char.charCodeAt(0));
			if (scanFlags(plain, this.flagTags).flags.length > 0) return { cipher, bytes: plain };
		}
		return null;
	}

	/** Where an entry's bytes come from: what the root's pass kept, or a fresh read. */
	private openEntry(
		bytes: Uint8Array,
		entry: ZipEntry,
		read: (readonly [number, number])[]
	): Opening {
		let output = entry.bytes;
		let damage = entry.readError ?? null;
		if (!output) {
			if (this.inflate.spent) {
				this.capped = true;
				return { status: 'skipped', reason: NOT_OPENED };
			}
			const found = readEntry(bytes, entry, this.inflate.streamLimit);
			this.inflate.charge(found.output.length);
			if (found.output.length === 0) {
				return found.error ? { status: 'error', reason: found.error } : null;
			}
			output = found.output;
			damage = damageOf(found);
		}
		if (!damage && entry.dataOffset !== null) {
			read.push([entry.dataOffset, entry.dataOffset + (entry.readLength ?? entry.compressed)]);
		}
		return { bytes: output, damage };
	}

	/** What a gzip, bzip2 or xz file unpacks to. One carved out runs on into what followed it. */
	private unpack(
		bytes: Uint8Array,
		format: string,
		carved: boolean,
		read: (readonly [number, number])[]
	): Opening {
		if (this.inflate.spent) {
			this.capped = true;
			return { status: 'skipped', reason: NOT_OPENED };
		}
		const room = RECURSION_AGGREGATE_LIMIT - this.expandedBytes;
		if (room <= 0) {
			this.capped = true;
			return { status: 'skipped', reason: BUDGET_SPENT };
		}
		const found = unpackOpened(unpack_stream(bytes, format, Math.min(PACKED_LIMIT, room)));
		this.inflate.charge(found.output.length);
		if (found.capped) this.capped = true;
		else if (!found.error) read.push([0, bytes.length - found.trailing]);
		if (found.output.length === 0) {
			return found.error ? { status: 'error', reason: found.error } : null;
		}
		return { bytes: found.output, damage: damageOf(carved ? { ...found, trailing: 0 } : found) };
	}

	/**
	 * The streams a file at `depth` leads to, extracted now, since what they come from is let go
	 * before their turn. Signatures first, then text with something encoded in it, then the longest
	 * readable runs; past 16, listed only.
	 * Each is charged as it is extracted, and cut to the file its signature bounds. One read
	 * already, here or anywhere in the walk, is let go at once, so copies hold no room.
	 */
	async streams(depth: number, origin: string, leads: Lead[]): Promise<Stream[]> {
		if (leads.length === 0) return [];
		if (depth >= RECURSION_MAX_DEPTH) {
			this.capped = true;
			this.depthReached = true;
			return [];
		}
		const ranked = [...leads].sort(
			(a, b) =>
				Number(b.signature) - Number(a.signature) ||
				Number(b.encoded ?? false) - Number(a.encoded ?? false) ||
				Number(a.last ?? false) - Number(b.last ?? false) ||
				b.readable - a.readable
		);
		const siblings = new SeenBytes<string>();
		const kept: Stream[] = (this.loose = []);
		for (const [rank, lead] of ranked.entries()) {
			const { source, says } = lead;
			const name = cut(lead.name, NAME_LENGTH);
			if (rank >= STREAMS_FOLLOWED) {
				const refused = `past the ${STREAMS_FOLLOWED} streams followed from one file`;
				kept.push({ name, source, size: 0, refused, says, open: () => null });
				continue;
			}
			let opening: Opening;
			try {
				opening = this.extract(lead);
			} catch (error: unknown) {
				opening = { status: 'error', reason: messageOf(error) };
			}
			if (opening && 'bytes' in opening) {
				const { bytes } = opening;
				const earlier = (await this.seen.find(bytes)) ?? (await siblings.find(bytes));
				if (earlier !== undefined) {
					this.expandedBytes -= bytes.length;
					const refused = `duplicate of ${earlier}`;
					kept.push({ name, source, size: bytes.length, refused, says, open: () => null });
					continue;
				}
				await siblings.add(bytes, origin ? `${origin} / ${name}` : name);
			}
			const held = opening && 'bytes' in opening ? opening.bytes.length : 0;
			kept.push({ name, source, size: held, says, held, open: () => opening });
		}
		return kept;
	}

	private extract(lead: Lead): Opening {
		if (this.late()) return { status: 'skipped', reason: CLOCK_SPENT };
		if (this.analysed >= RECURSION_MAX_CHILDREN) {
			this.capped = true;
			return { status: 'skipped', reason: BUDGET_SPENT };
		}
		const room = RECURSION_AGGREGATE_LIMIT - this.expandedBytes;
		if (room <= 0) {
			this.capped = true;
			return { status: 'skipped', reason: BUDGET_SPENT };
		}
		let bytes = lead.extract(
			Math.min(lead.size === undefined ? EXTRACT_LIMIT : STREAM_LIMIT, room)
		);
		if (bytes.length === 0) return null;
		const { size } = lead;
		let short =
			size !== undefined && size > bytes.length
				? `only ${bytes.length.toLocaleString()} of ${size.toLocaleString()} bytes were read`
				: null;
		// A moved file is the whole of one, so what follows its end marker stays.
		if (lead.signature && lead.source !== 'shifted') {
			const { magic } = JSON.parse(file_survey(bytes, this.flagTags)) as Survey;
			const whole = magic.find((hit) => hit.offset === 0 && hit.bounded);
			// The file ended inside what was read, so whatever was left unread came after it.
			if (whole) short = null;
			// A copy, so the tail past the file is let go.
			if (whole && whole.length < bytes.length) bytes = bytes.slice(0, whole.length);
		}
		this.expandedBytes += bytes.length;
		// What its reader said went wrong stands, whole file or not.
		return { bytes, damage: lead.damage ?? short };
	}

	/**
	 * Queues everything a file holds, one of each kind in turn: entries, carved files, streams and
	 * strings for Mantis. So 300 entries can't spend every node before a carved file gets one.
	 *
	 * @param probing false for what Mantis made, whose own bytes are not handed to it again
	 */
	follow(
		parent: NestedArtifact,
		origin: string,
		bytes: Uint8Array,
		{ survey, structure, zip, pdf, sqlite, streams }: Followed,
		probing: boolean
	): void {
		this.loose = [];
		const embedded = survey.magic.filter((hit) => hit.embedded && canRecurse(hit.label));
		const strings: [string, string | Uint8Array][] = [];
		if (probing && (looksLikeText(bytes) || isForeignText(bytes))) strings.push(['text', bytes]);
		else if (probing && STREAM_SOURCES.includes(parent.source)) {
			// A message hidden in pixels or samples runs on into whatever the cover held.
			strings.push(['text it starts with', leadingText(bytes)]);
		}
		for (const chunk of structure?.text ?? []) {
			if (!chunk.compressed) strings.push([`${chunk.kind} ${chunk.keyword}`, chunk.text]);
		}
		for (const value of survey.exif ?? []) {
			if (value.textual) strings.push([`EXIF ${value.name}`, value.value]);
		}
		for (const comment of survey.jpegComments) strings.push(['JPEG comment', comment.text]);
		if (zip) strings.push(['ZIP comment', zip.comment]);
		for (const entry of zip?.entries ?? []) {
			strings.push([`ZIP comment on ${entry.name}`, entry.comment]);
		}
		for (const table of sqlite?.tables ?? []) {
			for (const cell of [...table.rows.flat(), ...table.deleted.flat()]) {
				if (cell.kind === 'text') strings.push([`SQLite cell in ${table.name}`, cell.text]);
			}
		}

		const from = parent.name;
		if (looksLikeText(bytes)) {
			// What Trawl added to the name can hold a word like "key", which labels nothing.
			const label = from.split(HIDDEN_BY)[0].split(' with "')[0];
			this.pool.read(new TextDecoder().decode(bytes.subarray(0, PROBE_MAX)), from, label);
		} else {
			this.pool.readBinary(bytes.subarray(0, STREAM_LIMIT), from);
		}
		for (const [name, content] of strings) {
			if (typeof content === 'string' && content.length <= PROBE_MAX) {
				this.pool.read(content, parent.depth === 0 ? name : `${name} in ${from}`, name);
				this.cipher(parent, origin, name, new TextEncoder().encode(content));
			}
		}
		for (const { compressed, kind, keyword, text } of structure?.text ?? []) {
			if (compressed) this.pool.read(text, `${kind} ${keyword}`);
		}
		for (const { stream, number } of pdf?.objects ?? []) {
			if (stream?.text) this.pool.read(stream.text, `PDF object ${number}`);
		}
		this.cover(parent, origin, bytes);
		if (survey.format === null)
			this.cipher(parent, origin, looksLikeText(bytes) ? 'text' : 'bytes', bytes);

		if (probing && looksLikeText(bytes)) {
			for (const run of encodedRuns(bytes, this.flagTags)) strings.push(['encoded text', run]);
		}

		// The only bytes handed over are the node's own.
		const probes = strings.flatMap(
			([name, content]) =>
				this.offer(parent, origin, name, content, typeof content !== 'string') ?? []
		);
		const packed = survey.format !== null && PACKED_FORMATS.includes(survey.format);
		const files = storedIn(bytes, survey.format);
		const spans = files.flatMap((file) => spansOf(file));
		// A ZIP the tar holds is opened as one of its files, so its entries are not this file's too.
		// Its directory counts from its own start, so where the ZIP ends says which file it is in.
		const inFile = spansHolding(spans);
		const zipEnd = bytes.length - (zip?.trailing ?? 0) - 1;
		const zipped = (zip?.entries ?? []).filter(
			(entry) => !inFile(entry.undeclared ? entry.offset : zipEnd, 1)
		);
		if (parent.depth >= RECURSION_MAX_DEPTH) {
			if (embedded.length + files.length + zipped.length > 0 || packed) {
				this.capped = true;
				this.depthReached = true;
			}
			// What Mantis makes of these is listed as too deep, with the flags it holds.
			this.queue.push(...probes);
			return;
		}

		/** The stretches of this file that an entry read to its end, with nothing left over. */
		const read: (readonly [number, number])[] = [];
		const entries: NodeItem[] = [];
		for (const entry of zipped) {
			const why = whyNotOpened(entry, bytes.length) ?? undefined;
			const refused = why === ENCRYPTED ? undefined : why;
			if (!why && (entry.readLength ?? entry.compressed) === 0) continue;
			const item: NodeItem = {
				kind: 'node',
				parent,
				origin,
				name: cut(entry.name, NAME_LENGTH),
				source: 'zip',
				offset: entry.offset,
				size: entry.uncompressed,
				refused,
				open: () => this.openEntry(bytes, entry, read)
			};
			if (why === ENCRYPTED) item.lock = this.entryLock(bytes, entry, item);
			entries.push(item);
		}
		const archived = { kind: 'node', parent, origin, source: 'archive' } as const;
		if (packed) {
			entries.push({
				...archived,
				name: cut(unpackedName(from), NAME_LENGTH),
				offset: 0,
				size: bytes.length,
				open: () => this.unpack(bytes, survey.format!, parent.source === 'carved', read)
			});
		}
		for (const file of files) {
			entries.push({
				...archived,
				name: cut(file.name, NAME_LENGTH),
				offset: spansOf(file)[0]?.[0] ?? 0,
				size: file.size,
				refused: file.shut,
				open: () => {
					const length = file.spans.reduce((sum, [, length]) => sum + length, 0);
					if (length > RECURSION_AGGREGATE_LIMIT - this.expandedBytes) {
						this.capped = true;
						return { status: 'skipped', reason: BUDGET_SPENT };
					}
					for (const span of spansOf(file)) read.push(span);
					const damage = length < file.size ? `the ${survey.format} holds only part of it` : null;
					if (length === 0) return { status: 'error', reason: damage! };
					return { bytes: gathered(bytes, file.spans, length), damage };
				}
			});
		}

		// A signature inside something this archive already read was read when that was, and the
		// signature at each of its own headers is only the archive itself again. A span a stream
		// never reached proves nothing: broken or short deflate can claim to cover any bytes. So
		// one inside what an entry claims waits until the entries have been read.
		const headers = new Set(zipped.map((entry) => entry.offset));
		const claimed = spansHolding([
			...(packed ? [[0, bytes.length] as const] : []),
			...spans,
			...zipped.flatMap((entry) =>
				entry.dataOffset === null
					? []
					: [[entry.dataOffset, entry.dataOffset + (entry.readLength ?? entry.compressed)] as const]
			)
		]);
		let inEntry: ReturnType<typeof spansHolding> | null = null;
		const carved: NodeItem[] = [];
		const later: NodeItem[] = [];
		for (const hit of embedded) {
			if (hit.offset + hit.length > bytes.length || headers.has(hit.offset)) continue;
			const node: NodeItem = {
				kind: 'node',
				parent,
				origin,
				name: hit.label,
				source: 'carved',
				offset: hit.offset,
				size: hit.length,
				open: () => ({ bytes: bytes.subarray(hit.offset, hit.offset + hit.length), damage: null })
			};
			if (!claimed(hit.offset, hit.length)) carved.push(node);
			else
				later.push({
					...node,
					gone: () => (inEntry ??= spansHolding(read))(hit.offset, hit.length)
				});
		}

		const derived = streams.map((stream): NodeItem => ({
			kind: 'node',
			parent,
			origin,
			offset: 0,
			...stream
		}));
		for (const item of interleave<NodeItem | ProbeItem>(entries, carved, derived, probes)) {
			this.queue.push(item);
		}
		for (const item of later) this.queue.push(item);
	}
}

/** A file held as it is, in one piece or several. A piece with no offset is all zeros. */
type StoredFile = {
	name: string;
	size: number;
	spans: [offset: number | null, length: number][];
	shut?: string;
};

/** The files a tar or a disk image holds, with streams numbered in a row joined as one first. */
function storedIn(bytes: Uint8Array, format: string | null): StoredFile[] {
	if (format === 'tar archive') {
		const files: { name: string; offset: number; size: number }[] = JSON.parse(tar_entries(bytes));
		return files.map(({ name, offset, size }) => {
			const held = Math.min(size, bytes.length - offset);
			return { name, size, spans: held > 0 ? [[offset, held]] : [] };
		});
	}
	if (format !== 'NTFS disk image') return [];
	const files: (StoredFile & { stream: string })[] = JSON.parse(ntfs_entries(bytes));
	const streams = files
		// shortcut: the first 1,024 short names, as every number in each is tried; raise when missed.
		.filter(({ stream, shut }) => /\d/.test(stream) && stream.length <= 32 && !shut)
		.slice(0, 1024)
		.map(({ stream, size, spans }) => ({ name: stream, place: '', size, spans }));
	const joined = joins(streams).map((pieces) => ({
		name: `${pieces[0].name} to ${pieces[pieces.length - 1].name}, joined`,
		size: pieces.reduce((sum, { size }) => sum + size, 0),
		spans: pieces.flatMap(({ spans }) => spans)
	}));
	return [...joined, ...files];
}

/** Where a file's pieces start and end. */
function spansOf({ spans }: StoredFile): (readonly [number, number])[] {
	return spans.flatMap(([offset, length]) =>
		offset === null ? [] : [[offset, offset + length] as const]
	);
}

function gathered(bytes: Uint8Array, spans: StoredFile['spans'], length: number): Uint8Array {
	const [[offset]] = spans;
	if (spans.length === 1 && offset !== null) return bytes.subarray(offset, offset + length);
	const out = new Uint8Array(length);
	let at = 0;
	for (const [offset, length] of spans) {
		if (offset !== null) out.set(bytes.subarray(offset, offset + length), at);
		at += length;
	}
	return out;
}

type Swept = {
	sweep: Sweep | null;
	jpeg: JpegStego | JpegError | null;
	paletteStego: PaletteStego | null;
	audio: AudioSweep | null;
};

/** Every combination a sweep let through, as a stream to read in full. */
function leadsOf(
	bytes: Uint8Array,
	inflated: Uint8Array,
	image: DecodedPixels | null,
	{ sweep, jpeg, paletteStego, audio }: Swept,
	samples = bytes
): Lead[] {
	const first = (msbFirst: boolean) => `${msbFirst ? 'msb' : 'lsb'} first`;
	const signature = (reason: string) => reason.endsWith('signature at offset 0');
	const leads: Lead[] = [];
	const pixels = image ? (sweep?.candidates ?? []) : [];
	for (const c of pixels) {
		leads.push({
			name: `pixels ${c.channels.toUpperCase()} bit ${c.bit} ${first(c.msbFirst)}${c.columnMajor ? ' by column' : ''}`,
			source: 'lsb',
			signature: signature(c.reason),
			readable: c.readable,
			extract: (limit) =>
				image?.lsb_extract(c.channels, c.bit, c.msbFirst, c.columnMajor ?? false, limit) ??
				new Uint8Array()
		});
	}
	for (const c of jpeg && !isJpegError(jpeg) ? jpeg.candidates : []) {
		leads.push({
			name: `JPEG coefficients${c.includeDc ? ' with DC' : ''} ${first(c.msbFirst)}`,
			source: 'jpeg',
			signature: signature(c.reason),
			readable: c.readable,
			extract: (limit) => jpeg_stego_extract(bytes, c.includeDc, c.msbFirst, limit)
		});
	}
	for (const c of paletteStego?.candidates ?? []) {
		leads.push({
			name: `palette indices ${first(c.msbFirst)}`,
			source: 'palette',
			signature: signature(c.reason),
			readable: c.readable,
			extract: (limit) => palette_extract(bytes, inflated, c.msbFirst, limit)
		});
	}
	for (const c of audio?.candidates ?? []) {
		leads.push({
			name: `samples ${c.channels} bit ${c.bit} ${first(c.msbFirst)}`,
			source: 'audio',
			signature: signature(c.reason),
			readable: c.readable,
			extract: (limit) => wav_lsb_extract(samples, c.channelIndex ?? -1, c.bit, c.msbFirst, limit)
		});
	}
	return leads;
}

/** Messages Rust found, taken out of the one buffer they came in. */
function messagesIn<T>(packed: Uint8Array): (T & { bytes: Uint8Array })[] {
	let at = 4 + new DataView(packed.buffer, packed.byteOffset, 4).getUint32(0, true);
	const found: (T & { size: number })[] = JSON.parse(
		new TextDecoder().decode(packed.subarray(4, at))
	);
	return found.map((one) => ({ ...one, bytes: packed.slice(at, (at += one.size)) }));
}

/** Messages in the characters of a text nobody sees, or that a program builds or checks in pieces. */
function hiddenIn(bytes: Uint8Array): { method: string; bytes: Uint8Array }[] {
	return messagesIn<{ method: string }>(hidden_text(bytes));
}

function messageLead(name: string, source: 'hidden' | 'code' | 'usb', message: Uint8Array): Lead {
	const says = new TextDecoder().decode(message.subarray(0, SAYS_LENGTH * 4));
	return {
		name,
		source,
		signature: true,
		readable: message.length,
		size: message.length,
		says: cut(says, SAYS_LENGTH),
		extract: (limit) => message.subarray(0, limit)
	};
}

/** Bytes to look for a signature in once they are moved. A tar header is the longest. */
const SHIFTED_HEAD = 4096;

/** The format a file nothing names would open with, if all its bits were moved back a few. */
function shiftedIn(bytes: Uint8Array, survey: Survey): Survey['shifted'] {
	if (survey.format !== null) return undefined;
	const head = bytes.subarray(0, SHIFTED_HEAD);
	for (let bits = 1; bits < 8; bits++) {
		const label = identify_format(shiftBack(head, bits));
		if (label) return { bits, label };
	}
}

function shiftedLeads(bytes: Uint8Array, { shifted }: Survey): Lead[] {
	if (!shifted) return [];
	const { bits, label } = shifted;
	return [
		{
			name: `${label}, moved back ${bits} bit${bits === 1 ? '' : 's'}`,
			source: 'shifted',
			signature: true,
			readable: bytes.length,
			size: bytes.length - 1,
			extract: (limit) => shiftBack(bytes.subarray(0, limit + 1), bits)
		}
	];
}

function hiddenLeads(bytes: Uint8Array): Lead[] {
	return hiddenIn(bytes).map(({ method, bytes: message }) =>
		messageLead(`text hidden in ${method}`, 'hidden', message)
	);
}

/** What the QR codes and barcodes in a picture say. The browser decodes a JPEG or a WebP. */
async function codeLeads(
	bytes: Uint8Array,
	format: string | null,
	image: DecodedPixels | null
): Promise<Lead[]> {
	let packed: Uint8Array;
	if (format === 'GIF image') packed = gif_codes(bytes);
	else if (image) packed = image.codes();
	else {
		const pixels = jpegPixels(bytes) || webpPixels(bytes);
		// A header can ask for more than there is memory for.
		if (pixels === 0 || pixels > BROWSER_PIXELS) return [];
		try {
			const drawn = await browserPixels(bytes);
			packed = picture_codes(new Uint8Array(drawn.data.buffer), drawn.width, drawn.height);
		} catch {
			// A damaged picture is reported by its own reader.
			return [];
		}
	}
	const codes = messagesIn<{ kind: string; place: string }>(packed);
	// A sheet of them would crowd out what else the picture hides.
	if (codes.length > CODES_APART) {
		const lines = codes.flatMap(({ bytes: message }) => [message, Uint8Array.of(10)]);
		const all = new Uint8Array(await new Blob(lines as BlobPart[]).arrayBuffer());
		return [messageLead(`${codes.length} codes in the picture`, 'code', all)];
	}
	return codes.map(({ kind, place, bytes: message }) =>
		messageLead(`${kind} in ${place}`, 'code', message)
	);
}

/** How many pixels a JPEG's frame header asks for, or 0 for anything else. */
function jpegPixels(bytes: Uint8Array): number {
	if (bytes[0] !== 0xff || bytes[1] !== 0xd8) return 0;
	for (let at = 2; at + 9 <= bytes.length && bytes[at] === 0xff;) {
		const marker = bytes[at + 1];
		if (marker === 0xff) {
			at += 1;
			continue;
		}
		// These carry no length, and have no place before the frame header.
		if (marker <= 0x01 || (marker >= 0xd0 && marker <= 0xd9)) return 0;
		// Every frame header but the tables that share its range.
		if (marker >= 0xc0 && marker <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(marker)) {
			return ((bytes[at + 5] << 8) | bytes[at + 6]) * ((bytes[at + 7] << 8) | bytes[at + 8]);
		}
		at += 2 + ((bytes[at + 2] << 8) | bytes[at + 3]);
	}
	return 0;
}

/** How many pixels a WebP says it has, or 0 for anything else. */
function webpPixels(bytes: Uint8Array): number {
	const start = new TextDecoder('latin1').decode(bytes.subarray(0, 16));
	if (bytes.length < 30 || !start.startsWith('RIFF') || start.slice(8, 12) !== 'WEBP') return 0;
	const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
	const at = (offset: number, bits: number) => view.getUint32(offset, true) & ((1 << bits) - 1);
	switch (start.slice(12)) {
		case 'VP8X':
			return (at(24, 24) + 1) * ((view.getUint32(26, true) >>> 8) + 1);
		case 'VP8L':
			return (at(21, 14) + 1) * (((view.getUint32(21, true) >>> 14) & 0x3fff) + 1);
		case 'VP8 ':
			return at(26, 14) * (view.getUint16(28, true) & 0x3fff);
		default:
			return 0;
	}
}

async function browserPixels(bytes: Uint8Array): Promise<ImageData> {
	const bitmap = await createImageBitmap(new Blob([bytes as Uint8Array<ArrayBuffer>]));
	try {
		const scale = Math.min(1, Math.sqrt(DRAWN_PIXELS / (bitmap.width * bitmap.height)));
		const width = Math.max(1, Math.round(bitmap.width * scale));
		const height = Math.max(1, Math.round(bitmap.height * scale));
		const context = new OffscreenCanvas(width, height).getContext('2d')!;
		context.drawImage(bitmap, 0, 0, width, height);
		return context.getImageData(0, 0, width, height);
	} finally {
		bitmap.close();
	}
}

/** The names `key_name` in `pcap/usb.rs` writes among what was typed. */
const KEY_NAMES =
	/\[(?:(?:Ctrl|Alt|Win)\+[^\n]+?|Esc|Backspace|Caps Lock|F\d+|Print Screen|Insert|Home|Page Up|Page Down|Delete|End|Right|Left|Down|Up|key \d+)\]/g;

/** Files the readers held whole where the JSON shows only a start: undone PDF streams, TCP and UDP
 *  directions that are binary or hold encoded text, what USB devices sent, and blobs. Each is read again from the file when its turn comes. */
function heldLeads(
	bytes: Uint8Array,
	pdf: PdfStructure | null,
	sqlite: SqliteDatabase | null,
	pcap: PcapCapture | null,
	flagTags: string
): Lead[] {
	const leads: Lead[] = [];
	const encoder = new TextEncoder();
	for (const { number, stream } of pdf?.objects ?? []) {
		if (!stream?.file) continue;
		const { offset, length, filter } = stream;
		leads.push({
			name: `PDF object ${number}`,
			source: 'pdf',
			signature: true,
			readable: stream.decoded ?? 0,
			size: stream.decoded ?? 0,
			damage: stream.error,
			extract: (limit) =>
				unpackOpened(pdf_stream(bytes.subarray(offset, offset + length), filter, limit)).output
		});
	}
	for (const { device, text, keys } of pcap?.typed ?? []) {
		if (text) leads.push(messageLead(`typed on ${device}`, 'usb', encoder.encode(text)));
		if (!keys) continue;
		// What was typed and then taken out. Broken at each named key, so a flag with a
		// correction in it is not also offered with `[Backspace]` in the middle.
		const runs = keys.replace(KEY_NAMES, '\n');
		leads.push(messageLead(`keys pressed on ${device}`, 'usb', encoder.encode(runs)));
	}
	// The keys can be in the capture itself: a pcapng's secrets block, or a key log sent somewhere.
	const tls = pcap && decryptTls(bytes, new Uint8Array());
	if (tls && tls.bytes.length > 0) {
		const shut = tls.keyed - tls.opened;
		const missing = [
			shut > 0 && `${shut} of the ${tls.keyed} connections it has keys for stayed shut`,
			tls.partial > 0 && `${tls.partial} of the ${tls.opened} it opened did so only in part`,
			tls.capped && 'what came out was cut at 64 MB'
		];
		leads.push({
			name: 'TLS traffic, decrypted with keys in the capture',
			source: 'tcp',
			signature: true,
			readable: tls.bytes.length,
			size: tls.bytes.length,
			damage: missing.filter(Boolean).join(', ') || undefined,
			extract: (limit) => tls.bytes.subarray(0, limit)
		});
	}
	for (const stream of pcap?.streams ?? []) {
		const { src, dst, printable, embeddedFile, bytes: shown, carried } = stream;
		const usb = isUsbStream(stream);
		// shortcut: looks at the start the JSON shows, read further when a challenge hides one deeper.
		// The space keeps a stream that is one run from being passed over as the whole text.
		const encoded =
			printable >= 0.85 && encodedRuns(encoder.encode(`${stream.text} .`), flagTags).length > 0;
		if (printable >= 0.85 && embeddedFile === null && !encoded) continue;
		leads.push({
			name: `${usb || isUdpStream(stream) ? '' : 'TCP '}${src} to ${dst}`,
			source: usb ? 'usb' : 'tcp',
			signature: embeddedFile !== null,
			encoded,
			// A call or a video is UDP too, and would leave no room for the rest.
			last: isUdpStream(stream),
			readable: carried ?? shown,
			size: carried ?? shown,
			extract: (limit) => pcap_stream(bytes, src, dst, limit)
		});
	}
	for (const table of sqlite?.tables ?? []) {
		for (const { rowid, column, size, page, cell } of table.files ?? []) {
			leads.push({
				name: `SQLite blob in ${table.name}, row ${rowid}, column ${table.columns[column] ?? column}`,
				source: 'sqlite',
				signature: true,
				readable: size,
				size,
				extract: (limit) => sqlite_blob(bytes, page, cell, column, limit)
			});
		}
	}
	return leads;
}

/** Sound only the page can decode, which it does for the file opened itself. */
const SOUND_FORMATS = new Set(['FLAC audio', 'Ogg stream', 'MP3 audio']);

const PACKED_FORMATS = ['gzip stream', 'bzip2 stream', 'xz stream'];

/** The name `gunzip` and its like would give what comes out. */
function unpackedName(name: string): string {
	const shorter = name.replace(/\.t(gz|bz2?|xz)$/i, '.tar').replace(/(?<=.)\.(gz|bz2|xz)$/i, '');
	return shorter === name ? `${name}, unpacked` : shorter;
}

function canRecurse(label: string): boolean {
	return [
		...PACKED_FORMATS,
		'PNG image',
		'BMP image',
		'GIF image',
		'RIFF container',
		'JPEG image',
		'ZIP archive',
		'PDF document'
	].includes(label);
}

/** The readers of a nested file that can stop short or refuse it, named as a root's are. */
type ChildReaders = Pick<
	Extract<AnalysisResponse, { status: 'ok' }>,
	'survey' | 'structure' | 'wav' | 'jpeg' | 'zip' | 'pdf' | 'sqlite' | 'pcap' | 'gif'
>;

/** What a PDF held past what was read, if anything. */
function pdfShortfall(pdf: PdfStructure | null | undefined): string | null {
	const unlisted = pdf?.streamsUnlisted ?? 0;
	if (unlisted > 0) {
		return `${unlisted.toLocaleString()} PDF ${unlisted === 1 ? 'stream was' : 'streams were'} never opened`;
	}
	return pdf?.objectsCapped ? 'Trawl stopped reading PDF objects at its limit' : null;
}

/** Whether a database held more tables than were read. */
function tablesUnread(sqlite: SqliteDatabase | null | undefined): number {
	return sqlite ? Math.max(sqlite.tableCount - sqlite.tables.length, 0) : 0;
}

/** Reasons one nested file's line gives before it counts the rest. */
const TROUBLE_NAMED = 3;
/** Longest any of them runs, since a stream's error can quote a name out of the file. */
const TROUBLE_LENGTH = 160;

/**
 * What a nested file's readers stopped short of or failed on, in a line, since a tree can
 * hold hundreds of them.
 *
 * @param detectors what only the pass over the file itself could tell, ahead of the rest
 */
function troubleIn(readers: ChildReaders, detectors: string[]): string | undefined {
	const { survey, structure, wav, jpeg, zip, pdf, sqlite, pcap, gif } = readers;
	const errors = [
		...(structure?.text ?? []).map((chunk) => chunk.error),
		...(pdf?.objects ?? []).map((object) => object.stream?.error)
	].filter((error) => error !== undefined);

	const said = [...detectors];
	if (wav && isWavError(wav)) said.push(`the WAV could not be read: ${wav.error}`);
	if (gif?.error) said.push(`GIF frames could not be read: ${gif.error}`);
	if (errors.length > 0) {
		said.push(
			errors.length > 1 ? `${errors[0]}, and ${errors.length - 1} more like it` : errors[0]
		);
	}
	if (gif?.stopped) said.push(`GIF frames stop short: ${gif.stopped}`);
	if (gif?.capped) {
		said.push(
			`Trawl read ${gif.analysedFrames.toLocaleString()} of ${gif.declaredFrames.toLocaleString()} GIF frames`
		);
	}
	if (survey.flagsTruncated || structure?.flagsTruncated || pcap?.flagsTruncated) {
		said.push('the list of flags stops partway');
	}
	if (sqlite?.flagsTruncated) said.push('a long database cell was not read to its end');
	const unreadTables = tablesUnread(sqlite);
	if (unreadTables > 0) {
		said.push(
			`${unreadTables.toLocaleString()} database ${unreadTables === 1 ? 'table was' : 'tables were'} not read`
		);
	}
	const unopened = pdfShortfall(pdf);
	if (unopened) said.push(unopened);
	if (jpeg && !isJpegError(jpeg) && jpeg.truncated) said.push('a JPEG scan ran out of data');

	if (survey.magicOmitted) {
		said.push(`${survey.magicOmitted.toLocaleString()} more file signatures were left out`);
	}
	if (zip?.capped) {
		said.push(`Trawl stopped reading local headers at ${zip.entries.length.toLocaleString()}`);
	}
	if (pcap?.packetsCapped) {
		said.push(`Trawl read the first ${pcap.packetCount.toLocaleString()} packets and stopped`);
	}
	if (SOUND_FORMATS.has(survey.format ?? ''))
		said.push('its sound was not read: open it by itself for the spectrogram and tones');
	if (pcap?.mice?.length)
		said.push('it holds USB mouse movement: open it by itself to see it drawn');
	if (pcap?.overlaysCapped) said.push('not every disagreeing TCP segment was tried');

	if (said.length === 0) return undefined;

	const named = said
		.slice(0, TROUBLE_NAMED)
		.map((reason) => cut(reason, TROUBLE_LENGTH))
		.join('; ');
	return said.length > TROUBLE_NAMED ? `${named}; and ${said.length - TROUBLE_NAMED} more` : named;
}

/** Whether a range sits inside one of these stretches of a file. */
function spansHolding(
	stretches: (readonly [number, number])[]
): (offset: number, length: number) => boolean {
	const spans = [...stretches].sort((a, b) => a[0] - b[0]);
	let furthest = 0;
	// A long one can hold several that start after it.
	const ends = spans.map(([, end]) => (furthest = Math.max(furthest, end)));

	return (offset, length) => {
		let low = 0;
		let high = spans.length;
		while (low < high) {
			const middle = (low + high) >> 1;
			if (spans[middle][0] <= offset) low = middle + 1;
			else high = middle;
		}
		return low > 0 && offset + length <= ends[low - 1];
	};
}

/**
 * Runs the full detector set on a file inside another, queues what it holds, and returns a
 * compact summary. Summary mode skips plane-wall thumbnails and spectrogram pixels. Text Mantis
 * finished with is only its flags: the file readers have nothing to say about it.
 */
async function readNode(
	walk: Walk,
	item: NodeItem,
	bytes: Uint8Array,
	origin: string,
	opened: string | null
): Promise<NestedArtifact> {
	const { flagTags } = walk;
	const { name, source: sourceKind, offset: sourceOffset } = item;
	const depth = item.parent.depth + 1;

	const survey = JSON.parse(file_survey(bytes, flagTags)) as Survey;
	survey.shifted = shiftedIn(bytes, survey);
	const own = walk.made(item);
	if (item.mantis && survey.format === null && looksLikeText(bytes)) {
		const text = walk.charge({
			id: walk.id(),
			name,
			source: sourceKind,
			offset: sourceOffset,
			format: 'text',
			size: bytes.length,
			depth,
			status: 'analysed',
			says: item.says,
			findings: [],
			damage: opened ? cut(opened, DAMAGE_LENGTH) : undefined,
			children: []
		});
		text.findings = walk.keep(own);
		walk.pool.read(new TextDecoder().decode(bytes), name, '');
		walk.cipher(text, origin, 'text', bytes);
		return text;
	}
	const walked = JSON.parse(png_structure(bytes, flagTags)) as Structure;
	const structure = walked.signature ? walked : null;

	if (structure) {
		walk.unopened += inflateTextChunks(bytes, structure, flagTags, walk.inflate);
	}

	const wav = JSON.parse(wav_structure(bytes)) as WavStructure | WavError | null;
	const zip = JSON.parse(zip_structure(bytes)) as ZipArchive | null;

	// The readers that only find a flag once they have read the format. A capture or a
	// database in an archive is as common as one on its own.
	const pdf = JSON.parse(pdf_structure(bytes)) as PdfStructure | null;
	if (pdf) walk.unopened += inflatePdfStreams(bytes, pdf, flagTags, walk.inflate);
	const sqlite = JSON.parse(sqlite_database(bytes, flagTags)) as SqliteDatabase | null;
	if (sqlite) flagSqliteCells(sqlite, flagTags);
	if (sqlite?.filesCapped) walk.capped = true;
	const pcap = JSON.parse(pcap_capture(bytes, flagTags)) as PcapCapture | null;

	const aes = JSON.parse(aes_probe(withInflatedText(bytes, structure), flagTags)) as AesSolved[];
	const jpeg = JSON.parse(jpeg_stego(bytes, SWEEP_BYTES, CHI_STEPS_JPEG, flagTags)) as
		JpegStego | JpegError | null;

	let sweep: Sweep | null = null;
	let chi: ChiSquare | null = null;
	let rs: RsAnalysis | null = null;
	let paletteStego: PaletteStego | null = null;
	let audio: AudioSweep | null = null;

	const pixels = pixelInput(bytes, structure !== null, CHILD_PIXEL_LIMIT);

	const detectors: string[] = [];
	const failed = (detector: string, error: unknown) =>
		detectors.push(`${detector} failed: ${error instanceof Error ? error.message : String(error)}`);

	let image: DecodedPixels | null = null;
	if (pixels.error === null) {
		try {
			if (structure) {
				structure.palette = JSON.parse(png_palette(bytes, pixels.inflated)) as Structure['palette'];
			}

			paletteStego = JSON.parse(
				palette_stego(bytes, pixels.inflated, SWEEP_BYTES, flagTags)
			) as PaletteStego | null;

			image = new DecodedPixels(bytes, pixels.inflated);
			sweep = JSON.parse(image.lsb_sweep(SWEEP_BYTES, flagTags)) as Sweep;
			chi = JSON.parse(image.chi_square(CHI_STEPS)) as ChiSquare;
			rs = JSON.parse(image.rs_analysis()) as RsAnalysis;

			const rows = image.rows();
			const declared = image.declared_rows();
			if (rows < declared) {
				detectors.push(
					`Trawl read ${rows.toLocaleString()} of ${declared.toLocaleString()} image rows${pixels.damage ? ` (${pixels.damage})` : ''}`
				);
			} else if (pixels.damage) {
				detectors.push(`the image data is damaged (${pixels.damage})`);
			}
		} catch (error: unknown) {
			// Every file that is not an image comes through here, with no pixels to miss.
			if (['PNG image', 'BMP image', 'GIF image'].includes(survey.format ?? '')) {
				failed('the pixel tools', error);
			}
		}
	} else {
		detectors.push(`the image data could not be read: ${pixels.error}`);
	}

	if (wav && !isWavError(wav)) {
		try {
			audio = JSON.parse(wav_lsb_sweep(bytes, SWEEP_BYTES, flagTags)) as AudioSweep;
		} catch (error: unknown) {
			failed('the audio sweep', error);
		}
		// Skip spectrogram in recursive analysis to keep summaries compact
	}

	// The image is let go once its streams are out.
	let streams: Stream[];
	let codes: Lead[] = [];
	try {
		try {
			codes = await codeLeads(bytes, survey.format, image);
		} catch (error: unknown) {
			failed('the QR code and barcode reader', error);
		}
		const swept = { sweep, jpeg, paletteStego, audio };
		streams = await walk.streams(depth, origin, [
			...leadsOf(bytes, pixels.inflated, image, swept),
			...heldLeads(bytes, pdf, sqlite, pcap, flagTags),
			...hiddenLeads(bytes),
			...shiftedLeads(bytes, survey),
			...codes
		]);
	} finally {
		image?.free();
	}

	// A JPEG's signature turns up by chance in audio and the like, so one carved out that will
	// not decode may never have been a JPEG. An entry someone put in an archive was a file.
	if (jpeg && isJpegError(jpeg) && sourceKind === 'zip') {
		detectors.push(`JPEG coefficients could not be read: ${jpeg.error}`);
	}

	// Collect direct findings from this level
	const findings: DerivedFinding[] = [];

	// Credible raw flags from survey
	for (const hit of survey.flags) {
		if (hit.credible) {
			findings.push({
				text: hit.text,
				detector: 'byte scan',
				origin,
				reason: `flag at offset 0x${hit.offset.toString(16)}`
			});
		}
	}

	// Credible flags from structure (PNG text chunks, etc.)
	for (const hit of structure?.flags ?? []) {
		if (hit.credible) {
			findings.push({
				text: hit.text,
				detector: 'PNG text chunk',
				origin,
				reason: hit.region
			});
		}
	}

	// AES findings
	for (const solved of aes) {
		for (const flag of solved.flags) {
			findings.push({
				text: flag,
				detector: 'AES-CBC',
				origin,
				reason: `key ${solved.keyHex.slice(0, 8)}… iv ${solved.ivHex.slice(0, 8)}…`
			});
		}
	}

	// JPEG coefficient findings
	if (jpeg && !('error' in jpeg)) {
		for (const candidate of jpeg.candidates) {
			for (const flag of candidate.flags) {
				findings.push({
					text: flag,
					detector: 'JPEG coeffs',
					origin,
					reason: candidate.reason
				});
			}
		}
	}

	// Pixel LSB findings
	if (sweep) {
		for (const candidate of sweep.candidates) {
			for (const flag of candidate.flags) {
				findings.push({
					text: flag,
					detector: 'pixel LSB',
					origin,
					reason: `${candidate.channels} bit ${candidate.bit} ${candidate.msbFirst ? 'msb' : 'lsb'}`
				});
			}
		}
	}

	// Chi-square findings
	if (chi?.detected) {
		findings.push({
			text: `${(chi.embeddedFraction * 100).toFixed(1)}% embedded (chi²)`,
			detector: 'chi-square',
			origin,
			reason: `p=${chi.peakProbability.toFixed(4)}`
		});
	}

	// RS findings
	if (rs?.detected) {
		findings.push({
			text: `${(rs.rate * 100).toFixed(1)}% embedded (RS)`,
			detector: 'RS analysis',
			origin,
			reason: `rate ${rs.rate.toFixed(3)}`
		});
	}

	// Audio LSB findings
	if (audio) {
		for (const candidate of audio.candidates) {
			for (const flag of candidate.flags) {
				findings.push({
					text: flag,
					detector: 'audio LSB',
					origin,
					reason: `${candidate.channels} bit ${candidate.bit}`
				});
			}
		}
		for (const tone of audio.tones ?? []) {
			findings.push({
				text: `${tone.kind}: ${tone.decoded}`,
				detector: 'tone decode',
				origin,
				reason: `${Math.round(tone.confidence * 100)}% fit`
			});
		}
	}

	// Palette stego findings
	if (paletteStego) {
		for (const candidate of paletteStego.candidates) {
			for (const flag of candidate.flags) {
				findings.push({
					text: flag,
					detector: 'palette indices',
					origin,
					reason: candidate.reason
				});
			}
		}
	}

	for (const object of pdf?.objects ?? []) {
		for (const text of object.flags ?? []) {
			findings.push({ text, detector: 'PDF stream', origin, reason: `object ${object.number}` });
		}
	}

	for (const found of sqlite?.flags ?? []) {
		findings.push({
			text: found.text,
			detector: 'SQLite cell',
			origin,
			reason: `${found.deleted ? 'deleted row' : 'row'} in ${found.table}`
		});
	}

	for (const stream of pcap?.streams ?? []) {
		for (const text of stream.flags) {
			findings.push({
				text,
				detector: isUsbStream(stream)
					? 'USB transfers'
					: isUdpStream(stream)
						? 'UDP packets'
						: 'TCP stream',
				origin,
				reason: `${stream.src} to ${stream.dst}`
			});
		}
	}

	// Structural anomalies
	if (structure?.trailing) {
		findings.push({
			text: `${structure.trailing.length} bytes after IEND`,
			detector: 'PNG structure',
			origin,
			reason: `at 0x${structure.trailing.offset.toString(16)}`
		});
	}
	for (const chunk of structure?.chunks ?? []) {
		if (!chunk.crcOk) {
			findings.push({
				text: `CRC mismatch on ${chunk.kind}`,
				detector: 'PNG structure',
				origin,
				reason: `at 0x${chunk.offset.toString(16)}`
			});
		}
	}
	if (survey.jpegTrailing) {
		findings.push({
			text: `${survey.jpegTrailing.length} bytes after JPEG EOI`,
			detector: 'JPEG structure',
			origin,
			reason: `at 0x${survey.jpegTrailing.offset.toString(16)}`
		});
	}

	// Determine format string
	let format = survey.format ?? 'unidentified';
	if (structure) format = 'PNG';
	else if (wav && !isWavError(wav)) format = 'WAV';
	else if (jpeg && !('error' in jpeg)) format = 'JPEG';
	else if (zip) format = 'ZIP';

	// GIF frame analysis for nested GIFs (children get frame/difference findings)
	const gifFindings: DerivedFinding[] = [];
	let gif: GifAnalysis | null = null;
	if (survey.format === 'GIF image') {
		try {
			const json = gif_frame_analysis(bytes, flagTags, SWEEP_BYTES, CHI_STEPS);
			gif = normaliseGifAnalysis(JSON.parse(json));
			if (gif && !gif.error && gif.sources.length > 0) {
				for (const source of gif.sources) {
					const label =
						source.kind === 'frame'
							? `frame ${source.from}`
							: `frames ${source.from} to ${source.to} difference`;
					for (const candidate of source.lsb.candidates) {
						for (const flag of candidate.flags) {
							gifFindings.push({
								text: flag,
								detector: `GIF ${label} LSB`,
								origin,
								reason: `${candidate.channels} bit ${candidate.bit} ${candidate.msbFirst ? 'msb' : 'lsb'}`
							});
						}
					}
					if (source.chi?.detected) {
						gifFindings.push({
							text: `${(source.chi.embeddedFraction * 100).toFixed(1)}% embedded (chi²)`,
							detector: `GIF ${label} chi-square`,
							origin,
							reason: `embedded fraction ${source.chi.embeddedFraction.toFixed(3)}`
						});
					}
					if (source.rs?.detected) {
						gifFindings.push({
							text: `${(source.rs.rate * 100).toFixed(1)}% embedded (RS)`,
							detector: `GIF ${label} RS analysis`,
							origin,
							reason: `rate ${source.rs.rate.toFixed(3)}`
						});
					}
				}
			}
		} catch (error: unknown) {
			failed('the GIF frame reader', error);
		}
	}

	const said = new Set(own.map((finding) => finding.text));
	const damage = [
		opened,
		troubleIn({ survey, structure, wav, jpeg, zip, pdf, sqlite, pcap, gif }, detectors)
	]
		.filter((part) => part)
		.join('; ');
	const artifact = walk.charge({
		id: walk.id(),
		name,
		source: sourceKind,
		offset: sourceOffset,
		format,
		size: bytes.length,
		depth,
		status: 'analysed',
		says: item.says,
		findings: [],
		damage: damage ? cut(damage, DAMAGE_LENGTH) : undefined,
		children: []
	});
	artifact.findings = walk.keep([
		...own,
		...[...findings, ...gifFindings].filter((finding) => !said.has(finding.text))
	]);

	walk.follow(
		artifact,
		origin,
		bytes,
		{ survey, structure, zip, pdf, sqlite, streams },
		!item.mantis
	);

	return artifact;
}

function countDamaged(artifact: NestedArtifact): number {
	let count = artifact.damage || artifact.status === 'error' ? 1 : 0;
	for (const child of artifact.children) {
		count += countDamaged(child);
	}
	return count;
}

const NO_SURVEY = (size: number): Survey => ({
	size,
	format: null,
	flags: [],
	magic: [],
	exif: null,
	jpegSegments: [],
	jpegComments: [],
	jpegTrailing: null,
	strings: { total: 0, wide: 0, sample: [] },
	entropy: { window: 0, values: [] }
});

const FLAGS_CUT_SHORT =
	'This file holds more distinct flags than Trawl lists, so the list stops partway. Anything past that point is not shown.';

async function analyseRoot(
	id: number,
	name: string,
	bytes: Uint8Array,
	flagTags: string,
	known?: Known,
	sound?: Sound | null
): Promise<AnalysisResponse> {
	await ready;

	const crashed: string[] = [];
	const notes: string[] = [];

	/** One reader crashing on a hostile file should not cost the results of the rest. */
	function attempt<T>(reader: string, read: () => T, fallback: T): T {
		try {
			return read();
		} catch {
			crashed.push(reader);
			return fallback;
		}
	}

	// The last file's image is in the way of this one, and nothing can ask for it now.
	cached?.image?.free();
	cached = null;

	const budget = new InflateBudget();
	let unopenedStreams = 0;

	const survey = attempt(
		'byte scan',
		() => JSON.parse(file_survey(bytes, flagTags)) as Survey,
		NO_SURVEY(bytes.length)
	);
	survey.shifted = shiftedIn(bytes, survey);
	const walked = attempt(
		'PNG',
		() => JSON.parse(png_structure(bytes, flagTags)) as Structure,
		null
	);
	const structure = walked?.signature ? walked : null;
	const heldRows = attempt('BMP', () => bmp_held_rows(bytes), 0);
	let hiddenRows: { declared: number; held: number } | null = null;

	if (structure) {
		unopenedStreams += attempt(
			'PNG text',
			() => inflateTextChunks(bytes, structure, flagTags, budget),
			0
		);
	}

	const wav = attempt(
		'WAV',
		() => JSON.parse(wav_structure(bytes)) as WavStructure | WavError | null,
		null
	);
	const zip = attempt('ZIP', () => JSON.parse(zip_structure(bytes)) as ZipArchive | null, null);
	if (zip) {
		unopenedStreams += attempt(
			'ZIP entry',
			() => inflateZipEntries(bytes, zip, flagTags, budget),
			0
		);
	}

	const pdf = attempt('PDF', () => JSON.parse(pdf_structure(bytes)) as PdfStructure | null, null);
	if (pdf) {
		unopenedStreams += attempt(
			'PDF stream',
			() => inflatePdfStreams(bytes, pdf, flagTags, budget),
			0
		);
	}

	const binary = attempt(
		'binary',
		() => JSON.parse(binary_structure(bytes)) as BinaryStructure | null,
		null
	);
	const hive = attempt(
		'registry hive',
		() => JSON.parse(registry_hive(bytes)) as RegistryHive | null,
		null
	);
	const sqlite = attempt(
		'SQLite',
		() => JSON.parse(sqlite_database(bytes, flagTags)) as SqliteDatabase | null,
		null
	);
	if (sqlite) attempt('SQLite', () => flagSqliteCells(sqlite, flagTags), undefined);
	const pcap = attempt(
		'packet capture',
		() => JSON.parse(pcap_capture(bytes, flagTags)) as PcapCapture | null,
		null
	);
	if (pcap?.mice?.length) {
		const mice = pcap.mice.slice(0, MICE_DRAWN);
		pcap.drawings = attempt(
			'USB mouse',
			() => mice.map((device) => ({ device, picture: pcap_drawing(bytes, device) })),
			[]
		);
	}

	const aes = attempt(
		'AES',
		() => JSON.parse(aes_probe(withInflatedText(bytes, structure), flagTags)) as AesSolved[],
		[]
	);
	const jpeg = attempt(
		'JPEG',
		() =>
			JSON.parse(jpeg_stego(bytes, SWEEP_BYTES, CHI_STEPS_JPEG, flagTags)) as
				JpegStego | JpegError | null,
		null
	);

	let sweep: Sweep | null = null;
	let wall: PlaneWall | null = null;
	let chi: ChiSquare | null = null;
	let rs: RsAnalysis | null = null;
	let paletteStego: PaletteStego | null = null;
	let audio: AudioSweep | null = null;
	let spectrogram: Spectrogram | null = null;
	let audioError: string | null = null;

	const pixels = attempt(
		'pixel data',
		() => pixelInput(bytes, structure !== null, ROOT_PIXEL_LIMIT),
		{
			inflated: new Uint8Array(),
			damage: null,
			error: null
		}
	);
	let pixelError = pixels.error;

	// Held whatever happened above
	const compressed = SOUND_FORMATS.has(survey.format ?? '') ? sound : null;
	const decoded = compressed && 'wav' in compressed ? compressed : null;
	const samples = decoded ? new Uint8Array(decoded.wav) : bytes;
	const held = {
		id,
		bytes,
		inflated: pixels.inflated,
		image: null as DecodedPixels | null,
		sound: decoded && samples
	};
	cached = held;

	if (pixelError === null) {
		try {
			if (structure) {
				structure.palette = JSON.parse(png_palette(bytes, pixels.inflated)) as Structure['palette'];
			}

			paletteStego = JSON.parse(
				palette_stego(bytes, pixels.inflated, SWEEP_BYTES, flagTags)
			) as PaletteStego | null;

			const image = new DecodedPixels(bytes, pixels.inflated);
			held.image = image;

			sweep = JSON.parse(image.lsb_sweep(SWEEP_BYTES, flagTags)) as Sweep;
			wall = readWall(image.plane_wall(THUMB_WIDTH));
			chi = JSON.parse(image.chi_square(CHI_STEPS)) as ChiSquare;
			rs = JSON.parse(image.rs_analysis()) as RsAnalysis;

			const rows = image.rows();
			const declared = image.declared_rows();
			if (heldRows > declared) hiddenRows = { declared, held: heldRows };
			if (rows < declared) {
				notes.push(
					`The image data stops short${pixels.damage ? ` (${pixels.damage})` : ''}. Trawl read ${rows.toLocaleString()} of ${declared.toLocaleString()} rows, as a browser would, and ran the pixel tools on those.`
				);
			} else if (pixels.damage) {
				notes.push(
					`The image data is damaged (${pixels.damage}). Every row could still be read, so the pixel tools ran on all of them.`
				);
			}
		} catch (error: unknown) {
			pixelError = error instanceof Error ? error.message : String(error);
		}
	}

	if (compressed && 'error' in compressed) audioError = compressed.error;
	if (decoded?.cutAt) {
		const { cutAt } = decoded;
		const reach = cutAt < 120 ? `${cutAt.toFixed(1)} seconds` : `${Math.floor(cutAt / 60)} minutes`;
		notes.push(
			`Only the first ${reach} of this sound could be decoded, so the sound tools stop there.`
		);
	}
	if (decoded || (wav && !isWavError(wav))) {
		try {
			audio = JSON.parse(wav_lsb_sweep(samples, SWEEP_BYTES, flagTags)) as AudioSweep;
			// What a lossy decode leaves in the low bits is rounding, whatever it looks like.
			if (decoded && !decoded.exact) audio = { ...audio, combinations: 0, candidates: [] };
		} catch (error: unknown) {
			audioError = error instanceof Error ? error.message : String(error);
		}

		try {
			spectrogram = readSpectrogram(wav_spectrogram(samples, FFT_WINDOW, SPECTROGRAM_WIDTH));
		} catch (error: unknown) {
			audioError ??= error instanceof Error ? error.message : String(error);
		}
	}

	// GIF frame analysis for root file
	let gif: GifAnalysis | null = null;
	if (survey.format === 'GIF image') {
		try {
			const json = gif_frame_analysis(bytes, flagTags, SWEEP_BYTES, CHI_STEPS);
			gif = normaliseGifAnalysis(JSON.parse(json));
		} catch {
			crashed.push('GIF frame');
		}
	}

	// The walk comes last and is held apart: what it opens can be built to take as long as
	// it is given, and a failure part way through costs what it had not reached yet.
	let codes: Lead[] = [];
	try {
		// Before the walk, whose clock is for the files it follows.
		codes = await codeLeads(bytes, survey.format, held.image);
	} catch {
		crashed.push('QR code and barcode');
	}
	const walk = new Walk(flagTags);
	if (sqlite?.filesCapped) walk.capped = true;
	// No child can be longer than the budget, so a root past it could match nothing.
	if (bytes.length <= RECURSION_AGGREGATE_LIMIT) await walk.seen.add(bytes, name);
	const top: NestedArtifact = {
		id: 'root',
		name,
		source: 'zip',
		offset: 0,
		format: survey.format,
		size: bytes.length,
		depth: 0,
		status: 'analysed',
		findings: [],
		children: []
	};
	try {
		// The root's image stays held for the page, so its streams can come out here.
		const swept = { sweep, jpeg, paletteStego, audio };
		const streams = await walk.streams(0, '', [
			...leadsOf(bytes, pixels.inflated, held.image, swept, samples),
			...heldLeads(bytes, pdf, sqlite, pcap, flagTags),
			...hiddenLeads(bytes),
			...shiftedLeads(bytes, survey),
			...codes
		]);
		walk.follow(top, '', bytes, { survey, structure, zip, pdf, sqlite, streams }, true);
		await walk.run(known);
	} catch {
		crashed.push('nested file');
	}

	const unopened = unopenedStreams + walk.unopened;
	if (unopened > 0) {
		notes.push(
			`This file asks for more decompression than Trawl will do, so ${unopened.toLocaleString()} compressed ${unopened === 1 ? 'stream was' : 'streams were'} not opened. A flag inside one would not show here.`
		);
	}
	const damaged = countDamaged(top);
	if (damaged > 0) {
		notes.push(
			`${damaged.toLocaleString()} nested ${damaged === 1 ? 'file' : 'files'} could not be read in full: a stream was damaged, a limit was reached or a detector failed. A flag in what went unread would not show here. The writeup lists which, and why.`
		);
	}
	if (sqlite?.flagsTruncated) {
		notes.push(
			'Trawl could not read every long database cell to its end, so a flag in what it did not reach would not show here.'
		);
	}
	if (tablesUnread(sqlite) > 0) {
		notes.push(
			`Trawl read the first ${sqlite?.tables.length.toLocaleString()} of ${sqlite?.tableCount.toLocaleString()} database tables. A flag in the others would not show here.`
		);
	}
	const pdfUnread = pdfShortfall(pdf);
	if (pdfUnread) notes.push(`${pdfUnread}. A flag in what went unread would not show here.`);
	if (jpeg && !isJpegError(jpeg) && jpeg.truncated) {
		notes.push(
			'A scan in this JPEG ran out of data, so its last blocks read as zero and the coefficient tools cannot see them.'
		);
	}
	if (pcap?.truncated) {
		notes.push(
			'Some packets in this capture were saved with fewer bytes than they carried, so the rest of them is not in the file.'
		);
	}
	if (zip?.capped) {
		notes.push(
			`Trawl stopped reading local headers at ${zip.entries.length.toLocaleString()}. Entries the directory lists were still opened, and any others past that point were not found.`
		);
	}
	if (walk.pool.overflowed) {
		notes.push(
			`This file holds more possible passwords than the ${(2 * KEYS_KEPT).toLocaleString()} Trawl tries, so some were not tried.`
		);
	}
	if (walk.tooLong > 0) {
		notes.push(
			`Mantis reads strings up to 256 KiB, and ${walk.tooLong.toLocaleString()} in this file ${walk.tooLong === 1 ? 'runs' : 'run'} longer, so Trawl did not try to decode ${walk.tooLong === 1 ? 'it' : 'them'}.`
		);
	}
	if (walk.probesCapped > 0) {
		notes.push(
			`This file holds more strings than Trawl tries to decode, so ${walk.probesCapped.toLocaleString()} ${walk.probesCapped === 1 ? 'was' : 'were'} not tried.`
		);
	}
	if (walk.clockRanOut) {
		notes.push(
			'The time budget for nested files ran out, so the ones marked skipped were not analysed and any strings still waiting were not decoded.'
		);
	} else if (walk.capped) {
		notes.push(
			walk.depthReached
				? `Trawl opens files inside files down to ${RECURSION_MAX_DEPTH} levels, and this goes further. Analyse an entry on its own to carry on from there.`
				: 'This file holds more nested files than Trawl analyses, so the ones marked skipped were not. Analyse an entry on its own to read it in full.'
		);
	}
	if (
		survey.flagsTruncated ||
		structure?.flagsTruncated ||
		pcap?.flagsTruncated ||
		budget.flagsTruncated ||
		walk.inflate.flagsTruncated ||
		walk.findingsDropped
	) {
		notes.push(FLAGS_CUT_SHORT);
	}
	if (survey.magicOmitted) {
		notes.push(
			`${survey.magicOmitted.toLocaleString()} more file signatures were left out, past the first 4,096 of their kind.`
		);
	}
	if (pcap?.packetsCapped) {
		notes.push(
			`Trawl read the first ${pcap.packetCount.toLocaleString()} packets of this capture and stopped. Anything sent after that was not reassembled.`
		);
	}
	if (pcap?.overlaysCapped) {
		notes.push(
			'This capture has more disagreeing TCP segments than Trawl tries one by one. A flag that only reads correctly in a segment it skipped would not show here.'
		);
	}
	if (binary?.symbolsCapped) {
		notes.push(
			'Trawl stopped reading the symbol tables at its budget, so the counts and the stack guard check cover what it reached.'
		);
	}
	if (gif?.stopped) {
		notes.push(`GIF frames stop short: ${gif.stopped}. The frames before that were analysed.`);
	}

	return {
		id,
		status: 'ok',
		crashed,
		notes,
		name,
		size: bytes.length,
		survey,
		structure,
		hiddenRows,
		wav,
		jpeg,
		paletteStego,
		zip,
		pdf,
		binary,
		hive,
		sqlite,
		pcap,
		aes,
		sweep,
		wall,
		chi,
		rs,
		audio,
		spectrogram,
		pixelError,
		audioError,
		nested: {
			roots: top.children,
			analysed: walk.analysed,
			skipped: walk.skipped,
			expandedBytes: walk.expandedBytes,
			capped: walk.capped,
			unlisted: walk.unlisted,
			probes: walk.probes,
			probesSkipped: walk.probesSkipped,
			probesCapped: walk.probesCapped,
			findingsOmitted: walk.findingsOmitted
		},
		gif,
		shared: {
			keys: walk.pool.keys
				.filter((key) => !key.foreign)
				.map((key) => (key.lent ? { ...key, sure: false } : key)),
			ivs: walk.pool.ivs,
			opened: [...walk.opened],
			wantsKeys: walk.wantsKeys
		}
	};
}

/** Decodes a file's pixels again, for the page to ask about once another file has replaced it. */
async function hold(
	id: number,
	bytes: Uint8Array,
	sound?: Sound | null
): Promise<AnalysisResponse> {
	await ready;
	cached?.image?.free();
	const samples = sound && 'wav' in sound ? new Uint8Array(sound.wav) : null;
	cached = { id, bytes, inflated: new Uint8Array(), image: null, sound: samples };
	const png = (JSON.parse(png_structure(bytes, '')) as Structure | null)?.signature === true;
	cached.inflated = pixelInput(bytes, png, ROOT_PIXEL_LIMIT).inflated;
	cached.image = new DecodedPixels(bytes, cached.inflated);
	return { id, status: 'held' };
}

/** Decodes one image of a pair, or nothing when it is damaged past reading or too large. */
function decodeForPair(bytes: Uint8Array): DecodedPixels | null {
	const png = identify_format(bytes) === 'PNG image';
	try {
		if (png) {
			const [width, height] = png_dimensions(bytes);
			if (width * height > PAIR_PIXELS) return null;
		}
		// Eight bytes is the most a pixel takes, and each row has one more.
		const { inflated } = pixelInput(bytes, png, PAIR_PIXELS * 8);
		const image = new DecodedPixels(bytes, inflated);
		if (image.rows() > 0) return image;
		image.free();
		return null;
	} catch (error: unknown) {
		if (error instanceof WebAssembly.RuntimeError) throw error;
		return null;
	}
}

async function combine(
	id: number,
	[a, b]: Uint8Array[],
	image: boolean,
	flagTags: string,
	seen: string
): Promise<AnalysisResponse> {
	await ready;
	cached?.image?.free();
	cached = null;

	if (a.length === b.length && a.every((byte, at) => byte === b[at])) {
		return { id, status: 'made', made: 'same' };
	}

	let found: Combined | undefined;
	if (image) {
		const first = decodeForPair(a);
		const second = first && decodeForPair(b);
		if (first && second) found = combine_images(first, second, flagTags, seen);
		first?.free();
		second?.free();
		if (!first || !second) return { id, status: 'made', made: 'failed' };
	} else found = combine_files(a, b, flagTags, seen);
	if (!found) return { id, status: 'made', made: null };

	const made = { how: found.how() as Made['how'], flag: found.flag(), bytes: found.bytes() };
	found.free();
	return { id, status: 'made', made };
}

async function requestPlane(id: number, channel: number, bit: number): Promise<AnalysisResponse> {
	await ready;
	if (!cached?.image) throw new Error('No decoded image is loaded.');

	return {
		id,
		status: 'plane',
		channel,
		bit,
		pixels: cached.image.plane(channel, bit)
	};
}

async function extract(
	id: number,
	channels: string,
	bit: number,
	msbFirst: boolean,
	columnMajor: boolean
): Promise<AnalysisResponse> {
	await ready;
	if (!cached?.image) throw new Error('No decoded image is loaded.');

	return {
		id,
		status: 'extract',
		label: `${channels} · bit ${bit} · ${msbFirst ? 'msb' : 'lsb'} first${columnMajor ? ' · by column' : ''}`,
		bytes: cached.image.lsb_extract(channels, bit, msbFirst, columnMajor, EXTRACT_LIMIT)
	};
}

/** The held file with the size in its header put right, handed back to be analysed like any other. */
async function patchIhdr(
	id: number,
	name: string,
	width: number,
	height: number
): Promise<AnalysisResponse> {
	await ready;
	if (!cached) throw new Error('No file is loaded.');
	const patched = bmp_held_rows(cached.bytes)
		? bmp_patch_height(cached.bytes, height)
		: png_patch_ihdr(cached.bytes, width, height);
	return { id, status: 'patched', name, bytes: patched };
}

/** Mantis. The only request that carries no file: a string is the whole subject. */
/** Reads each hive in turn, for the time given, and joins those that read. */
function joinHives(
	id: number,
	files: { name: string; bytes: ArrayBuffer }[],
	time: number
): AnalysisResponse {
	const started = performance.now();
	const read: { name: string; report: RegistryHive; at: number }[] = [];
	let unread = 0;
	let late = 0;
	for (const [at, { name, bytes }] of files.entries()) {
		if (performance.now() - started >= time) {
			late += 1;
			continue;
		}
		let report: RegistryHive | null = null;
		try {
			report = JSON.parse(registry_hive(new Uint8Array(bytes)));
		} catch {
			// Counted below, with a hive that is not one.
		}
		if (report) read.push({ name, report, at });
		else unread += 1;
	}
	const timeline = usbTimeline(read);
	return {
		id,
		status: 'hives',
		timeline: timeline && { ...timeline, used: timeline.used.map((at) => read[at].at) },
		unread,
		late,
		volumes: read.reduce((sum, { report }) => sum + report.volumesLeft, 0),
		spent: performance.now() - started
	};
}

function decryptTls(capture: Uint8Array, log: Uint8Array): TlsDecrypted {
	const found = tls_open(capture, log);
	try {
		return {
			keyed: found.keyed(),
			opened: found.opened(),
			partial: found.partial(),
			unread: found.unread(),
			capped: found.capped(),
			bytes: found.capture()
		};
	} finally {
		found.free();
	}
}

async function peelText(id: number, text: string, flagTags: string): Promise<AnalysisResponse> {
	await ready;

	// The spaces around a paste say nothing to Mantis, and can be the message itself.
	const input = text.trim();
	const encoder = new TextEncoder();
	const peel = await peelWithCompression(encoder.encode(input), flagTags);
	const hidden: Rotation[] = [];
	for (const { method, bytes } of hiddenIn(encoder.encode(text))) {
		hidden.push(await readHidden(method, bytes, flagTags));
	}

	return {
		id,
		status: 'peel',
		input,
		peel,
		rsa: looksLikeRsa(input) ? attack(input, flagTags.split(',')) : null,
		hidden
	};
}

async function readHidden(how: string, bytes: Uint8Array, flagTags: string): Promise<Rotation> {
	const flagIn = (raw: Uint8Array) => scanFlags(raw, flagTags).flags[0]?.text ?? null;
	const read = (raw: Uint8Array) => new TextDecoder().decode(raw);
	const format = identify_format(bytes);
	if (format) {
		const text = `${format}, ${bytes.length.toLocaleString()} bytes. Save the text you pasted as a file and drop it here to open this.`;
		return { how, text, score: 0, found: null, then: null };
	}
	const under = await unwrapText(bytes, flagTags);
	return {
		how,
		text: read(bytes),
		score: 0,
		found: flagIn(bytes) ?? flagIn(under.bytes),
		then:
			under.steps.length > 0
				? {
						through: under.steps.map((step) => step.encoding),
						result: read(under.bytes),
						score: 0
					}
				: null
	};
}

async function extractPalette(id: number, msbFirst: boolean): Promise<AnalysisResponse> {
	await ready;
	if (!cached) throw new Error('No file is loaded.');

	return {
		id,
		status: 'extract',
		label: `palette indices · ${msbFirst ? 'msb' : 'lsb'} first`,
		bytes: palette_extract(cached.bytes, cached.inflated, msbFirst, EXTRACT_LIMIT)
	};
}

async function extractJpeg(
	id: number,
	includeDc: boolean,
	msbFirst: boolean
): Promise<AnalysisResponse> {
	await ready;
	if (!cached) throw new Error('No file is loaded.');

	return {
		id,
		status: 'extract',
		label: `coefficients${includeDc ? ' with DC' : ''} · ${msbFirst ? 'msb' : 'lsb'} first`,
		bytes: jpeg_stego_extract(cached.bytes, includeDc, msbFirst, EXTRACT_LIMIT)
	};
}

async function extractAudio(
	id: number,
	label: string,
	channelIndex: number | null,
	bit: number,
	msbFirst: boolean
): Promise<AnalysisResponse> {
	await ready;
	if (!cached) throw new Error('No file is loaded.');

	return {
		id,
		status: 'extract',
		label: `${label} · bit ${bit} · ${msbFirst ? 'msb' : 'lsb'} first`,
		// Rust takes a negative index to mean every channel interleaved, since
		// wasm-bindgen has no Option<usize> across the boundary.
		bytes: wav_lsb_extract(
			cached.sound ?? cached.bytes,
			channelIndex ?? -1,
			bit,
			msbFirst,
			EXTRACT_LIMIT
		)
	};
}

async function applyKey(
	id: number,
	text: string,
	key: string,
	flagTags: string
): Promise<AnalysisResponse> {
	await ready;

	return {
		id,
		status: 'keyed',
		key,
		attempts: JSON.parse(
			mantis_with_key_for_tags(new TextEncoder().encode(text), key, flagTags)
		) as KeyAttempt[]
	};
}

/** Packed Mantis pass: returns u32 LE JSON length + JSON + exact result bytes. */
async function mantisPackedPass(
	bytes: Uint8Array,
	flagTags: string,
	remainingDepth: number
): Promise<{ json: PeelResult; tail: Uint8Array }> {
	await ready;
	const packed = mantis_packed_pass(bytes, flagTags, remainingDepth);
	const view = new DataView(packed.buffer, packed.byteOffset, packed.byteLength);
	const jsonLen = view.getUint32(0, true);
	const jsonBytes = packed.subarray(4, 4 + jsonLen);
	const tail = packed.subarray(4 + jsonLen);
	const json = JSON.parse(new TextDecoder().decode(jsonBytes)) as PeelResult;
	return { json, tail };
}

/** Bounded gzip decompression of a paste, which rejects >1 MiB or an invalid header. */
async function inflateGzip(bytes: Uint8Array): Promise<Uint8Array> {
	if (!isGzip(bytes)) throw new Error('not a gzip stream');
	return boundedInflate('gzip', bytes);
}

/** Bounded zlib decompression of a paste, which validates CMF/FLG (mod-31, no preset dict). */
function inflateZlib(bytes: Uint8Array): Promise<Uint8Array> {
	assertZlibHeader(bytes);
	return boundedInflate('deflate', bytes);
}

/**
 * Alternating loop: Rust text peel -> platform decompress (gzip/zlib) -> repeat.
 * Shares the six-layer budget between text codecs and compression.
 * Returns the final peel with all steps preserved.
 */
function compressionFailure(
	encoding: 'gzip' | 'zlib',
	bytes: Uint8Array,
	error: unknown
): PeelStep {
	return {
		encoding,
		reason: `decompression failed: ${error instanceof Error ? error.message : String(error)}`,
		output: new TextDecoder('latin1').decode(bytes.subarray(0, 256)),
		compressed: true
	};
}

async function peelWithCompression(
	initialBytes: Uint8Array,
	flagTags: string
): Promise<PeelResult> {
	const { steps, bytes } = await unwrapText(initialBytes, flagTags);
	const final = JSON.parse(peel_encodings_for_tags(bytes, flagTags)) as PeelResult;
	return {
		...final,
		depth: steps.length,
		steps,
		result: new TextDecoder('utf-8', { fatal: false }).decode(bytes)
	};
}

/** Every layer of encoding and compression, and the bytes left once they are off. */
async function unwrapText(
	initialBytes: Uint8Array,
	flagTags: string
): Promise<{ steps: PeelStep[]; bytes: Uint8Array }> {
	const MAX_LAYERS = 6;
	const seen = new SeenBytes<true>();

	let currentBytes = initialBytes;
	let remainingDepth = MAX_LAYERS;
	const allSteps: PeelStep[] = [];

	while (remainingDepth > 0) {
		// A layer that decodes to itself is a cycle, so stop and return what we have.
		if (await seen.find(currentBytes)) break;
		await seen.add(currentBytes, true);

		// Run packed Rust text peel with remaining depth
		const { json, tail } = await mantisPackedPass(currentBytes, flagTags, remainingDepth);

		// Each packed pass starts from this layer, so every returned step is new.
		allSteps.push(...json.steps);
		remainingDepth -= json.steps.length;
		currentBytes = tail.slice();

		if (remainingDepth <= 0) break;

		// Check if the exact tail looks like gzip or zlib.
		const encoding = compressionOf(currentBytes);
		let decompressed: Uint8Array | null = null;
		let compressionEncoding = '';

		if (encoding === 'gzip') {
			try {
				decompressed = await inflateGzip(currentBytes);
				compressionEncoding = 'gzip';
			} catch (error: unknown) {
				allSteps.push(compressionFailure('gzip', currentBytes, error));
				break;
			}
		} else if (encoding === 'zlib') {
			try {
				decompressed = await inflateZlib(currentBytes);
				compressionEncoding = 'zlib';
			} catch (error: unknown) {
				allSteps.push(compressionFailure('zlib', currentBytes, error));
				break;
			}
		}

		if (!decompressed) {
			// No compression detected — we're done
			break;
		}

		const { flags } = scanFlags(decompressed, flagTags);
		allSteps.push({
			encoding: compressionEncoding,
			reason:
				flags.length > 0
					? `flag shape, ${flags[0].text}`
					: `platform ${compressionEncoding} decompression`,
			output: new TextDecoder('latin1', { fatal: false }).decode(decompressed.subarray(0, 256)),
			compressed: true
		});

		remainingDepth -= 1;
		currentBytes = decompressed;

		if (remainingDepth <= 0) break;
	}

	return { steps: allSteps, bytes: currentBytes };
}

/** Requests answered from the file the worker holds rather than from what they carry. */
const READS_CACHE = new Set<AnalysisRequest['kind']>([
	'plane',
	'extract',
	'extractPalette',
	'extractJpeg',
	'extractAudio',
	'patchIhdr'
]);

function handle(request: AnalysisRequest): Promise<AnalysisResponse> {
	if (READS_CACHE.has(request.kind) && cached?.id !== request.id) {
		return Promise.resolve({ id: request.id, status: 'stale' });
	}

	switch (request.kind) {
		case 'analyse':
			return analyseRoot(
				request.id,
				request.name,
				new Uint8Array(request.bytes),
				request.flagTags,
				request.known,
				request.sound
			);
		case 'hold':
			// What can't be decoded has no pixels to ask for, and the rest of the file is still held.
			return hold(request.id, new Uint8Array(request.bytes), request.sound).catch(() => ({
				id: request.id,
				status: 'held'
			}));
		case 'identify':
			return ready.then(() => ({
				id: request.id,
				status: 'identified',
				formats: request.heads.map((head) => identify_format(head) ?? null)
			}));
		case 'combine':
			return combine(
				request.id,
				[new Uint8Array(request.a), new Uint8Array(request.b)],
				request.image,
				request.flagTags,
				request.seen
			);
		case 'rsa':
			return ready.then(() => ({
				id: request.id,
				status: 'rsa',
				...solveSet(
					request.files.map(({ name, bytes }) => ({ name, bytes: new Uint8Array(bytes) })),
					(bytes) =>
						printableRatio(bytes) >= 0.85 ||
						identify_format(bytes) !== undefined ||
						scanFlags(bytes, request.flagTags).flags.length > 0,
					request.time,
					request.flagTags.split(',')
				)
			}));
		case 'hives':
			return ready.then(() => joinHives(request.id, request.files, request.time));
		case 'tls':
			return ready.then(() => ({
				id: request.id,
				status: 'tls',
				...decryptTls(new Uint8Array(request.capture), new Uint8Array(request.log))
			}));
		case 'peel':
			return peelText(request.id, request.text, request.flagTags);
		case 'withKey':
			return applyKey(request.id, request.text, request.key, request.flagTags);
		case 'plane':
			return requestPlane(request.id, request.channel, request.bit);
		case 'extract':
			return extract(
				request.id,
				request.channels,
				request.bit,
				request.msbFirst,
				request.columnMajor
			);
		case 'extractPalette':
			return extractPalette(request.id, request.msbFirst);
		case 'extractJpeg':
			return extractJpeg(request.id, request.includeDc, request.msbFirst);
		case 'extractAudio':
			return extractAudio(
				request.id,
				request.label,
				request.channelIndex,
				request.bit,
				request.msbFirst
			);
		case 'patchIhdr':
			return patchIhdr(request.id, request.name, request.width, request.height);
	}
}

/** The request running now. The walk awaits, and the next request waits for it rather than
 *  running in its middle, so each finds the cache the one before it left. */
let queue = Promise.resolve();

self.addEventListener('message', (event: MessageEvent<AnalysisRequest>) => {
	const request = event.data;

	queue = queue
		.then(() => handle(request))
		.then((response) => self.postMessage(response))
		.catch((error: unknown) => {
			const detail =
				error instanceof WebAssembly.RuntimeError
					? `The analysis core crashed on this file (${error.message}). That is a bug in Trawl.`
					: error instanceof Error
						? error.message
						: String(error);
			self.postMessage({
				id: request.id,
				status: 'error',
				name: request.kind === 'analyse' ? request.name : '',
				size: 0,
				detail
			} satisfies AnalysisResponse);
		});
});
