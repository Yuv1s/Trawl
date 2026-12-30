import type { Report } from '$lib/analysis/rsa';
import type { RsaSolved } from '$lib/analysis/rsa-set';
import type { Timeline } from '$lib/analysis/usb-timeline';
import type { Known } from './keys';

export type Chunk = {
	kind: string;
	offset: number;
	length: number;
	dataOffset: number;
	crcOk: boolean;
	ancillary: boolean;
};

export type TextChunk = {
	kind: string;
	keyword: string;
	text: string;
	compressed: boolean;
	/** Where the zlib stream sits, so the worker can inflate it. */
	payloadOffset: number;
	payloadLength: number;
	/** What went wrong inflating this, or why it was not opened. `text` holds whatever
	 *  came out before it did. */
	error?: string;
};

export type Palette = {
	entries: number;
	unused: number;
	capacityBits: number;
	duplicates: { colour: string; count: number }[];
};

export type Header =
	| { width: number; height: number; bitDepth: number; colorType: number; interlace: number }
	| { error: string };

export type Found = {
	offset: number;
	text: string;
};

export type MagicHit = {
	offset: number;
	label: string;
	/** How many bytes to carve out. */
	length: number;
	/** True when a real end marker was found; false means the length is a guess. */
	bounded: boolean;
	embedded: boolean;
};

export type ExifEntry = {
	ifd: string;
	tag: number;
	name: string;
	value: string;
	/** True when the value is text a person could have written. */
	textual: boolean;
};

export type JpegSegment = {
	name: string;
	marker: number;
	offset: number;
	length: number;
};

/** What can be read from any file, whatever its format. */
export type Survey = {
	size: number;
	format: string | null;
	flags: FlagHit[];
	/** True when more flags turned up than the scan lists. */
	flagsTruncated?: boolean;
	magic: MagicHit[];
	/** Signatures left out because their kind's allowance ran out. */
	magicOmitted?: number;
	/** Set when nothing names the file until all its bits are moved back, 1 to 7 places. */
	shifted?: { bits: number; label: string };
	/** Null when the file carries no metadata block at all. */
	exif: ExifEntry[] | null;
	jpegSegments: JpegSegment[];
	jpegComments: Found[];
	jpegTrailing: { offset: number; length: number } | null;
	strings: { total: number; wide: number; sample: Found[] };
	entropy: { window: number; values: number[] };
};

export type FlagHit = Found & {
	region: string;
	credible: boolean;
};

export type SweepCandidate = {
	channels: string;
	bit: number;
	msbFirst: boolean;
	/** Read a column at a time rather than a row at a time. */
	columnMajor?: boolean;
	reason: string;
	preview: string;
	/** Length of the readable run, which exceeds the preview when it clipped. */
	readable: number;
	bytesRead: number;
	flags: string[];
};

export type Sweep = {
	pixels: number;
	combinations: number;
	candidates: SweepCandidate[];
};

export type IhdrRepair = {
	declaredWidth: number;
	declaredHeight: number;
	recoveredWidth: number;
	recoveredHeight: number;
	targetCrc: string;
	field: 'width' | 'height';
};

export type Structure = {
	signature: boolean;
	size: number;
	header: Header;
	ihdrRepair?: IhdrRepair | null;
	chunks: Chunk[];
	/** True counts, which `chunks` and `text` are capped copies of. */
	chunkCount?: number;
	text: TextChunk[];
	textCount?: number;
	flags: FlagHit[];
	/** True when more flags turned up than the scan lists. */
	flagsTruncated?: boolean;
	trailing: { offset: number; length: number } | null;
	/** Filled in by the worker for indexed images. */
	palette?: Palette | null;
};

export type JpegCandidate = {
	/** The original JSteg embeds in DC too; most later variants skip it. */
	includeDc: boolean;
	msbFirst: boolean;
	reason: string;
	preview: string;
	readable: number;
	bytesRead: number;
	flags: string[];
};

/** What the JPEG coefficient tools found. Null for anything that is not a JPEG. */
export type JpegStego = {
	width: number;
	height: number;
	components: number;
	blocks: number;
	/** One for baseline, several for progressive. */
	scans: number;
	progressive: boolean;
	/** True when a scan ran out of data, so the tail blocks read as zero. */
	truncated: boolean;
	combinations: number;
	chi: ChiSquare;
	/** Counts of each small coefficient value, AC only. */
	histogram: { value: number; count: number }[];
	candidates: JpegCandidate[];
};

/** Returned instead when the file is a JPEG this decoder will not read. */
export type JpegError = { error: string };

export function isJpegError(jpeg: JpegStego | JpegError): jpeg is JpegError {
	return 'error' in jpeg;
}

/**
 * One file inside a ZIP, as both places that describe it see it.
 *
 * A ZIP says what it holds twice: a local header before each file, and a
 * central directory at the end listing them all. Readers use the directory, so
 * the two disagreeing is how an archive hides something.
 */
export type ZipEntry = {
	name: string;
	method: string;
	/** What the local header called the method, when the directory calls it otherwise. */
	localMethod?: string | null;
	/** The directory's numbers when it lists this entry, which is what every reader goes by. */
	compressed: number;
	uncompressed: number;
	offset: number;
	/** Where the compressed data begins. Null for a phantom the directory points at with no header. */
	dataOffset: number | null;
	/** How many bytes from `dataOffset` to read: the longest either description makes possible. */
	readLength?: number;
	crc: string;
	/** The archive's own password flag. */
	encrypted: boolean;
	/** What it takes to try a password, when Trawl can: `strength` is 0 for ZipCrypto and 1 to 3
	 *  for WinZip AES, and `method` is the compression underneath. */
	lock?: { strength: number; check: number; method: string } | null;
	/** The password that opened it and where that was, filled in by the worker. */
	openedWith?: { key: string; origin: string };
	/** Only a local header names this; the directory does not, so `unzip -l` will not show it. */
	undeclared: boolean;
	comment: string;
	/** What the local header and the directory disagree about, if anything. */
	disagreement: string | null;
	/** Filled in by the worker: the decompressed content, as text, when it reads as text. */
	text?: string;
	/** Filled in by the worker: flag shapes found in the decompressed content. */
	flags?: string[];
	/** Filled in by the worker when the entry is small enough for in-memory re-analysis. */
	bytes?: Uint8Array;
	/** What went wrong decompressing this entry. `text`, `flags` and `bytes` hold whatever
	 *  came out before it did. */
	readError?: string;
	/** Why the worker did not open this entry at all. */
	notOpened?: string;
};

/** One AES-CBC decryption that read as text, and where its key and IV came from. */
export type AesSolved = {
	keyHex: string;
	ivHex: string;
	/** Key length in bits: 128, 192 or 256. */
	bits: number;
	text: string;
	flags: string[];
};

export type ZipArchive = {
	entries: ZipEntry[];
	comment: string;
	/** Bytes before the first header. A polyglot puts a whole image there. */
	prefix: number;
	/** Bytes after the end-of-directory record, which a zip tool would not write. */
	trailing: number;
	/** How many files the directory claims, against how many it lists. */
	declared: number;
	/** True when the walk stopped at its limit with more of the file to go. */
	capped?: boolean;
};

/** A stream's raw bytes inside a PDF object, wherever compression leaves them. */
export type PdfStream = {
	offset: number;
	length: number;
	/** The filter chain named in `/Filter`, joined with " then ". Empty when
	 *  the stream carries its bytes uncompressed. */
	filter: string;
	/** Filled in once the worker has undone the filter chain, and cut to a preview. */
	text?: string;
	/** Bytes the chain gave, of which `text` is the start. */
	decoded?: number;
	/** What went wrong undoing the chain, or why the stream was not opened. `text` holds
	 *  whatever came out before it did. */
	error?: string;
	/** The format the undone bytes open with, when they are a file of their own. */
	file?: string;
};

/** One `N G obj ... endobj` block. */
export type PdfObject = {
	number: number;
	generation: number;
	offset: number;
	type: string | null;
	subtype: string | null;
	/** True when the document's own cross-reference table no longer lists
	 *  this object's offset: bytes left over from an earlier revision that a
	 *  reader following the table would never see. */
	orphaned: boolean;
	stream: PdfStream | null;
	/** Flags found after inflating a compressed stream. Set by the worker,
	 *  never by Rust: a flag hiding in a FlateDecode stream is invisible to
	 *  any byte-level scan that ran before the stream was inflated. */
	flags?: string[];
};

export type PdfStructure = {
	/** The version named in the file's own `%PDF-` header. */
	version: string;
	/** The true object count, which `objects` is a capped copy of. */
	objectCount?: number;
	/** Streams past what `objects` lists, so never opened. */
	streamsUnlisted?: number;
	/** True when the reader stopped at its limit on objects, with the file perhaps holding more. */
	objectsCapped?: boolean;
	/** True when the classic cross-reference table could not be read, so no object was
	 *  checked against it. */
	xrefUnread?: boolean;
	/** Bytes after the last `%%EOF`, appended by something other than
	 *  whatever wrote the document. */
	trailing: number;
	encrypted: boolean;
	/** True when the cross-reference table is a stream rather than the
	 *  classic plain-text form, which this reads without decoding: it is
	 *  itself compressed, so every object's `orphaned` flag stays false
	 *  rather than guessing. */
	usesXrefStream: boolean;
	/** How many `%%EOF` markers the file holds. More than one means the
	 *  document has been incrementally updated at least once. */
	revisions: number;
	/** `/Info` dictionary fields this reads: Title, Author, Subject,
	 *  Producer, Creator, CreationDate, ModDate. */
	info: { key: string; value: string }[];
	/** Object numbers whose `/Subtype` names them as a file attachment. */
	embeddedFiles: number[];
	objects: PdfObject[];
};

/** One USB device a hive remembers. */
export type RegistryDevice = {
	/** Which key this came out of: USBSTOR, USB, or MountPoints2. The three
	 *  carry different evidence. */
	source: string;
	vendor: string;
	product: string;
	revision: string;
	/** The instance identifier, which is the device's own serial when it had
	 *  one to give. */
	serial: string;
	friendlyName: string;
	/** When the device's own key was last written. Not a connection log: it
	 *  is when Windows last touched this key, which for a USBSTOR key is
	 *  normally a connection and occasionally something else. */
	lastWritten: string;
	/** True when Windows generated the identifier because the device reported
	 *  no serial of its own, which means it belongs to the port rather than
	 *  to the stick and does not follow it between machines. */
	generatedSerial: boolean;
};

/** What reading a set's hives together came to. */
export type HivesJoined = {
	timeline: Timeline | null;
	/** Hives that would not read, and those there was no time for. */
	unread: number;
	late: number;
	/** Volumes past what the hives' reports carry. */
	volumes: number;
	spent: number;
};

/** What a key log opened of a capture. */
export type TlsDecrypted = {
	/** Connections there is a key for, those that opened, those of them that opened only in
	 *  part, and those whose cipher Trawl does not read. */
	keyed: number;
	opened: number;
	partial: number;
	unread: number;
	/** What came out was cut at its limit. */
	capped: boolean;
	/** What was sealed, as a capture of its own. */
	bytes: Uint8Array;
};

/** One volume a hive remembers, and the USB stick it is on where the key says. */
export type RegistryVolume = {
	/** MountedDevices, MountPoints2, or Windows Portable Devices. */
	source: string;
	/** The volume's identifier in braces, or its drive letter. Empty from Windows Portable Devices. */
	id: string;
	/** Empty from MountPoints2, which names the volume alone. */
	serial: string;
	name: string;
	/** Empty from MountedDevices, which has one time for every volume in it. */
	written: string;
};

export type RegistryKeyLine = {
	name: string;
	subkeys: number;
	values: number;
	written: string;
};

/** What a Windows registry hive declares, and what it remembers about the
 *  devices plugged into the machine it came from. */
export type RegistryHive = {
	version: string;
	/** Which hive this is, from the path it names for itself and the keys at
	 *  its root. */
	kind: string;
	fileName: string;
	written: string;
	root: string;
	top: RegistryKeyLine[];
	devices: RegistryDevice[];
	volumes: RegistryVolume[];
	/** Volumes past what a report carries. */
	volumesLeft: number;
	/** The paths that were looked at, so an empty result says which it is: a
	 *  hive with no device history, or a hive that would never have held any. */
	searched: string[];
};

/** One value in a database row, rendered to the text a cell shows. */
export type SqliteValue = {
	/** "integer", "real", "text", "blob", or "null". */
	kind: string;
	text: string;
};

export type SqliteTable = {
	name: string;
	columns: string[];
	/** The CREATE TABLE statement, verbatim from the schema. */
	sql: string;
	/** Live rows a query would return, capped for display. */
	rows: SqliteValue[][];
	/** The true live-row count, which `rows` is a capped copy of. */
	rowCount: number;
	/** Rows recovered from this table's free space: deleted, and still there. */
	deleted: SqliteValue[][];
	/** Flags in the live rows, every value searched whole however little of it is shown. */
	flags?: string[];
	/** Blobs in live rows that open as a file, which a cell shows only the start of. */
	files?: SqliteBlob[];
};

/** Where a blob sits, for `sqlite_blob` to read it whole. */
export type SqliteBlob = {
	/** A string, since a rowid can pass what a number holds exactly. */
	rowid: string;
	column: number;
	format: string;
	size: number;
	page: number;
	cell: number;
};

/** What a SQLite database holds, read from the file rather than queried: its
 *  tables and rows, and the rows that were deleted but never left the file. */
export type SqliteDatabase = {
	/** Flags read cell by cell, filled in by the worker. A scan of the raw file can
	 *  miss them, because neighbouring columns run together there and a long value is
	 *  in pieces. */
	flags?: { text: string; table: string; deleted: boolean }[];
	/** True when a live cell could not be searched to its end. */
	flagsTruncated?: boolean;
	/** True when blobs that open as a file were left out of every table's `files`. */
	filesCapped?: boolean;
	pageSize: number;
	pageCount: number;
	encoding: string;
	/** Pages the database has released to its freelist and not yet reused. */
	freelistPages: number;
	tables: SqliteTable[];
	/** The true table count, which `tables` is a capped copy of. */
	tableCount: number;
};

/** A protocol seen in a capture, named at the highest layer that was obvious. */
export type PcapProtocol = { name: string; packets: number; bytes: number };

/** Two endpoints that talked, however the packets flowed between them. */
export type PcapConversation = {
	a: string;
	b: string;
	/** The transport carrying it: TCP, UDP, ICMP. */
	protocol: string;
	packets: number;
	bytes: number;
};

/** One direction of a TCP connection, put back together from its segments, or everything one
 *  USB endpoint sent, or everything one UDP sender sent to one receiver. */
export type PcapStream = {
	src: string;
	dst: string;
	/** Bytes laid out for showing, a window around the longest unbroken run. */
	bytes: number;
	/** Payload the direction carried, all of it searched for flags. */
	carried?: number;
	/** Bytes two segments gave different values for. `flags` holds what every reading said. */
	conflicting?: number;
	/** The reassembled bytes as printable text, control characters as dots. */
	text: string;
	/** How much of the stream is printable, to tell a transcript from a file. */
	printable: number;
	/** A file signature at the stream's very start, when the connection carried
	 *  a whole file. Null otherwise. Invisible to the raw scan, which sees the
	 *  magic sitting mid-packet after a header. */
	embeddedFile: string | null;
	/** Flag shapes in the reassembled bytes: the point of reassembling, and
	 *  absent from any scan of the file as it sits on disk. */
	flags: string[];
};

/** One name asked for in a DNS question. A long or strange name is a common
 *  channel for smuggling data out one query at a time. */
export type PcapDnsQuery = { name: string; type: string };

/** What was typed on one USB keyboard. */
export type PcapTyped = {
	device: string;
	/** What was left once the typist's own corrections were made. */
	text: string;
	/** Every key in the order it was pressed, where that says more than the text. */
	keys?: string;
};

/** Whether a stream came off a USB bus. The core names those endpoints `USB 1.2.1` and `host`. */
export function isUsbStream({ src, dst }: { src: string; dst: string }): boolean {
	return src.startsWith('USB ') || dst.startsWith('USB ');
}

/** Whether a stream was sent over UDP. The core starts the sender's name with it. */
export function isUdpStream({ src }: { src: string }): boolean {
	return src.startsWith('UDP ');
}

/** What a packet capture carried, read rather than replayed: the protocol mix,
 *  who talked to whom, the DNS questions, and the reassembled streams that
 *  hold anything split across packets. Null when the file is not a capture. */
export type PcapCapture = {
	/** "pcap" or "pcapng". */
	format: string;
	linkType: string;
	packetCount: number;
	/** Sum of on-the-wire lengths, above the file size when frames were snapped. */
	captureBytes: number;
	truncated: boolean;
	/** The span first frame to last, worded, or empty when timestamps say nothing. */
	duration: string;
	protocols: PcapProtocol[];
	conversations: PcapConversation[];
	/** True conversation count, which `conversations` is a capped copy of. */
	conversationCount: number;
	streams: PcapStream[];
	/** True count of reassembled streams that carried payload. */
	streamCount: number;
	dns: PcapDnsQuery[];
	typed?: PcapTyped[];
	/** USB mice that moved enough to draw. */
	mice?: string[];
	/** Their paths as BMP files, for the file on the page and the first few mice. */
	drawings?: { device: string; picture: Uint8Array }[];
	/** True when the reader stopped at its packet limit with more of the file to go. */
	packetsCapped?: boolean;
	/** True when the streams held more flags than are reported. */
	flagsTruncated?: boolean;
	/** True when segments that disagree were left untried at the capture's limit. */
	overlaysCapped?: boolean;
};

export type BinarySection = {
	name: string;
	kind: string;
	/** Where the section sits once loaded, as hex. Zero for a section that
	 *  occupies no memory at run time. */
	address: string;
	offset: number;
	size: number;
	/** Which of alloc, write and execute the section header declares. */
	flags: string;
};

export type BinarySegment = {
	kind: string;
	/** `rwx` shorthand, a dash where the permission is absent. */
	permissions: string;
	address: string;
	offset: number;
	fileSize: number;
	memorySize: number;
};

export type BinarySymbol = {
	name: string;
	kind: string;
	address: string;
	/** Which library the name is imported from. PE names one per import; ELF
	 *  does not say, and leaves this null. */
	from: string | null;
};

/** What an ELF's own tables declare about it. Nothing here is disassembled:
 *  every field is read from a header, a section table, or the dynamic symbol
 *  table, so each one is a fact at a byte offset rather than an inference
 *  about what the code does. */
export type BinaryStructure = {
	/** "ELF" or "PE". Where a field belongs to one format and has no
	 *  counterpart in the other it comes back null rather than being given a
	 *  value invented to fill the column. */
	format: string;
	class: string;
	endianness: string;
	machine: string;
	kind: string;
	entry: string;
	/** The dynamic loader named in `PT_INTERP`. ELF only. */
	interpreter: string | null;
	/** A library search path baked into the binary, which decides where its
	 *  libraries come from. ELF only. */
	runpath: string | null;
	/** Which Windows subsystem the image asks for. PE only. */
	subsystem: string | null;
	/** The build path of the debug database, which a linker writes verbatim
	 *  and which therefore carries whatever the build machine's directories
	 *  were called. PE only. */
	pdbPath: string | null;
	/** True when the file carries no symbol table of its own. */
	stripped: boolean;
	/** "on", "off", or "not declared". The third is not the second: an ELF
	 *  with no `PT_GNU_STACK` header makes no claim either way and the kernel
	 *  decides, so reporting it as off would invent a field the file lacks.
	 *  A PE always carries the bit, so it never reports the third. */
	nx: string;
	/** "yes", "no", or "shared object": whether the image can be loaded at an
	 *  address it did not choose. */
	pie: string;
	/** "none", "partial", or "full". ELF only; PE has no counterpart. */
	relro: string | null;
	/** True when the file carries the evidence of a stack guard: a linked
	 *  `__stack_chk_fail` in an ELF, a cookie named by the load configuration
	 *  in a PE. */
	canary: boolean;
	/** True when a `__*_chk` fortified libc call is linked. ELF only. */
	fortify: boolean | null;
	/** True when Control Flow Guard is on. PE only. */
	cfg: boolean | null;
	/** True totals, which `imports` and `exports` are capped copies of. */
	importCount: number;
	exportCount: number;
	/** True when a budget ended the symbol walk, so those totals stop where it did. */
	symbolsCapped?: boolean;
	/** True totals, which `sections` and `segments` are capped copies of. */
	sectionCount?: number;
	segmentCount?: number;
	/** Libraries named by `DT_NEEDED`, in the order the dynamic table lists them. */
	needed: string[];
	sections: BinarySection[];
	segments: BinarySegment[];
	/** Undefined dynamic symbols: what this binary calls and something else
	 *  has to provide. */
	imports: BinarySymbol[];
	/** Defined, globally bound dynamic symbols: what this binary offers. */
	exports: BinarySymbol[];
};

/** One encoding layer removed from a pasted string. */
export type PeelStep = {
	encoding: string;
	/** Why it was kept: a gain in readability, a flag, or a file signature. */
	reason: string;
	output: string;
	/** Set when the step was a gzip or zlib decompression done by the platform. */
	compressed?: boolean;
};

/** A recovered XOR key and what it decrypted to. */
export type XorCandidate = {
	/** "single byte" or "repeating key". */
	kind: string;
	/** Quoted when the key is text, hex bytes when it is not. */
	key: string;
	keyLength: number;
	score: number;
	plaintext: string;
	flags: string[];
};

/** What a pasted string turned out to be, when it is a digest. */
export type HashMatch = {
	/** True when the string declares its own format rather than merely fitting. */
	certain: boolean;
	shape: string;
	bits: number | null;
	/** More than one whenever the shape cannot separate them. */
	candidates: string[];
};

export type PeelResult = {
	depth: number;
	/** True when the search ran out of budget, so there may be more layers than `steps`. */
	searchCut?: boolean;
	/** How much the final answer reads like ordinary text, 0 to 1. */
	score: number;
	result: string;
	steps: PeelStep[];
	/** Run against whatever the peel ended with, which is where a cipher hides. */
	xor: XorCandidate[];
	/** Set when the string is a digest, which is nothing to unwrap or attack. */
	hash: HashMatch | null;
	/** Set when the text turned out to be Vigenère. */
	vigenere: { key: string; score: number; plaintext: string } | null;
	/** Set when a keyword and then the message itself shifted the letters. */
	autokey: { key: string; score: number; plaintext: string } | null;
	/** Set when the text turned out to be affine, which includes Caesar. */
	affine: AffineBreak | null;
	/** Set when the text turned out to be a 2x2 Hill cipher. */
	hill: HillBreak | null;
	/** Set when the letters were the right ones in the wrong order. */
	transposition: TranspositionBreak | null;
	/** Set when the alphabet was replaced wholesale. */
	substitution: SubstitutionBreak | null;
	/** The counts themselves, for when nothing above settled it. */
	frequency: FrequencyTable;
	/**
	 * Every rotation laid out, best first, when nothing else read the text.
	 *
	 * Empty whenever an attack landed. A great many answers are not English — a
	 * token, a key, a flag with no marker on it — and against those the scorer
	 * is blind rather than wrong, so the honest fallback is to hand over the
	 * readings and let the eye finish.
	 */
	shortlist: Rotation[];
	/** Set when a key from Mantis's own short wordlist read the text. */
	dictionary: KeyAttempt | null;
	/**
	 * Keys worked out of this text, one per assumed key length, best first.
	 *
	 * Nothing here is a list of common keys. Each entry is what falls out of
	 * splitting the letters into that many columns and counting each column,
	 * so a different ciphertext yields entirely different keys.
	 */
	derivedKeys: DerivedKey[];
};

/** A key recovered from the ciphertext at one assumed key length. */
export type DerivedKey = {
	key: string;
	/**
	 * Letters each key position had to work from.
	 *
	 * The whole story about how much the key is worth. Around twelve it becomes
	 * reliable; at two it is a shape the text suggested rather than a key.
	 */
	perColumn: number;
	score: number;
	/** The start of what this key deciphers to. */
	preview: string;
};

/**
 * What one cipher made of a key.
 *
 * Nothing filters these when the key came from a person: recovering a key needs
 * enough text to count letters in, and plenty of answers are tokens no scorer
 * could confirm, so the person who supplied the key is the one who judges it.
 */
export type KeyAttempt = {
	cipher: string;
	key: string;
	plaintext: string;
	score: number;
	flags: string[];
	/**
	 * Keys for the layer underneath, when this one did not reach the bottom.
	 *
	 * Enciphering twice is one cipher with a longer key, so two keys can never
	 * be recovered separately from the text alone. Given the first, the second
	 * is an ordinary problem again. Empty once the result reads.
	 */
	next: DerivedKey[];
};

/** One way of reading the input, and where that reading leads. */
export type Rotation = {
	/** What was done, in the words a person would use: "ROT 13", "base36 +21". */
	how: string;
	text: string;
	score: number;
	/** Set when this reading, or what it decodes to, carries a flag or signature. */
	found: string | null;
	/** What a further peel makes of it, when the shape alone justifies one. */
	then: { through: string[]; result: string; score: number } | null;
};

/** A recovered affine key, where each letter became `a * x + b` modulo 26. */
export type AffineBreak = {
	a: number;
	b: number;
	score: number;
	plaintext: string;
};

/**
 * A recovered Hill key: a 2x2 matrix mod 26, read left to right, top to
 * bottom, that every pair of letters was multiplied by.
 */
export type HillBreak = {
	matrix: [number, number, number, number];
	score: number;
	plaintext: string;
};

/**
 * A recovered transposition, which moved the letters without changing them.
 *
 * `rails` is set for a rail fence and `order` for a columnar, never both.
 */
export type TranspositionBreak = {
	kind: 'rail fence' | 'columnar';
	rails?: number;
	width?: number;
	/** Grid columns in the order the key read them. */
	order?: number[];
	score: number;
	plaintext: string;
};

/** A recovered substitution key: the plaintext letter for each letter of the cipher's alphabet. */
export type SubstitutionBreak = {
	alphabet: string;
	key: string;
	score: number;
	plaintext: string;
};

/** How often a letter appears, against what English would give it. */
export type LetterCount = {
	letter: string;
	count: number;
	/** Share of all letters, as a percentage. */
	share: number;
	/** English's share of the same letter, to compare against. */
	english: number;
};

/**
 * Letter counts and repeated runs, reported whether or not an attack landed.
 *
 * `coincidence` is the chance two letters drawn from the text match: English
 * runs near 0.067, and text spread across several alphabets flattens to 0.038.
 */
export type FrequencyTable = {
	total: number;
	coincidence: number;
	letters: LetterCount[];
	bigrams: { text: string; count: number }[];
	trigrams: { text: string; count: number }[];
};

export type PaletteGroup = {
	colour: string;
	copies: number;
	/** Bits a pixel painted with this colour can carry. */
	bits: number;
};

export type PaletteCandidate = {
	msbFirst: boolean;
	reason: string;
	preview: string;
	readable: number;
	bytesRead: number;
	flags: string[];
};

/** Null unless the file is an indexed image whose pixels could be read. */
export type PaletteStego = {
	combinations: number;
	capacityBits: number;
	groups: PaletteGroup[];
	candidates: PaletteCandidate[];
};

export type RiffChunk = {
	id: string;
	offset: number;
	length: number;
	/** False when the declared length ran past the end of the file. */
	complete: boolean;
};

/** What the RIFF walk found. Null for anything that is not a WAV. */
export type WavStructure = {
	encoding: string;
	channels: number;
	sampleRate: number;
	bitsPerSample: number;
	frames: number;
	seconds: number;
	dataOffset: number;
	dataLength: number;
	chunks: RiffChunk[];
	text: { chunk: string; offset: number; text: string }[];
	trailing: { offset: number; length: number } | null;
};

/** Returned instead of the above when the signature matched but the walk did not. */
export type WavError = { error: string; chunks: RiffChunk[] };

export function isWavError(wav: WavStructure | WavError): wav is WavError {
	return 'error' in wav;
}

export type AudioCandidate = {
	channels: string;
	/** Null when the read covered every channel interleaved. */
	channelIndex: number | null;
	bit: number;
	msbFirst: boolean;
	reason: string;
	preview: string;
	readable: number;
	bytesRead: number;
	flags: string[];
};

export type ToneFinding = {
	kind: 'Morse' | 'DTMF';
	decoded: string;
	confidence: number;
	units: number;
};

/** A compressed sound file as the page decoded it, since a worker cannot. */
export type Sound =
	| {
			/** 16-bit PCM. */
			wav: ArrayBuffer;
			/** Whether every sample is the one the file stored, so its low bits can be read. */
			exact: boolean;
			/** Seconds read, where the file goes on for longer. */
			cutAt: number | null;
	  }
	| { error: string };

export type AudioSweep = {
	samples: number;
	combinations: number;
	candidates: AudioCandidate[];
	tones?: ToneFinding[];
};

export type Spectrogram = {
	width: number;
	height: number;
	window: number;
	hop: number;
	/** The top row of the image, in Hz. The bottom row is 0. */
	maxFrequency: number;
	seconds: number;
	/** One grayscale byte per pixel, row 0 at the top. */
	pixels: Uint8Array;
};

export type ChiPoint = {
	fraction: number;
	p: number;
	chiSquare: number;
	degrees: number;
};

export type ChiSquare = {
	detected: boolean;
	embeddedFraction: number;
	peakProbability: number;
	samples: number;
	points: ChiPoint[];
};

export type RsAnalysis = {
	rate: number;
	reliable: boolean;
	detected: boolean;
	groups: number;
	regular: number;
	singular: number;
	regularNegated: number;
	singularNegated: number;
};

export type PlaneStat = {
	channel: number;
	bit: number;
	transitionRate: number;
};

export type PlaneWall = {
	thumbWidth: number;
	thumbHeight: number;
	/** Source dimensions, so the 1:1 view works without a format header. */
	width: number;
	height: number;
	channels: number;
	planes: PlaneStat[];
	thumbnails: Uint8Array;
};

/** One compact result for a displayed GIF frame or a consecutive pair. */
export type GifSource = {
	kind: 'frame' | 'difference';
	/** One-based frame this source came from. */
	from: number;
	/** Present only for a difference: the earlier frame it is measured against. */
	to: number | null;
	/** Delay in hundredths of a second, and the disposal method, for a plain frame. */
	delay: number | null;
	disposal: string | null;
	/** LSB sweep over this exact frame or difference. */
	lsb: Sweep;
	/** The chi-square verdict over the same pixels. */
	chi: { detected: boolean; embeddedFraction: number } | null;
	/** The RS verdict over the same pixels. */
	rs: { detected: boolean; rate: number } | null;
};

/**
 * What automatic frame analysis found, for GIF files.
 *
 * Compact on purpose: the per-frame pixels and plane walls stay behind, and a
 * frame worth a closer look gets the ordinary full analysis.
 */
export type GifAnalysis = {
	width: number;
	height: number;
	declaredFrames: number;
	analysedFrames: number;
	/** True when a work budget stopped the walk before every frame. */
	capped: boolean;
	/** Why no frame could be read, when the file is a GIF this reader refuses. */
	error: string | null;
	/** What stopped the walk short, when frames had already been read. */
	stopped?: string | null;
	sources: GifSource[];
};

/** One finding recovered from a nested file, headed back to the root by origin. */
export type DerivedFinding = {
	text: string;
	/** The detector that reported it, in words a person would use. */
	detector: string;
	/** Path from the root down: `outer.zip / images/clue.gif`. */
	origin: string;
	/** Short reason or preview where the detector offers one. */
	reason: string;
};

/** One automatically analysed child of the root file. */
export type NestedArtifact = {
	/** Stable across the analysis, and unique within it. */
	id: string;
	name: string;
	/** Where the child came from inside its parent. `mantis` is what Mantis or an RSA attack
	 *  made of a string in it; `lsb`, `jpeg`, `palette` and `audio` are streams a sweep found;
	 *  `hidden` is a message in a text's unseen characters; `steghide` is a file steghide
	 *  hid in it; `shifted` is the whole file with its bits moved back; `code` is what a QR code or a
	 *  barcode in a picture says; `archive` is a file in a tar or a disk image, or
	 *  what a gzip, bzip2 or xz file unpacks to;
	 *  `pdf`, `tcp`, `usb` and `sqlite` are a PDF stream, a TCP or UDP direction, what a USB device
	 *  sent or typed, and a blob a reader held. */
	source:
		| 'zip'
		| 'carved'
		| 'mantis'
		| 'lsb'
		| 'jpeg'
		| 'palette'
		| 'audio'
		| 'hidden'
		| 'steghide'
		| 'shifted'
		| 'code'
		| 'archive'
		| 'pdf'
		| 'tcp'
		| 'usb'
		| 'sqlite';
	/** Offset in the parent: a local header for a ZIP entry, the marker for a carved file, 0
	 *  where it has no one place in the parent. */
	offset: number;
	format: string | null;
	size: number;
	depth: number;
	status: 'analysed' | 'skipped' | 'error';
	/** Set when status is not `analysed`: what stopped the walk. */
	reason?: string;
	/** The start of what a hidden message or a code in a picture says. */
	says?: string;
	/** Set on an analysed child that damage, a limit or a failed detector left part unread. */
	damage?: string;
	/** This child's findings and everything below it. */
	findings: DerivedFinding[];
	children: NestedArtifact[];
};

/** Budget accounting for the recursive walk over embedded files. */
export type NestedAnalysis = {
	roots: NestedArtifact[];
	/** Files fully analysed, across the whole tree. */
	analysed: number;
	/** Files skipped without a full run. */
	skipped: number;
	/** Child bytes decompressed or carved, tracked against the aggregate cap. */
	expandedBytes: number;
	/** True when a depth, count, per-file, or aggregate budget stopped the walk. */
	capped: boolean;
	/** Skipped files past the number listed in `roots`, and counted in `skipped`. */
	unlisted?: number;
	/** Strings handed to Mantis, each once however often it turned up. */
	probes?: number;
	/** Strings not handed to it: a repeat, past 256 KiB, past the cap, or still waiting when the
	 *  clock ran out. */
	probesSkipped?: number;
	/** The part of `probesSkipped` past the cap on strings per file. */
	probesCapped?: number;
	/** Findings left out to keep the result inside its budget. */
	findingsOmitted?: number;
};

/** What a file means to the rest of its set. */
export type Shared = Known & {
	/** Keys from other files that opened something here. */
	opened: string[];
	/** Whether another key could still change the result. */
	wantsKeys: boolean;
};

/** What two files made: their XOR, their difference, or the bytes where they differ. */
export type Made = {
	how: 'XOR' | 'minus' | 'differ';
	/** Kept for a flag, and not for what it looks like. */
	flag: boolean;
	bytes: Uint8Array;
};

export type AnalysisRequest =
	| {
			kind: 'analyse';
			id: number;
			name: string;
			bytes: ArrayBuffer;
			flagTags: string;
			/** What the other files in a set gave up, to try on this one's locks. */
			known?: Known;
			sound?: Sound | null;
	  }
	/** Makes the worker hold a file already analysed under `id`, so its pixels can be asked for. */
	| { kind: 'hold'; id: number; bytes: ArrayBuffer; sound?: Sound | null }
	/** Names the format each file opens with. */
	| { kind: 'identify'; id: number; heads: Uint8Array[] }
	/** Puts two files together. A flag in `seen`, one to a line, is no reason to keep the result. */
	| {
			kind: 'combine';
			id: number;
			a: ArrayBuffer;
			b: ArrayBuffer;
			image: boolean;
			flagTags: string;
			seen: string;
	  }
	/** Breaks the RSA keys in a set with what its files hold between them, for `time` ms at most. */
	| {
			kind: 'rsa';
			id: number;
			files: { name: string; bytes: ArrayBuffer }[];
			flagTags: string;
			time: number;
	  }
	/** Reads registry hives and joins what they say about USB sticks, for `time` ms at most. */
	| { kind: 'hives'; id: number; files: { name: string; bytes: ArrayBuffer }[]; time: number }
	/** Decrypts a capture's TLS with the secrets in the key logs. */
	| { kind: 'tls'; id: number; capture: ArrayBuffer; log: ArrayBuffer }
	| { kind: 'plane'; id: number; channel: number; bit: number }
	| {
			kind: 'extract';
			id: number;
			channels: string;
			bit: number;
			msbFirst: boolean;
			columnMajor: boolean;
	  }
	| { kind: 'peel'; id: number; text: string; flagTags: string }
	| { kind: 'extractPalette'; id: number; msbFirst: boolean }
	| {
			kind: 'extractJpeg';
			id: number;
			includeDc: boolean;
			msbFirst: boolean;
	  }
	| { kind: 'withKey'; id: number; text: string; key: string; flagTags: string }
	| { kind: 'patchIhdr'; id: number; name: string; width: number; height: number }
	| {
			kind: 'extractAudio';
			id: number;
			label: string;
			channelIndex: number | null;
			bit: number;
			msbFirst: boolean;
	  };

export type AnalysisResponse =
	| {
			id: number;
			status: 'ok';
			/** Readers that crashed on this file, so their results are missing. */
			crashed: string[];
			/** What Trawl stopped short of or read damaged, in a sentence each, so a capped
			 *  result never passes for a complete one. */
			notes?: string[];
			name: string;
			size: number;
			survey: Survey;
			/** Null when the file is not a PNG, so the format-level tools stand down. */
			structure: Structure | null;
			/** Set when a BMP holds more rows than its header declares. */
			hiddenRows?: { declared: number; held: number } | null;
			/** Null when the file is not a WAV, likewise. */
			wav: WavStructure | WavError | null;
			/** Null when the file is not a JPEG, likewise. */
			jpeg: JpegStego | JpegError | null;
			/** Null unless the file is an indexed image. */
			paletteStego: PaletteStego | null;
			/** Null when the file is not a ZIP archive. */
			zip: ZipArchive | null;
			/** Null when the file is not a PDF document. */
			pdf: PdfStructure | null;
			/** Null when the file is neither an ELF nor a PE. */
			binary: BinaryStructure | null;
			/** Null when the file is not a Windows registry hive. */
			hive: RegistryHive | null;
			/** Null when the file is not a SQLite database. */
			sqlite: SqliteDatabase | null;
			/** Null when the file is neither a pcap nor a pcapng capture. */
			pcap: PcapCapture | null;
			/** AES-CBC decryptions, by the file's own key or the published Group Policy one. */
			aes: AesSolved[];
			sweep: Sweep | null;
			wall: PlaneWall | null;
			chi: ChiSquare | null;
			rs: RsAnalysis | null;
			audio: AudioSweep | null;
			spectrogram: Spectrogram | null;
			pixelError: string | null;
			audioError: string | null;
			/** Recursive analysis of files inside this file; null only when nothing was attempted. */
			nested: NestedAnalysis | null;
			/** Automatic per-frame and per-difference analysis for GIF files. */
			gif: GifAnalysis | null;
			shared: Shared;
	  }
	| {
			id: number;
			status: 'peel';
			input: string;
			peel: PeelResult;
			rsa: Report | null;
			/** Messages in the characters of the paste nobody sees, with what each decodes to. */
			hidden: Rotation[];
	  }
	| { id: number; status: 'keyed'; key: string; attempts: KeyAttempt[] }
	| { id: number; status: 'plane'; channel: number; bit: number; pixels: Uint8Array }
	| { id: number; status: 'extract'; label: string; bytes: Uint8Array }
	| { id: number; status: 'patched'; name: string; bytes: Uint8Array }
	| { id: number; status: 'held' }
	| { id: number; status: 'identified'; formats: (string | null)[] }
	| { id: number; status: 'made'; made: Made | 'same' | 'failed' | null }
	| ({ id: number; status: 'rsa' } & RsaSolved)
	| ({ id: number; status: 'hives' } & HivesJoined)
	| ({ id: number; status: 'tls' } & TlsDecrypted)
	/** A request for a file the worker no longer holds: `id` is not the analysis that built
	 *  its cache, so it was not read. */
	| { id: number; status: 'stale' }
	| { id: number; status: 'error'; name: string; size: number; detail: string };

export const CHANNEL_NAMES = ['R', 'G', 'B', 'A'];

export function isHeaderError(header: Header): header is { error: string } {
	return 'error' in header;
}

export const COLOR_TYPES: Record<number, string> = {
	0: 'grayscale',
	2: 'truecolour',
	3: 'indexed',
	4: 'grayscale + alpha',
	6: 'truecolour + alpha'
};
