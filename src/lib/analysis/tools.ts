import {
	isHeaderError,
	isJpegError,
	isWavError,
	type AesSolved,
	type AnalysisResponse,
	type AudioSweep,
	type ChiSquare,
	type FlagHit,
	type GifAnalysis,
	type JpegError,
	type JpegStego,
	type NestedAnalysis,
	type NestedArtifact,
	type PaletteStego,
	type PdfStructure,
	type BinaryStructure,
	type RegistryHive,
	type SqliteDatabase,
	type PcapCapture,
	type PlaneWall,
	type RsAnalysis,
	type Spectrogram,
	type Structure,
	type ZipArchive,
	type Survey,
	type Sweep,
	type WavError,
	type WavStructure
} from '$lib/worker/protocol';
import { matchesFlagTag } from '$lib/flag-config';

type Finished = Extract<AnalysisResponse, { status: 'ok' }>;

export type ToolStatus = 'hit' | 'clear' | 'ready' | 'pending';

/**
 * `bytes` runs on anything. `pixels` needs a format with a decoder behind it.
 * `png` needs the chunk walker, which no other format has. `audio` needs samples.
 * `jpeg` needs the coefficient decoder.
 */
export type ToolScope =
	| 'bytes'
	| 'pixels'
	| 'png'
	| 'audio'
	| 'jpeg'
	| 'zip'
	| 'pdf'
	| 'binary'
	| 'hive'
	| 'sqlite'
	| 'pcap'
	| 'gif';

/**
 * The two halves of the rack. Survey reads the file as it sits on disk;
 * Cuttlefish goes after what is hidden inside the data itself.
 */
export type ToolGroup = 'survey' | 'cuttlefish';

export const GROUP_LABEL: Record<ToolGroup, string> = {
	survey: 'Survey',
	cuttlefish: 'Cuttlefish'
};

export const GROUP_BLURB: Record<ToolGroup, string> = {
	survey: 'What the file says about itself',
	cuttlefish: 'What someone hid inside it'
};

export type Tool = {
	id: string;
	name: string;
	measures: string;
	scope: ToolScope;
	group: ToolGroup;
	status: ToolStatus;
	value: string;
};

export const STATUS_LABEL: Record<ToolStatus, string> = {
	hit: 'hit',
	clear: 'clear',
	ready: 'ready',
	pending: 'does not apply'
};

/**
 * Every flag candidate, from whichever scan found it.
 *
 * The PNG walker judges a raw-byte match more precisely than entropy can,
 * because it knows which chunks are compressed, so its verdict wins where the
 * two overlap. But the survey also finds things the chunk walk structurally
 * cannot: UTF-16 text, and anything recovered by inflating a compressed chunk.
 * Returning one list or the other silently dropped those.
 */
export function flagsOf(survey: Survey, structure: Structure | null): FlagHit[] {
	if (!structure) return survey.flags;

	const judged = new Set(structure.flags.map((f) => f.offset));
	return [...structure.flags, ...survey.flags.filter((f) => !judged.has(f.offset))];
}

const NO_WALKER = 'PNG only';
const NO_DECODER = 'no decoder for this format';
const NO_AUDIO = 'not an audio file';
const NO_ARCHIVE = 'not a ZIP archive';
const NO_PDF = 'not a PDF document';
const NO_BINARY = 'not an ELF or PE binary';
const NO_HIVE = 'not a registry hive';
const NO_SQLITE = 'not a SQLite database';
const NO_PCAP = 'not a packet capture';
const NO_COEFFICIENTS = 'no readable JPEG coefficients';

/** One entry per distinct flag. The same flag read two ways, a GIF frame and the
 *  difference that also carries it, collapses to the first. */
export function uniqueByText<T extends { text: string }>(items: T[]): T[] {
	const seen = new Set<string>();
	return items.filter((item) => !seen.has(item.text) && seen.add(item.text));
}

/** Metadata fields a person types into, as opposed to ones a camera fills in. */
export const WRITTEN_BY_HAND = new Set([
	'ImageDescription',
	'UserComment',
	'Artist',
	'Copyright',
	'Software',
	'ImageUniqueID',
	'CameraOwnerName',
	'MakerNote'
]);

/** Everything the rack reads. All of it optional: a tool with nothing to read
 *  stands down and says why. */
export type Findings = {
	survey: Survey;
	structure?: Structure | null;
	hiddenRows?: { declared: number; held: number } | null;
	wav?: WavStructure | WavError | null;
	jpeg?: JpegStego | JpegError | null;
	paletteStego?: PaletteStego | null;
	aes?: AesSolved[];
	sweep?: Sweep | null;
	wall?: PlaneWall | null;
	chi?: ChiSquare | null;
	rs?: RsAnalysis | null;
	audio?: AudioSweep | null;
	spectrogram?: Spectrogram | null;
	zip?: ZipArchive | null;
	pdf?: PdfStructure | null;
	binary?: BinaryStructure | null;
	hive?: RegistryHive | null;
	sqlite?: SqliteDatabase | null;
	pcap?: PcapCapture | null;
	nested?: NestedAnalysis | null;
	gif?: GifAnalysis | null;
	pixelError?: string | null;
	audioError?: string | null;
};

/**
 * Whether a chi-square hit counts as a finding.
 *
 * Chi-square reads any randomised low bits as a payload, so a synthetic image can
 * set it off with nothing hidden. RS measures something different, and when it can
 * read the image and sees nothing, chi-square alone is not enough to claim a hit.
 */
export function chiStands(
	chi: { detected: boolean } | null,
	rs: { detected: boolean; reliable?: boolean } | null
): boolean {
	return chi?.detected === true && !(rs?.reliable && !rs.detected);
}

/** Every finding anywhere in the nested tree, each carrying its full path. */
export function nestedFindings(roots: NestedArtifact[]): { text: string; origin: string }[] {
	const out: { text: string; origin: string }[] = [];
	const walk = (artifact: NestedArtifact, path: string) => {
		const here = path ? `${path} / ${artifact.name}` : artifact.name;
		for (const finding of artifact.findings)
			out.push({ text: finding.text, origin: finding.origin });
		for (const child of artifact.children) walk(child, here);
	};
	for (const root of roots) walk(root, '');
	return out;
}

/** Every flag a tool dug out, as opposed to one written in the open, and which tool it was. */
function sweptFlags(result: Finished): { text: string; origin: string }[] {
	const { sweep, audio, paletteStego, gif, aes, zip, pdf, sqlite, pcap, nested } = result;
	const jpeg = result.jpeg && !isJpegError(result.jpeg) ? result.jpeg : null;
	return [
		...(sweep?.candidates.flatMap((c) =>
			c.flags.map((text) => ({ text, origin: 'from the pixel sweep' }))
		) ?? []),
		...(audio?.candidates.flatMap((c) =>
			c.flags.map((text) => ({ text, origin: 'from the audio sweep' }))
		) ?? []),
		...(audio?.tones?.flatMap((tone) =>
			/[A-Za-z0-9_]{3,}\{[^}]{4,}\}/.test(tone.decoded)
				? [{ text: tone.decoded, origin: `from ${tone.kind} tones` }]
				: []
		) ?? []),
		...(jpeg?.candidates.flatMap((c) =>
			c.flags.map((text) => ({ text, origin: 'from the JPEG coefficients' }))
		) ?? []),
		...(paletteStego?.candidates.flatMap((c) =>
			c.flags.map((text) => ({ text, origin: 'from the palette indices' }))
		) ?? []),
		...(gif?.sources.flatMap((source) => {
			const origin =
				source.kind === 'frame'
					? `GIF frame ${source.from}`
					: `the difference between GIF frames ${source.to} and ${source.from}`;
			return source.lsb.candidates.flatMap((c) =>
				c.flags.map((text) => ({ text, origin: `from ${origin}` }))
			);
		}) ?? []),
		...(aes?.flatMap((s) => s.flags.map((text) => ({ text, origin: 'from AES decryption' }))) ??
			[]),
		...(zip?.entries.flatMap((e) =>
			(e.flags ?? []).map((text) => ({ text, origin: `from ${e.name}, inside the archive` }))
		) ?? []),
		...(pdf?.objects.flatMap((o) =>
			(o.flags ?? []).map((text) => ({
				text,
				origin: `from object ${o.number}, inside the PDF stream`
			}))
		) ?? []),
		...(sqlite?.flags ?? []).map((found) => ({
			text: found.text,
			origin: found.deleted
				? `from a deleted row in ${found.table}`
				: `from a row in ${found.table}`
		})),
		...(pcap?.streams.flatMap((s) =>
			s.flags.map((text) => ({
				text,
				origin: `reassembled from the stream ${s.src} → ${s.dst}`
			}))
		) ?? []),
		...nestedFindings(nested?.roots ?? []).map((found) => ({
			text: found.text,
			origin: `from ${found.origin}`
		}))
	];
}

/** The flags in one file that match the reader's formats, each once. */
export function flagsFound(result: Finished, flagTags: string[]) {
	const inTheOpen = flagsOf(result.survey, result.structure);
	const credible = uniqueByText(
		inTheOpen.filter((f) => f.credible && matchesFlagTag(f.text, flagTags))
	);
	const texts = new Set(credible.map((flag) => flag.text));
	const swept = uniqueByText(
		sweptFlags(result).filter((f) => matchesFlagTag(f.text, flagTags) && !texts.has(f.text))
	);
	return { credible, swept };
}

/** Whether the automatic walk stopped because a budget ran out. */
function nestedCapped(nested: NestedAnalysis | null): boolean {
	return nested?.capped ?? false;
}

/**
 * Whether an archive shows any sign of having been edited.
 *
 * A ZIP describes itself twice, in a local header before each file and again in
 * the central directory at the end. Readers use the directory, so an entry
 * missing from it, or a size the two disagree about, is the whole point of
 * looking.
 */
function archiveOdd(zip: ZipArchive): boolean {
	return (
		zip.prefix > 0 ||
		zip.trailing > 0 ||
		zip.declared !== zip.entries.filter((e) => !e.undeclared).length ||
		zip.entries.some((e) => e.undeclared || e.disagreement !== null) ||
		zip.entries.some((e) => (e.flags?.length ?? 0) > 0)
	);
}

/** What to say about an archive in one line of a tool rack. */
function archiveNote(zip: ZipArchive): string {
	const withFlag = zip.entries.filter((e) => (e.flags?.length ?? 0) > 0).length;
	if (withFlag > 0) {
		return `flag in ${withFlag === 1 ? 'an entry' : `${withFlag} entries`}`;
	}
	const hidden = zip.entries.filter((e) => e.undeclared).length;
	if (hidden > 0) {
		return `${hidden} not in the directory`;
	}
	if (zip.entries.some((e) => e.disagreement !== null)) {
		return 'directory and headers disagree';
	}
	if (zip.trailing > 0) {
		return `${zip.trailing.toLocaleString()} B appended`;
	}
	if (zip.prefix > 0) {
		return `starts ${zip.prefix.toLocaleString()} B in`;
	}

	const count = zip.entries.length;
	return `${count} ${count === 1 ? 'entry' : 'entries'}, nothing out of place`;
}

/**
 * Whether a PDF shows any sign of carrying more than it currently declares.
 *
 * A reader follows the trailer and the cross-reference table; it does not
 * read the file. An object those no longer list, more than one `%%EOF`, or
 * bytes past the last one are all ways a document holds something a reader
 * would never show.
 */
function pdfOdd(pdf: PdfStructure): boolean {
	return (
		pdf.objects.some((o) => o.orphaned || (o.flags?.length ?? 0) > 0) ||
		pdf.revisions > 1 ||
		pdf.trailing > 0 ||
		pdf.encrypted ||
		pdf.embeddedFiles.length > 0
	);
}

/** What to say about a PDF in one line of a tool rack. */
function pdfNote(pdf: PdfStructure): string {
	const withFlag = pdf.objects.filter((o) => (o.flags?.length ?? 0) > 0).length;
	if (withFlag > 0) {
		return `flag in ${withFlag === 1 ? 'a stream' : `${withFlag} streams`}`;
	}
	const orphaned = pdf.objects.filter((o) => o.orphaned).length;
	if (orphaned > 0) {
		return `${orphaned} not in the cross-reference table`;
	}
	if (pdf.embeddedFiles.length > 0) {
		return `${pdf.embeddedFiles.length} attached`;
	}
	if (pdf.trailing > 0) {
		return `${pdf.trailing.toLocaleString()} B appended`;
	}
	if (pdf.revisions > 1) {
		return `${pdf.revisions} revisions`;
	}
	if (pdf.encrypted) {
		return 'encrypted';
	}

	const count = pdf.objectCount ?? pdf.objects.length;
	return `${count.toLocaleString()} object${count === 1 ? '' : 's'}, nothing out of place`;
}

/**
 * What to say about a hive in one line of a tool rack.
 *
 * A device count is the finding when there is one. When there is not, which
 * of the two reasons applies matters more than the zero does: a hive that
 * was searched and held nothing is a different fact from a hive that carries
 * no device history in the first place.
 */
function hiveNote(hive: RegistryHive): string {
	const count = hive.devices.length;
	if (count > 0) {
		return `${count} USB device${count === 1 ? '' : 's'} remembered`;
	}
	const volumes = hive.volumes.length;
	if (volumes > 0) {
		return `${hive.kind}, ${volumes} volume${volumes === 1 ? '' : 's'} remembered`;
	}
	if (hive.searched.length > 0) {
		return `${hive.kind}, no devices recorded`;
	}
	return `${hive.kind}, keeps no device history`;
}

/** Whether a database is worth a second look: a deleted row still in the file
 *  is the finding, since a live table is what a query would already show. */
function sqliteOdd(db: SqliteDatabase): boolean {
	return db.tables.some((t) => t.deleted.length > 0);
}

/** What to say about a database in one line of a tool rack. */
function sqliteNote(db: SqliteDatabase): string {
	const deleted = db.tables.reduce((n, t) => n + t.deleted.length, 0);
	if (deleted > 0) {
		return `${deleted} deleted row${deleted === 1 ? '' : 's'} recovered`;
	}
	const rows = db.tables.reduce((n, t) => n + t.rowCount, 0);
	const tables = db.tableCount;
	return `${tables} table${tables === 1 ? '' : 's'}, ${rows} row${rows === 1 ? '' : 's'}`;
}

/** Whether a capture holds something a raw scan of the file would miss: a flag
 *  or a whole file that only appears once its stream is put back together, or
 *  what somebody typed or drew. */
export function pcapOdd(cap: PcapCapture): boolean {
	if (cap.typed?.length || cap.mice?.length) return true;
	return cap.streams.some((s) => s.flags.length > 0 || s.embeddedFile !== null);
}

/** What to say about a capture in one line of a tool rack. */
function pcapNote(cap: PcapCapture): string {
	const flagged = cap.streams.filter((s) => s.flags.length > 0).length;
	if (flagged > 0) {
		return `flag in ${flagged === 1 ? 'a reassembled stream' : `${flagged} reassembled streams`}`;
	}
	const files = cap.streams.filter((s) => s.embeddedFile !== null).length;
	if (files > 0) {
		return `${files} file${files === 1 ? '' : 's'} carried over a stream`;
	}
	const keyboards = cap.typed?.length ?? 0;
	const mice = cap.mice?.length ?? 0;
	if (keyboards + mice > 0) {
		const typed =
			keyboards > 1 ? `typing on ${keyboards} USB keyboards` : 'typing on a USB keyboard';
		const moved = mice > 1 ? `${mice} USB mice drawn` : 'a USB mouse drawn';
		return [...(keyboards ? [typed] : []), ...(mice ? [moved] : [])].join(', ');
	}
	const packets = cap.packetCount.toLocaleString();
	return `${packets} packet${cap.packetCount === 1 ? '' : 's'}, ${cap.streamCount} stream${cap.streamCount === 1 ? '' : 's'}`;
}

/**
 * Whether a binary leaves open any of the protections its own format can
 * declare.
 *
 * Only what both formats carry counts, so the two are judged by the same
 * standard: whether the stack can be executed, whether the image can be moved,
 * and whether a stack guard is there. RELRO is weighed only for the format
 * that has it. A shared object is not counted as missing PIE either, since a
 * library has no fixed load address to give up. Nothing here judges the code,
 * only which defences the file says it was built with.
 */
function binaryWeak(binary: BinaryStructure): boolean {
	return binary.nx !== 'on' || binary.pie === 'no' || binary.relro === 'none' || !binary.canary;
}

/** What to say about a binary in one line of a tool rack. */
function binaryNote(binary: BinaryStructure): string {
	const open = [
		binary.nx === 'off' && 'executable stack',
		binary.nx === 'not declared' && 'no stack header',
		binary.pie === 'no' && 'no ASLR',
		binary.relro === 'none' && 'no RELRO',
		!binary.canary && 'no canary'
	].filter((note): note is string => typeof note === 'string');

	if (open.length > 0) return open.join(', ');
	return `${binary.machine}, hardened${binary.stripped ? ' and stripped' : ''}`;
}

export function tools(found: Findings): Tool[] {
	const { survey, structure = null, sweep = null, wall = null, chi = null, rs = null } = found;
	const { audio = null, spectrogram = null, paletteStego = null, zip = null } = found;
	const { pdf = null, binary = null, hive = null, sqlite = null, pcap = null } = found;
	const { nested = null, gif = null, pixelError = null, audioError = null } = found;
	const aes = found.aes ?? [];
	const wav = found.wav && !isWavError(found.wav) ? found.wav : null;
	const heard = wav !== null || audio !== null || spectrogram !== null || audioError !== null;
	const jpeg = found.jpeg && !isJpegError(found.jpeg) ? found.jpeg : null;

	const credible = flagsOf(survey, structure).filter((f) => f.credible);
	const embedded = survey.magic.filter((m) => m.embedded);
	const peakEntropy = survey.entropy.values.length ? Math.max(...survey.entropy.values) : 0;
	const writtenFields = (survey.exif ?? []).filter(
		(e) => e.textual && WRITTEN_BY_HAND.has(e.name) && e.value.trim() !== ''
	);
	const jpegish = survey.jpegSegments.length > 0;
	const duplicateColours = structure?.palette?.duplicates.length ?? 0;
	// Any format we can turn into pixels unlocks the whole pixel half of the rack.
	const decoded = wall !== null || sweep !== null;

	const headerBroken = !structure || isHeaderError(structure.header);
	const chunksListed = structure?.chunks.length ?? 0;
	const chunkTotal = structure?.chunkCount ?? chunksListed;
	const textTotal = structure?.textCount ?? structure?.text.length ?? 0;
	// IEND comes last, so a list that stopped early cannot say it is missing.
	const ended =
		chunkTotal > chunksListed || (structure?.chunks.some((c) => c.kind === 'IEND') ?? false);
	const badCrc = structure?.chunks.filter((c) => !c.crcOk).length ?? 0;
	const sweepHits = sweep?.candidates.length ?? 0;

	const audioHits = audio?.candidates.length ?? 0;
	const wavText = wav?.text.length ?? 0;
	const jpegHits = jpeg?.candidates.length ?? 0;
	const paletteHits = paletteStego?.candidates.length ?? 0;

	/** Format-level tools report why they stood down rather than disappearing. */
	type Partial = Omit<Tool, 'scope' | 'group'>;

	const png = (tool: Partial, group: ToolGroup = 'survey'): Tool =>
		structure
			? { ...tool, scope: 'png', group }
			: { ...tool, scope: 'png', group, status: 'pending', value: NO_WALKER };

	const pixel = (tool: Partial): Tool =>
		decoded
			? { ...tool, scope: 'pixels', group: 'cuttlefish' }
			: {
					...tool,
					scope: 'pixels',
					group: 'cuttlefish',
					status: 'pending',
					value: pixelError ? 'pixels unreadable' : NO_DECODER
				};

	const coefficient = (tool: Partial): Tool =>
		jpeg
			? { ...tool, scope: 'jpeg', group: 'cuttlefish' }
			: { ...tool, scope: 'jpeg', group: 'cuttlefish', status: 'pending', value: NO_COEFFICIENTS };

	const archive = (tool: Partial): Tool =>
		zip
			? { ...tool, scope: 'zip', group: 'survey' }
			: { ...tool, scope: 'zip', group: 'survey', status: 'pending', value: NO_ARCHIVE };

	const pdfTool = (tool: Partial): Tool =>
		pdf
			? { ...tool, scope: 'pdf', group: 'survey' }
			: { ...tool, scope: 'pdf', group: 'survey', status: 'pending', value: NO_PDF };

	const executable = (tool: Partial): Tool =>
		binary
			? { ...tool, scope: 'binary', group: 'survey' }
			: { ...tool, scope: 'binary', group: 'survey', status: 'pending', value: NO_BINARY };

	const registry = (tool: Partial): Tool =>
		hive
			? { ...tool, scope: 'hive', group: 'survey' }
			: { ...tool, scope: 'hive', group: 'survey', status: 'pending', value: NO_HIVE };

	const database = (tool: Partial): Tool =>
		sqlite
			? { ...tool, scope: 'sqlite', group: 'survey' }
			: { ...tool, scope: 'sqlite', group: 'survey', status: 'pending', value: NO_SQLITE };

	const network = (tool: Partial): Tool =>
		pcap
			? { ...tool, scope: 'pcap', group: 'survey' }
			: { ...tool, scope: 'pcap', group: 'survey', status: 'pending', value: NO_PCAP };

	const sound = (tool: Partial, group: ToolGroup = 'cuttlefish', reads = heard): Tool =>
		reads
			? { ...tool, scope: 'audio', group }
			: {
					...tool,
					scope: 'audio',
					group,
					status: 'pending',
					value: heard ? 'not a WAV file' : NO_AUDIO
				};

	return [
		{
			id: 'flags',
			name: 'Flag scan',
			measures: 'Looks for flag{...} text in the file',
			scope: 'bytes',
			group: 'survey',
			status: credible.length ? 'hit' : 'clear',
			value: credible.length
				? `${credible.length} candidate${credible.length === 1 ? '' : 's'}`
				: 'none in readable data'
		},
		archive({
			id: 'archive',
			name: 'Archive entries',
			measures: "Reads a ZIP's headers and directory, and reports where they disagree",
			status: zip && archiveOdd(zip) ? 'hit' : 'clear',
			value: zip ? archiveNote(zip) : ''
		}),
		pdfTool({
			id: 'pdf',
			name: 'PDF structure',
			measures: 'Finds every object in a PDF and reports what the cross-reference table leaves out',
			status: pdf && pdfOdd(pdf) ? 'hit' : 'clear',
			value: pdf ? pdfNote(pdf) : ''
		}),
		registry({
			id: 'hive',
			name: 'Registry hive',
			measures: 'Reads which USB devices a Windows registry hive remembers, and when',
			status: hive && hive.devices.length > 0 ? 'hit' : 'clear',
			value: hive ? hiveNote(hive) : ''
		}),
		database({
			id: 'sqlite',
			name: 'SQLite database',
			measures: 'Reads tables and rows, including deleted rows still in the file',
			status: sqlite && sqliteOdd(sqlite) ? 'hit' : 'clear',
			value: sqlite ? sqliteNote(sqlite) : ''
		}),
		network({
			id: 'pcap',
			name: 'Network capture',
			measures: 'Reads a packet capture, rebuilds its streams and writes out USB typing',
			status: pcap && pcapOdd(pcap) ? 'hit' : 'clear',
			value: pcap ? pcapNote(pcap) : ''
		}),
		executable({
			id: 'binary',
			name: 'Binary structure',
			measures: "Reads an ELF or PE's sections, imports and declared protections",
			status: binary && binaryWeak(binary) ? 'hit' : 'clear',
			value: binary ? binaryNote(binary) : ''
		}),
		{
			id: 'magic',
			name: 'Embedded files',
			measures: 'Finds files inside this one and lets you save them',
			scope: 'bytes',
			group: 'survey',
			status: embedded.length || survey.shifted ? 'hit' : 'clear',
			value: survey.shifted
				? `${survey.shifted.label}, bits moved`
				: embedded.length
					? `${embedded.length.toLocaleString()}${survey.magicOmitted ? '+' : ''} to extract`
					: 'none'
		},
		{
			id: 'gif',
			name: 'GIF frames',
			measures: 'Checks every frame, and the differences between them, for hidden bits',
			scope: 'gif',
			group: 'cuttlefish',
			status: gifFrameStatus(gif),
			value: gifFrameValue(gif, nested)
		},
		pixel({
			id: 'lsb',
			name: 'LSB sweep',
			measures: 'Tries each channel, bit and bit order for hidden data',
			status: sweepHits ? 'hit' : sweep ? 'clear' : 'pending',
			value: sweepHits
				? `${sweepHits} of ${sweep?.combinations} combinations`
				: sweep
					? `${sweep.combinations} swept, none carried data`
					: 'pixels unavailable'
		}),
		pixel({
			id: 'chi',
			name: 'Chi-square attack',
			measures: 'Statistical test for a hidden payload',
			status: chiStands(chi, rs) ? 'hit' : chi?.detected ? 'ready' : chi ? 'clear' : 'pending',
			value: chiStands(chi, rs)
				? `${(chi!.embeddedFraction * 100).toFixed(0)}% embedded`
				: chi?.detected
					? 'fits, but RS disagrees'
					: chi
						? `peak p ${chi.peakProbability.toFixed(2)}`
						: 'pixels unavailable'
		}),
		pixel({
			id: 'rs',
			name: 'RS analysis',
			measures: 'A second estimate of how much is hidden',
			status: rs?.detected ? 'hit' : rs?.reliable ? 'clear' : rs ? 'ready' : 'pending',
			value: rs?.detected
				? `${(rs.rate * 100).toFixed(0)}% of low bits`
				: rs?.reliable
					? 'nothing in the low bits'
					: rs
						? 'no fit on this image'
						: 'pixels unavailable'
		}),
		pixel({
			id: 'planes',
			name: 'Bit-plane wall',
			measures: 'Shows each layer of bits as a picture',
			status: found.hiddenRows ? 'hit' : wall ? 'ready' : 'pending',
			value: found.hiddenRows
				? `${(found.hiddenRows.held - found.hiddenRows.declared).toLocaleString()} rows hidden`
				: wall
					? `${wall.planes.length} planes`
					: 'pixels unavailable'
		}),
		{
			id: 'aes',
			name: 'AES decrypt',
			measures: 'Runs AES-CBC on a key and payload in the file, and opens Group Policy passwords',
			scope: 'bytes',
			group: 'cuttlefish',
			status: aes.length ? 'hit' : 'clear',
			value: aes.length ? `${aes.length} decrypted` : 'no key and payload found'
		},
		{
			id: 'exif',
			name: 'Metadata',
			measures: 'Camera details and notes saved with the photo',
			scope: 'bytes',
			group: 'survey',
			status: writtenFields.length ? 'hit' : survey.exif?.length ? 'ready' : 'clear',
			value: writtenFields.length
				? `${writtenFields.length} written field${writtenFields.length === 1 ? '' : 's'}`
				: survey.exif?.length
					? `${survey.exif.length} fields`
					: 'none'
		},
		{
			id: 'jpeg',
			name: 'JPEG segments',
			measures: 'Lists every segment of a JPEG',
			scope: 'bytes',
			group: 'survey',
			status:
				survey.jpegComments.length || survey.jpegTrailing ? 'hit' : jpegish ? 'ready' : 'clear',
			value: survey.jpegComments.length
				? `${survey.jpegComments.length} comment${survey.jpegComments.length === 1 ? '' : 's'}`
				: survey.jpegTrailing
					? `${survey.jpegTrailing.length.toLocaleString()} bytes past EOI`
					: jpegish
						? `${survey.jpegSegments.length} segment${survey.jpegSegments.length === 1 ? '' : 's'}`
						: 'not a JPEG'
		},
		coefficient({
			id: 'jsteg',
			name: 'JSteg sweep',
			measures: "Reads hidden bits from a JPEG's compressed coefficients",
			status: jpegHits ? 'hit' : jpeg ? 'clear' : 'pending',
			value: jpegHits
				? `${jpegHits} of ${jpeg?.combinations} combinations`
				: jpeg
					? `${jpeg.combinations} swept, none carried data`
					: 'coefficients unreadable'
		}),
		coefficient({
			id: 'jpeg-chi',
			name: 'Coefficient statistics',
			measures: 'Statistical test on a JPEG, plus the value counts',
			status: jpeg?.chi.detected ? 'hit' : jpeg ? 'ready' : 'pending',
			value: jpeg?.chi.detected
				? `${(jpeg.chi.embeddedFraction * 100).toFixed(0)}% embedded`
				: jpeg
					? `${jpeg.blocks.toLocaleString()} blocks over ${jpeg.scans} scan${jpeg.scans === 1 ? '' : 's'}`
					: 'coefficients unreadable'
		}),
		sound({
			id: 'spectrogram',
			name: 'Spectrogram & tones',
			measures: 'Draws the sound and reads Morse or DTMF tones',
			status: audio?.tones?.length ? 'hit' : spectrogram ? 'ready' : 'pending',
			value: audio?.tones?.length
				? audio.tones!.map((tone) => `${tone.kind}: ${tone.decoded}`).join(' · ')
				: spectrogram
					? `${spectrogram.seconds.toFixed(1)}s up to ${(spectrogram.maxFrequency / 1000).toFixed(1)} kHz`
					: (audioError ?? 'the clip is too short to draw')
		}),
		sound({
			id: 'audio-lsb',
			name: 'Audio LSB sweep',
			measures: 'Tries each channel, bit and bit order across the samples',
			status: audioHits ? 'hit' : audio?.combinations ? 'clear' : 'pending',
			value: audioHits
				? `${audioHits} of ${audio?.combinations} combinations`
				: audio?.combinations === 0
					? 'low bits not read'
					: audio
						? `${audio.combinations} swept, none carried data`
						: 'samples unreadable'
		}),
		sound(
			{
				id: 'riff',
				name: 'RIFF chunks',
				measures: 'Lists every chunk in a WAV file',
				status: wavText || wav?.trailing ? 'hit' : 'ready',
				value: wavText
					? `${wavText} text ${wavText === 1 ? 'string' : 'strings'}`
					: wav?.trailing
						? `${wav.trailing.length.toLocaleString()} bytes past the end`
						: `${wav?.chunks.length} chunk${wav?.chunks.length === 1 ? '' : 's'}`
			},
			'survey',
			wav !== null
		),
		{
			id: 'entropy',
			name: 'Entropy window',
			measures: 'Finds compressed or encrypted regions',
			scope: 'bytes',
			group: 'survey',
			status: 'ready',
			value: `peak ${peakEntropy.toFixed(2)} of 8`
		},
		png({
			id: 'trailing',
			name: 'Post-IEND data',
			measures: 'Extra bytes stuck on the end of the file',
			status: structure?.trailing ? 'hit' : 'clear',
			value: structure?.trailing ? `${structure.trailing.length.toLocaleString()} bytes` : 'none'
		}),
		png({
			id: 'text',
			name: 'Text chunks',
			measures: 'Comments and labels saved inside the image',
			status: textTotal ? 'hit' : 'clear',
			value: textTotal ? `${textTotal.toLocaleString()} found` : 'none'
		}),
		png(
			{
				id: 'palette',
				name: 'Palette',
				measures: 'Repeated colours that carry hidden bits',
				// A duplicated colour is capacity, not a finding. Only a readable
				// payload out of the index choices counts as a hit.
				status: paletteHits ? 'hit' : duplicateColours || structure?.palette ? 'ready' : 'clear',
				value: paletteHits
					? `${paletteHits} of ${paletteStego?.combinations} combinations`
					: duplicateColours
						? `${duplicateColours} duplicated, nothing read`
						: structure?.palette
							? `${structure.palette.entries} colours`
							: 'not an indexed image'
			},
			'cuttlefish'
		),
		png({
			id: 'crc',
			name: 'Chunk CRC',
			measures: 'Checks each PNG chunk against its own checksum',
			status: badCrc ? 'hit' : 'clear',
			value: badCrc
				? `${badCrc} mismatch${badCrc === 1 ? '' : 'es'}`
				: chunkTotal > chunksListed
					? `first ${chunksListed.toLocaleString()} valid`
					: 'all valid'
		}),
		png({
			id: 'chunks',
			name: 'Chunk walk',
			measures: 'Lists every chunk in a PNG',
			status: headerBroken || !ended ? 'hit' : 'ready',
			value: headerBroken
				? 'header unreadable'
				: !ended
					? 'no IEND, cut short'
					: `${chunkTotal.toLocaleString()} chunk${chunkTotal === 1 ? '' : 's'}`
		}),
		{
			id: 'strings',
			name: 'Readable text',
			measures: 'Finds ASCII and UTF-16 text anywhere in the file',
			scope: 'bytes',
			group: 'survey',
			status: 'ready',
			value: survey.strings.wide
				? `${survey.strings.total.toLocaleString()}, ${survey.strings.wide} wide`
				: survey.strings.total.toLocaleString()
		},
		pixel({
			id: 'pixels',
			name: 'Pixel decode',
			measures: 'Reads exact pixel values without altering them',
			status: 'ready',
			value: 'verified'
		})
	];
}

function gifFrameStatus(gif: GifAnalysis | null): ToolStatus {
	if (!gif) return 'pending';
	if (gif.error) return 'clear';
	if (gif.sources.length === 0) return 'clear';
	if (
		gif.sources.some((s) => s.lsb.candidates.length > 0 || chiStands(s.chi, s.rs) || s.rs?.detected)
	)
		return 'hit';
	return 'clear';
}

function gifFrameValue(gif: GifAnalysis | null, nested: NestedAnalysis | null): string {
	if (!gif) return 'not a GIF';
	if (gif.error) return `error: ${gif.error}`;
	if (gif.sources.length === 0) return 'no frames analysed';
	const frames = gif.sources.filter((s) => s.kind === 'frame').length;
	const diffs = gif.sources.filter((s) => s.kind === 'difference').length;
	let msg = `${frames} frame${frames === 1 ? '' : 's'} analysed`;
	if (diffs > 0) msg += `, ${diffs} difference${diffs === 1 ? '' : 's'} checked`;
	if (gif.capped) msg += ' · capped';
	if (nestedCapped(nested)) msg += ' · walk capped';
	return msg;
}

/** Named so the rack shows the whole instrument, not only the parts that work.
 *  Empty when everything the rack currently advertises has shipped. */
export const PLANNED: Tool[] = [];

const NO_FILE: Survey = {
	size: 0,
	format: null,
	flags: [],
	magic: [],
	exif: null,
	jpegSegments: [],
	jpegComments: [],
	jpegTrailing: null,
	strings: { total: 0, wide: 0, sample: [] },
	entropy: { window: 0, values: [] }
};

/** The rack before any file has been read, so the start page can list it. */
export const RACK_OVERVIEW: Tool[] = tools({ survey: NO_FILE });

/** What Mantis tries on a pasted string. Mantis has no rack of its own, so this
 *  list has to be kept true by hand. */
export const MANTIS_TOOLS: [string, string][] = [
	['Encoding peeler', 'Unwraps base64, hex, morse and more, layer by layer, through gzip and zlib'],
	['Hidden text', 'Reads zero-width characters, Unicode tags and spaces at the ends of lines'],
	['Caesar and rotations', 'Tries every shift and keeps the one that reads'],
	['XOR', 'Recovers single-byte and repeating keys'],
	['Vigenère and autokey', 'Works out the key and its length from the text'],
	['Affine and Hill', 'Tries every key that can be undone'],
	['Transposition', 'Puts rail fence and columnar text back in order'],
	['Substitution', 'Climbs towards the alphabet using a model of English'],
	['Hash identifier', 'Names every format a hash could be'],
	['RSA', 'Breaks badly built keys: small exponent, close or shared primes, small private exponent']
];
