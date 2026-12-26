import { encodeWavPcm16 } from '$lib/tour/wav-encode';
import type { Sound } from '$lib/worker/protocol';

/** Ten minutes of 48 kHz stereo. More is a quarter of a gigabyte before it is even looked at. */
const SAMPLES_READ = 600 * 48_000 * 2;

/** Frames and packets counted before giving up. A sound that needs more was built to stall. */
const PIECES_READ = 2_000_000;

const UNDECODED = 'this browser could not decode the sound';

/** Kilobits a second a frame of layer 3, 2 or 1 can have, in MPEG 1 and in the lower rates of MPEG 2. */
const HALF_RATES = [8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];
const RATES = {
	full: [
		[32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320],
		[32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384],
		[32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448]
	],
	half: [HALF_RATES, HALF_RATES, [32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256]]
};

/** How many samples the next piece of a sound holds, and where that piece starts. */
type Piece = { at: number; samples: number };

const starts = (bytes: Uint8Array, magic: string, at = 0) =>
	[...magic].every((letter, i) => bytes[at + i] === letter.charCodeAt(0));

const word = (bytes: Uint8Array, at: number) =>
	at + 4 > bytes.length ? 0 : new DataView(bytes.buffer, bytes.byteOffset).getUint32(at, true);

/** Samples in the FLAC frame at `at` over all its channels, or 0 if its header does not check. */
function flacFrame(bytes: Uint8Array, at: number): number {
	const [size, rate, layout] = [bytes[at + 2] >> 4, bytes[at + 2] & 15, bytes[at + 3] >> 4];
	const lead = Math.clz32(~(bytes[at + 4] << 24));
	const wide = at + 4 + Math.max(1, lead);
	const sizeBytes = size === 6 ? 1 : size === 7 ? 2 : 0;
	const end = wide + sizeBytes + (rate === 12 ? 1 : rate === 13 || rate === 14 ? 2 : 0);
	if (size === 0 || end >= bytes.length) return 0;

	let crc = 0;
	for (let i = at; i < end; i++) {
		crc ^= bytes[i];
		for (let bit = 0; bit < 8; bit++) crc = ((crc << 1) ^ (crc & 0x80 ? 7 : 0)) & 0xff;
	}
	if (crc !== bytes[end]) return 0;

	let block = size === 1 ? 192 : size < 6 ? 576 << (size - 2) : 256 << (size - 8);
	if (size === 6) block = bytes[wide] + 1;
	if (size === 7) block = bytes[wide] * 256 + bytes[wide + 1] + 1;
	return block * (layout < 8 ? layout + 1 : 2);
}

const flacSync = (bytes: Uint8Array, at: number) =>
	bytes[at] === 0xff && (bytes[at + 1] & 0xfe) === 0xf8;

function* flacPieces(bytes: Uint8Array, scale: number): Generator<Piece> {
	let at = 4;
	for (let last = false; !last && at + 4 <= bytes.length;) {
		last = bytes[at] >= 0x80;
		at += 4 + bytes[at + 1] * 65536 + bytes[at + 2] * 256 + bytes[at + 3];
	}
	for (at = bytes.indexOf(0xff, at); at >= 0; at = bytes.indexOf(0xff, at + 1)) {
		if (flacSync(bytes, at)) yield { at, samples: flacFrame(bytes, at) * scale };
	}
}

/** Samples in an Opus packet, for one channel, from its first two bytes, or 0 past the 120 ms one can hold. */
function opusPacket(first: number, second: number): number {
	const mode = first >> 3;
	const long = mode < 12 ? [480, 960, 1920, 2880] : mode < 16 ? [480, 960] : [120, 240, 480, 960];
	const frames = [1, 2, 2, second & 63][first & 3];
	const samples = long[mode & (long.length - 1)] * frames;
	return samples <= 5760 ? samples : 0;
}

function* oggPieces(bytes: Uint8Array): Generator<Piece> {
	/** The most a packet of each codec can hold, over all streams, as a decoder can keep the first. */
	const most = { opus: 0, vorbis: 0, flac: 0 };
	const streams = new Set<number>();
	// A decoder drops a page that does not check and reads on inside it, so every page counts,
	// even one another page claims to hold.
	for (let page = 0; page >= 0; page = bytes.indexOf(0x4f, page + 1)) {
		if (bytes[page + 1] !== 0x67 || !starts(bytes, 'OggS', page) || page + 27 > bytes.length)
			continue;
		yield { at: page, samples: 0 };
		const serial = word(bytes, page + 14);
		const lengths = bytes.subarray(page + 27, page + 27 + bytes[page + 26]);
		let at = page + 27 + bytes[page + 26];
		let fresh = !(bytes[page + 5] & 1);
		const opens = (magic: string) => starts(bytes, magic, at);
		const [opus, vorbis, flac] = ['OpusHead', '\x01vorbis', '\x7fFLAC'].map(opens);
		if (bytes[page + 5] & 2 || !streams.has(serial)) {
			// Any other codec could be sound this does not count, unless it is one of these.
			if (!opus && !vorbis && !flac && !opens('\x80theora') && !opens('fishead\0'))
				throw new Error('an Ogg codec this does not count');
			streams.add(serial);
		}
		if (opus) most.opus = Math.max(most.opus, bytes[at + 9] || 0);
		if (vorbis) {
			// shortcut: counts every block as a long one, so a sound with many short ones is cut
			// early, read the modes in the setup header if that matters
			const block = 2 ** (bytes[at + 28] >> 4);
			const samples = (block / 2) * bytes[at + 11] * stretch(word(bytes, at + 12));
			most.vorbis = Math.max(most.vorbis, samples || 0);
		}
		if (flac) most.flac = Math.max(most.flac, stretch(flacInfo(bytes.subarray(at + 9))?.rate ?? 0));
		for (const length of lengths) {
			let samples = 0;
			if (fresh && at + 1 < bytes.length)
				samples = Math.max(
					opusPacket(bytes[at], bytes[at + 1]) * most.opus,
					bytes[at] & 1 ? 0 : most.vorbis,
					flacSync(bytes, at) ? flacFrame(bytes, at) * most.flac : 0
				);
			yield { at: page, samples };
			at += length;
			fresh = length < 255;
		}
	}
}

/**
 * The length of the MPEG audio frame at `at` and its samples over all its channels, if one is
 * there. An MP3 decoder reads layers 1 and 2 as well, so an MP3 can go on in either.
 */
function mp3Frame(bytes: Uint8Array, at: number): { length: number; samples: number } | null {
	const kind = bytes[at + 1];
	const layer = 4 - ((kind >> 1) & 3);
	if (bytes[at] !== 0xff || kind < 0xe0 || layer > 3 || at + 4 > bytes.length) return null;
	const version = (kind >> 3) & 3;
	const [rates, layout] = [bytes[at + 2], bytes[at + 3]];
	const kilobits = RATES[version === 3 ? 'full' : 'half'][3 - layer][(rates >> 4) - 1];
	const rate = [44_100, 48_000, 32_000][(rates >> 2) & 3] / [4, NaN, 2, 1][version];
	if (!kilobits || !rate) return null;
	const samples = layer === 1 ? 384 : layer === 3 && version !== 3 ? 576 : 1152;
	const slot = layer === 1 ? 4 : 1;
	return {
		length: (Math.floor((samples * kilobits * 125) / rate / slot) + ((rates >> 1) & 1)) * slot,
		samples: samples * (layout >> 6 === 3 ? 1 : 2) * stretch(rate)
	};
}

const layer3Frame = (bytes: Uint8Array, at: number) =>
	(bytes[at + 1] & 6) === 2 ? mp3Frame(bytes, at) : null;

/**
 * Counts the most that frames which do not overlap can hold. A crafted file can lead any one walk
 * from frame to frame away from the frames a decoder reads, but no walk finds more than this.
 */
function* mp3Pieces(bytes: Uint8Array): Generator<Piece> {
	/** The most held by frames that end at each of the next places, as no frame is this long. */
	const ends = new Float64Array(4096);
	let ended = 0;
	let told = 0;
	for (let at = 0; at < bytes.length; at++) {
		const slot = at % ends.length;
		if (ends[slot] > ended) ended = ends[slot];
		ends[slot] = 0;
		const frame = bytes[at] === 0xff ? mp3Frame(bytes, at) : null;
		if (!frame) continue;
		const held = ended + frame.samples;
		const end = (at + frame.length) % ends.length;
		ends[end] = Math.max(ends[end], held);
		yield { at, samples: Math.max(0, held - told) };
		told = Math.max(told, held);
	}
}

/**
 * Whether three AAC frames follow one another anywhere. A browser takes a file with a run of them
 * for AAC, whatever MP3 frames it also holds, and three in a row do not happen by chance.
 */
function holdsAac(bytes: Uint8Array): boolean {
	for (let start = bytes.indexOf(0xff); start >= 0; start = bytes.indexOf(0xff, start + 1)) {
		let at = start;
		for (let run = 1; bytes[at] === 0xff && (bytes[at + 1] & 0xf6) === 0xf0; run++) {
			if (run === 3) return true;
			const length = ((bytes[at + 3] & 3) << 11) | (bytes[at + 4] << 3) | (bytes[at + 5] >> 5);
			if (length < 7) break;
			at += length;
		}
	}
	return false;
}

/** How many samples one becomes at 48 kHz, or 1 where it is held at a higher rate first. */
const stretch = (rate: number) => Math.max(1, 48_000 / (rate || 1));

/** Where the sound starts, after any tags. */
function soundStart(bytes: Uint8Array): number {
	let at = 0;
	while (starts(bytes, 'ID3', at) && at + 10 <= bytes.length) {
		const size = bytes.subarray(at + 6, at + 10).reduce((sum, byte) => sum * 128 + byte, 0);
		at += 10 + size + (bytes[at + 5] & 0x10 ? 10 : 0);
	}
	// Some taggers leave padding between the tag and the sound.
	while (at > 0 && bytes[at] === 0) at++;
	if (at === 0 || starts(bytes, 'fLaC', at) || starts(bytes, 'OggS', at)) return at;
	for (let i = at; i < at + 65_536; i++) {
		const frame = layer3Frame(bytes, i);
		if (frame && layer3Frame(bytes, i + frame.length)) return i;
	}
	return at;
}

/** An empty ID3 tag, which only sound can follow. */
const TAG = [0x49, 0x44, 0x33, 4, 0, 0, 0, 0, 0, 0];

/**
 * The pieces of a sound and what has to go in front of it, or null for a file that is not one
 * this reads. A browser goes by its own idea of what a file is, and an MP4 can open with any four
 * bytes, so each of these has to open in a way no MP4 can or its count would mean nothing.
 */
function piecesOf(bytes: Uint8Array): { pieces: Iterable<Piece>; lead: number[] } | null {
	const info = flacInfo(bytes);
	if (info)
		return { pieces: flacPieces(bytes, ownRate(info.rate) ? 1 : stretch(info.rate)), lead: [] };
	const first = starts(bytes, 'OggS\0\x02') || starts(bytes, 'OggS\0\x06');
	if (first) return { pieces: oggPieces(bytes), lead: [] };
	// Text in UTF-16 opens the way layer 1 does.
	if (!layer3Frame(bytes, 0)) return null;
	if (holdsAac(bytes)) throw new Error('AAC inside an MP3');
	return { pieces: mp3Pieces(bytes), lead: TAG };
}

/** Whether a FLAC is decoded at the rate it states. */
const ownRate = (rate: number) => rate >= 8000 && rate <= 96_000;

/** The rate and depth a FLAC states in its first block, or null for any other file. */
function flacInfo(bytes: Uint8Array): { rate: number; bits: number } | null {
	const opens = starts(bytes, 'fLaC\0\0\0\x22') || starts(bytes, 'fLaC\x80\0\0\x22');
	if (bytes.length < 42 || !opens) return null;
	const packed = new DataView(bytes.buffer, bytes.byteOffset).getUint32(18);
	return { rate: packed >>> 12, bits: ((packed >>> 4) & 31) + 1 };
}

/**
 * Decodes a compressed sound file with the browser's own decoder, which a worker cannot reach,
 * into a WAV the sound tools read. Null for a file that is not one.
 */
export async function soundOf(file: ArrayBuffer): Promise<Sound | null> {
	try {
		return await decode(file);
	} catch {
		// A long sound can want more memory than there is, and the other tools still have a file.
		return { error: UNDECODED };
	}
}

async function decode(file: ArrayBuffer): Promise<Sound | null> {
	const start = soundStart(new Uint8Array(file));
	const bytes = new Uint8Array(file).subarray(start);
	const sound = piecesOf(bytes);
	if (!sound) return start > 0 ? { error: UNDECODED } : null;

	// A few kilobytes of quiet can decode to gigabytes, so what a file holds is counted from its
	// headers, and the browser is only given as much of it as fits.
	let end = bytes.length;
	let held = 0;
	let read = 0;
	for (const { at, samples } of sound.pieces) {
		if (++read > PIECES_READ) return { error: UNDECODED };
		held += samples;
		if (held <= SAMPLES_READ) continue;
		end = at;
		break;
	}
	if (!held) return { error: UNDECODED };

	const flac = flacInfo(bytes);
	// At any rate but its own a sound is resampled, and its low bits go.
	const own = flac !== null && ownRate(flac.rate);
	// shortcut: 48 kHz is the most MP3 and Opus hold, read Vorbis's own rate if one goes higher
	const rate = own ? flac.rate : 48_000;
	// Decoding takes the buffer it is given, and the worker still needs the file.
	const given = new Uint8Array(sound.lead.length + end);
	given.set(sound.lead);
	given.set(bytes.subarray(0, end), sound.lead.length);
	const decoded = await new OfflineAudioContext(1, 1, rate).decodeAudioData(given.buffer);
	if (!decoded.length) return { error: UNDECODED };

	const channels = decoded.numberOfChannels;
	const frames = Math.min(decoded.length, Math.floor(SAMPLES_READ / channels));
	const samples = new Int16Array(frames * channels);
	for (let channel = 0; channel < channels; channel++) {
		const data = decoded.getChannelData(channel).subarray(0, frames);
		// Browsers divide a 16-bit sample by 32768, or by 32767 above zero. Only the first
		// leaves whole numbers behind.
		const even = data.every((value) => Number.isInteger(value * 32768));
		for (let i = 0; i < frames; i++) {
			const value = Math.round(data[i] * (even || data[i] < 0 ? 32768 : 32767));
			samples[i * channels + channel] = Math.max(-32768, Math.min(32767, value));
		}
	}

	return {
		wav: encodeWavPcm16(rate, channels, samples).buffer as ArrayBuffer,
		exact: own && flac.bits === 16,
		cutAt: end < bytes.length || frames < decoded.length ? frames / rate : null
	};
}
