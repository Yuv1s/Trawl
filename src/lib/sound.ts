import { encodeWavPcm16 } from '$lib/tour/wav-encode';
import type { Sound } from '$lib/worker/protocol';

/** Ten minutes of 48 kHz stereo. More is a quarter of a gigabyte before it is even looked at. */
const SAMPLES_READ = 600 * 48_000 * 2;

/** What is decoded first, to learn how much sound the file packs into a byte. */
const FIRST_BYTES = 1 << 14;

// shortcut: a file crafted to fall silent partway can still decode to far more than SAMPLES_READ
// in one step, count the samples in its frame headers first if that ever closes a tab
/** The most a step grows by, since quiet packs far tighter than what came before it. */
const GROWTH = 4;

/** Whether a file opens like FLAC, Ogg or MP3. The worker has the final say on what it is. */
function opensLikeSound(head: Uint8Array): boolean {
	const magic = String.fromCharCode(...head.subarray(0, 4));
	return (
		magic === 'fLaC' ||
		magic === 'OggS' ||
		magic.startsWith('ID3') ||
		(head[0] === 0xff && (head[1] & 0xe6) === 0xe2)
	);
}

/** The rate and depth a FLAC states in its first block, or null for any other file. */
function flacInfo(bytes: Uint8Array): { rate: number; bits: number } | null {
	if (bytes.length < 42 || String.fromCharCode(...bytes.subarray(0, 4)) !== 'fLaC') return null;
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
		return { error: 'this browser could not decode the sound' };
	}
}

async function decode(file: ArrayBuffer): Promise<Sound | null> {
	const bytes = new Uint8Array(file);
	if (!opensLikeSound(bytes)) return null;

	const flac = flacInfo(bytes);
	// At any rate but its own a sound is resampled, and its low bits go.
	const ownRate = flac !== null && flac.rate >= 8000 && flac.rate <= 96_000;
	// shortcut: 48 kHz is the most MP3 and Opus hold, read Vorbis's own rate if one goes higher
	const rate = ownRate ? flac.rate : 48_000;

	let size = Math.min(FIRST_BYTES, bytes.length);
	let decoded: AudioBuffer | null = null;
	let read = 0;
	for (;;) {
		let grow = GROWTH;
		try {
			// Decoding takes the buffer it is given, and the worker still needs the file.
			const part = await new OfflineAudioContext(1, 1, rate).decodeAudioData(file.slice(0, size));
			decoded = part;
			read = size;
			grow = Math.min(GROWTH, SAMPLES_READ / (part.length * part.numberOfChannels || 1));
		} catch {
			// A picture in the tags can fill the first step, so only the whole file is a verdict.
			if (size === bytes.length) break;
		}
		// Every step decodes again from the start, so close is enough, unless the next is the last.
		const last = size * 1.5 >= bytes.length;
		if (size === bytes.length || grow <= (last ? 1 : 1.05)) break;
		size = Math.min(bytes.length, Math.ceil(size * Math.max(1.5, grow)));
	}
	if (!decoded?.length) return { error: 'this browser could not decode the sound' };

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
		exact: ownRate && flac.bits === 16,
		cutAt: read < bytes.length || frames < decoded.length ? frames / rate : null
	};
}
