/**
 * Compression framing and bounded decompression for what a person pastes in, shared by
 * the analysis worker and its tests. The platform's DecompressionStream does the inflate
 * here; this module decides which wrapper a buffer carries, validates its header, and
 * stops a stream once its output crosses a budget instead of materializing a
 * decompression bomb in memory.
 *
 * It is all or nothing, because the platform is: an errored stream discards whatever it
 * had not yet handed over. A file's own streams go through trawl-core's inflate instead,
 * which keeps what came before the damage.
 */

export const DECOMPRESS_LIMIT = 1 << 20; // 1 MiB per stream by default

export type CompressionKind = 'gzip' | 'zlib' | null;

/** A gzip stream announces itself with the 0x1f 0x8b magic. */
export function isGzip(bytes: Uint8Array): boolean {
	return bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;
}

/**
 * Throws if `bytes` is not a well-formed zlib header the browser can inflate.
 *
 * CMF: compression method must be deflate (low nibble 0x08) and the window
 * must fit the platform's 32 KiB limit (high nibble <= 0x07). FLG bit 5 means
 * a preset dictionary, which the platform cannot supply. CMF and FLG together
 * must satisfy the mod-31 check.
 */
export function assertZlibHeader(bytes: Uint8Array): void {
	if (bytes.length < 2) throw new Error('zlib header truncated');
	const cmf = bytes[0];
	const flg = bytes[1];
	if ((cmf & 0x0f) !== 0x08) throw new Error('zlib: not deflate');
	if ((cmf & 0xf0) > 0x70) throw new Error('zlib: window too large');
	if ((flg & 0x20) !== 0) throw new Error('zlib: preset dictionary not supported');
	if ((cmf * 256 + flg) % 31 !== 0) throw new Error('zlib: CMF/FLG checksum failed');
}

/** Which wrapper the head of `bytes` credibly announces, if any. */
export function compressionOf(bytes: Uint8Array): CompressionKind {
	if (isGzip(bytes)) return 'gzip';
	if (bytes.length >= 2) {
		try {
			assertZlibHeader(bytes);
			return 'zlib';
		} catch {
			return null;
		}
	}
	return null;
}

/**
 * Bounded inflate. Rejects output larger than `limit`. The 'deflate' format
 * expects the zlib wrapper, matching what `compressionOf` reports as zlib.
 */
export async function boundedInflate(
	format: 'gzip' | 'deflate' | 'deflate-raw',
	bytes: Uint8Array,
	limit = DECOMPRESS_LIMIT
): Promise<Uint8Array> {
	const reader = new Blob([bytes as Uint8Array<ArrayBuffer>])
		.stream()
		.pipeThrough(new DecompressionStream(format))
		.getReader();
	const chunks: Uint8Array[] = [];
	let length = 0;

	try {
		while (true) {
			const { done, value } = await reader.read();
			if (done) break;
			length += value.length;
			if (length > limit) {
				await reader.cancel(`${format} output exceeds limit`);
				throw new Error(`${format} output exceeds limit`);
			}
			chunks.push(value);
		}
	} finally {
		reader.releaseLock();
	}

	const out = new Uint8Array(length);
	let at = 0;
	for (const chunk of chunks) {
		out.set(chunk, at);
		at += chunk.length;
	}
	return out;
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
	if (a.length !== b.length) return false;
	for (let i = 0; i < a.length; i += 1) {
		if (a[i] !== b[i]) return false;
	}
	return true;
}

type Seen<T> = { bytes: Uint8Array; label: T; hashed: boolean };

/** Digests by buffer, shared, so a buffer checked in two sets is hashed once. */
const digests = new WeakMap<Uint8Array, Promise<string | null>>();

function digestOf(bytes: Uint8Array): Promise<string | null> {
	let digest = digests.get(bytes);
	if (!digest) {
		digest = Promise.resolve()
			.then(() => crypto.subtle.digest('SHA-256', bytes as Uint8Array<ArrayBuffer>))
			.then(
				(hash) => String.fromCharCode(...new Uint8Array(hash)),
				() => null
			);
		digests.set(bytes, digest);
	}
	return digest;
}

/**
 * Files already seen, each with a label to report it by.
 *
 * Keyed on a SHA-256 of the whole content, worked out once per buffer, and compared in
 * full on a matching digest. A key built from the length, head and tail let a file pack
 * hundreds of streams into one bucket and force a full compare of each against the rest.
 * `crypto.subtle.digest` copies what it hashes, so a caller keeps big buffers out. Where it is
 * missing (a page served over plain http) or fails, a buffer is compared in full with every one
 * of its length, and one that could not be hashed is compared with every one of its length that
 * could: the answer stays right whichever way the hashing went, and only gets slower.
 */
export class SeenBytes<T> {
	private readonly byDigest = new Map<string, Seen<T>[]>();
	private readonly byLength = new Map<number, Seen<T>[]>();

	async find(bytes: Uint8Array): Promise<T | undefined> {
		const key = await digestOf(bytes);
		const same = (seen: Seen<T>) => sameBytes(seen.bytes, bytes);
		const ofLength = this.byLength.get(bytes.length);
		if (key === null) return ofLength?.find(same)?.label;
		return (
			this.byDigest.get(key)?.find(same) ?? ofLength?.find((seen) => !seen.hashed && same(seen))
		)?.label;
	}

	async add(bytes: Uint8Array, label: T): Promise<void> {
		const key = await digestOf(bytes);
		const seen = { bytes, label, hashed: key !== null };
		const push = <K>(map: Map<K, Seen<T>[]>, at: K) => {
			const bucket = map.get(at);
			if (bucket) bucket.push(seen);
			else map.set(at, [seen]);
		};
		push(this.byLength, bytes.length);
		if (key !== null) push(this.byDigest, key);
	}
}
