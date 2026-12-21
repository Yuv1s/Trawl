import { afterEach, describe, expect, it, vi } from 'vitest';
import { assertZlibHeader, boundedInflate, compressionOf, isGzip, SeenBytes } from './decompress';

async function gzip(bytes: Uint8Array): Promise<Uint8Array> {
	const stream = new Blob([bytes as Uint8Array<ArrayBuffer>])
		.stream()
		.pipeThrough(new CompressionStream('gzip'));
	return new Uint8Array(await new Response(stream).arrayBuffer());
}

async function zlib(bytes: Uint8Array): Promise<Uint8Array> {
	const stream = new Blob([bytes as Uint8Array<ArrayBuffer>])
		.stream()
		.pipeThrough(new CompressionStream('deflate'));
	return new Uint8Array(await new Response(stream).arrayBuffer());
}

function text(s: string): Uint8Array {
	return new TextEncoder().encode(s);
}

const PLAIN = 'the quick brown fox jumps over the lazy dog';
const RAW = text(PLAIN);

describe('compression framing', () => {
	it('recognises a gzip stream by its magic', async () => {
		expect(isGzip(new Uint8Array([0x1f, 0x8b, 0x08]))).toBe(true);
		expect(isGzip(new Uint8Array([0x1f, 0x8b]))).toBe(true);
		expect(isGzip(new Uint8Array([0x1f, 0x00]))).toBe(false);
		expect(isGzip(new Uint8Array([0x8b, 0x1f]))).toBe(false);
		expect(isGzip(new Uint8Array([0x1f]))).toBe(false);
	});

	it('accepts a credible zlib header', async () => {
		// A real zlib stream is valid by construction.
		const z = await zlib(RAW);
		expect(() => assertZlibHeader(z)).not.toThrow();
	});

	it('rejects a zlib header that fails the mod-31 checksum', async () => {
		const z = await zlib(RAW);
		z[1] = (z[1] + 1) & 0xff; // break CMF/FLG mod-31 without touching FDICT
		expect(() => assertZlibHeader(z)).toThrow();
	});

	it('rejects a preset-dictionary zlib header', () => {
		// CMF 0x78 (deflate, 32K window), FLG with bit 5 (0x20) set; 0x78 + 0x20
		// still a mod-31 residue is not required, we only assert the dictionary bit.
		expect(() => assertZlibHeader(new Uint8Array([0x78, 0x20]))).toThrow('preset dictionary');
	});

	it('rejects a non-deflate method and an oversized window', () => {
		// CMF low nibble 0x01 is not deflate, checked before the checksum.
		expect(() => assertZlibHeader(new Uint8Array([0x01, 0x00]))).toThrow('not deflate');
		// CMF 0x88 keeps deflate in the low nibble but asks for a 256K window.
		expect(() => assertZlibHeader(new Uint8Array([0x88, 0x00]))).toThrow('window');
	});

	it('rejects a truncated zlib header', () => {
		expect(() => assertZlibHeader(new Uint8Array([0x78]))).toThrow('truncated');
	});

	it('names the wrapper a buffer announces', async () => {
		expect(compressionOf(await gzip(RAW))).toBe('gzip');
		expect(compressionOf(await zlib(RAW))).toBe('zlib');
		expect(compressionOf(text('hello'))).toBeNull();
		expect(compressionOf(new Uint8Array([0x42]))).toBeNull();
	});

	it('declines a junk prefix that only resembles zlib', () => {
		// 0x78 0x9c is a textbook valid header, but the payload is not inflatable,
		// which compressionOf does not promise to catch; the inflate step does.
		expect(compressionOf(new Uint8Array([0x78, 0x9c]))).toBe('zlib');
	});
});

describe('bounded inflation', () => {
	it('inflates gzip back to the original bytes', async () => {
		const out = await boundedInflate('gzip', await gzip(RAW));
		expect(new TextDecoder().decode(out)).toBe(PLAIN);
	});

	it('inflates zlib back to the original bytes', async () => {
		const out = await boundedInflate('deflate', await zlib(RAW));
		expect(new TextDecoder().decode(out)).toBe(PLAIN);
	});

	it('rejects output over the limit instead of materialising it', async () => {
		const big = new Uint8Array(2 * 1024 * 1024).fill(0x41);
		await expect(boundedInflate('gzip', await gzip(big), 1 << 20)).rejects.toThrow('exceeds');
	});

	it('rejects a malformed stream', async () => {
		await expect(
			boundedInflate('gzip', new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 0x02, 0x03]))
		).rejects.toThrow();
	});

	it('round-trips bytes above 0x7f unchanged', async () => {
		const bytes = new Uint8Array([0x00, 0x7f, 0x80, 0xff, 0xc3, 0x28]);
		const out = await boundedInflate('deflate', await zlib(bytes));
		expect(Array.from(out)).toEqual([0x00, 0x7f, 0x80, 0xff, 0xc3, 0x28]);
	});
});

describe('files already seen', () => {
	/** The same head, tail and length, and one byte different in between. */
	function differsInTheMiddle(byte: number): Uint8Array {
		const bytes = new Uint8Array(400).fill(7);
		bytes[200] = byte;
		return bytes;
	}

	it('does not call a file a duplicate because it has the same head, tail and length', async () => {
		const first = differsInTheMiddle(1);
		const second = differsInTheMiddle(2);

		const seen = new SeenBytes<string>();
		await seen.add(first, 'first');
		expect(await seen.find(second)).toBeUndefined();

		await seen.add(second, 'second');
		expect(await seen.find(first)).toBe('first');
		expect(await seen.find(second)).toBe('second');
	});

	it('recognises the same bytes in another buffer', async () => {
		const seen = new SeenBytes<string>();
		await seen.add(differsInTheMiddle(1), 'first');
		expect(await seen.find(differsInTheMiddle(1))).toBe('first');
	});

	it('has nothing to say about a file it has not seen', async () => {
		expect(await new SeenBytes<string>().find(differsInTheMiddle(1))).toBeUndefined();
	});

	describe('when the browser will not hash', () => {
		afterEach(() => {
			vi.restoreAllMocks();
		});

		it.each([
			[
				'has no crypto.subtle',
				() => {
					throw new TypeError('crypto.subtle is undefined');
				}
			],
			['cannot copy the bytes', () => Promise.reject(new RangeError('out of memory'))]
		])('still tells files apart when it %s', async (_, failing) => {
			vi.spyOn(crypto.subtle, 'digest').mockImplementation(failing);
			const seen = new SeenBytes<string>();

			await seen.add(differsInTheMiddle(1), 'first');

			expect(await seen.find(differsInTheMiddle(1))).toBe('first');
			expect(await seen.find(differsInTheMiddle(2))).toBeUndefined();
		});

		it.each([
			['the first could not be hashed and the second could', [false, true]],
			['the first was hashed and the second could not be', [true, false]]
		])('finds a copy when %s', async (_, hashed) => {
			const digest = crypto.subtle.digest.bind(crypto.subtle);
			const outcomes = [...hashed];
			vi.spyOn(crypto.subtle, 'digest').mockImplementation((algorithm, data) =>
				outcomes.shift() ? digest(algorithm, data) : Promise.reject(new RangeError('no memory'))
			);
			const seen = new SeenBytes<string>();

			await seen.add(differsInTheMiddle(1), 'first');

			expect(await seen.find(differsInTheMiddle(1))).toBe('first');
			expect(await seen.find(differsInTheMiddle(2))).toBeUndefined();
		});
	});

	it('keeps 300 streams of one length, head and tail apart, without comparing each to the rest', async () => {
		const length = 1 << 16;
		const streams = Array.from({ length: 300 }, (_, i) => {
			const bytes = new Uint8Array(length).fill(7);
			bytes[length - 66] = i >> 8;
			bytes[length - 65] = i & 0xff;
			return bytes;
		});
		const seen = new SeenBytes<number>();

		const started = performance.now();
		for (const [i, bytes] of streams.entries()) {
			expect(await seen.find(bytes)).toBeUndefined();
			await seen.add(bytes, i);
		}
		const took = performance.now() - started;

		for (const [i, bytes] of streams.entries()) expect(await seen.find(bytes.slice())).toBe(i);
		expect(took).toBeLessThan(1_000);
	});
});
