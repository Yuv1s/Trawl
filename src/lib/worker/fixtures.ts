export const ascii = (text: string) => new TextEncoder().encode(text);

export function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
	const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
	let at = 0;
	for (const part of parts) {
		out.set(part, at);
		at += part.length;
	}
	return out;
}

export async function deflated(
	bytes: Uint8Array,
	format: 'deflate' | 'deflate-raw' | 'gzip' = 'deflate'
): Promise<Uint8Array<ArrayBuffer>> {
	const stream = new Blob([bytes as Uint8Array<ArrayBuffer>])
		.stream()
		.pipeThrough(new CompressionStream(format));
	return new Uint8Array(await new Response(stream).arrayBuffer());
}

/** The same bytes every run, which a compressor can do nothing with. */
export function noise(length: number, seed = 1): Uint8Array<ArrayBuffer> {
	const out = new Uint8Array(length);
	let state = seed;
	for (let i = 0; i < length; i += 1) {
		state ^= state << 13;
		state ^= state >>> 17;
		state ^= state << 5;
		out[i] = state & 0xff;
	}
	return out;
}

export type Put = {
	name: string;
	data: Uint8Array;
	method?: 0 | 8 | 12 | 95 | 99;
	flags?: number;
	crc?: number;
	extra?: Uint8Array;
	/** What the entry holds once opened, where that is not `data.length`. */
	size?: number;
	/** What the local header claims, where it differs from the directory. */
	local?: [compressed: number, uncompressed: number];
	/** What both places claim is stored, where that is not `data.length`. */
	stored?: number;
};

export function littleEndian(...fields: [width: 2 | 4, value: number][]): Uint8Array<ArrayBuffer> {
	const out = new Uint8Array(fields.reduce((total, [width]) => total + width, 0));
	const view = new DataView(out.buffer);
	let at = 0;
	for (const [width, value] of fields) {
		if (width === 2) view.setUint16(at, value, true);
		else view.setUint32(at, value, true);
		at += width;
	}
	return out;
}

/** A ZIP as anything would write it, with room to lie. */
export function zipFile(entries: Put[]): Uint8Array<ArrayBuffer> {
	const locals: Uint8Array[] = [];
	const central: Uint8Array[] = [];
	let offset = 0;

	for (const { name, data, method = 0, size = data.length, local, stored, ...rest } of entries) {
		const { flags = 0, crc = 0, extra = new Uint8Array() } = rest;
		const nameBytes = ascii(name);
		const claimed = stored ?? data.length;
		const [localStored, localSize] = local ?? [claimed, size];
		const header = concat(
			ascii('PK\x03\x04'),
			littleEndian([2, 20], [2, flags], [2, method], [2, 0], [2, 0], [4, crc]),
			littleEndian([4, localStored], [4, localSize], [2, nameBytes.length], [2, extra.length]),
			nameBytes,
			extra,
			data
		);
		central.push(
			concat(
				ascii('PK\x01\x02'),
				littleEndian([2, 20], [2, 20], [2, flags], [2, method], [2, 0], [2, 0], [4, crc]),
				littleEndian(
					[4, claimed],
					[4, size],
					[2, nameBytes.length],
					[2, extra.length],
					[2, 0],
					[2, 0],
					[2, 0]
				),
				littleEndian([4, 0], [4, offset]),
				nameBytes,
				extra
			)
		);
		locals.push(header);
		offset += header.length;
	}

	const directory = concat(...central);
	return concat(
		...locals,
		directory,
		ascii('PK\x05\x06'),
		littleEndian(
			[2, 0],
			[2, 0],
			[2, entries.length],
			[2, entries.length],
			[4, directory.length],
			[4, offset],
			[2, 0]
		)
	);
}

/** An entry compressed, so what it holds is read as the entry and not in the archive's bytes. */
export async function packed(name: string, inside: Uint8Array): Promise<Put> {
	return {
		name,
		data: await deflated(inside, 'deflate-raw'),
		method: 8,
		size: inside.length
	};
}

function crcStep(crc: number, byte: number): number {
	let value = (crc ^ byte) & 0xff;
	for (let bit = 0; bit < 8; bit += 1) value = value & 1 ? 0xedb88320 ^ (value >>> 1) : value >>> 1;
	return ((crc >>> 8) ^ value) >>> 0;
}

const crcOf = (bytes: Uint8Array) => ~bytes.reduce(crcStep, 0xffffffff) >>> 0;

function zipCrypto(password: string, plain: Uint8Array): Uint8Array {
	let [a, b, c] = [0x12345678, 0x23456789, 0x34567890];
	const mix = (byte: number) => {
		a = crcStep(a, byte);
		b = (Math.imul(b + (a & 0xff), 134775813) + 1) >>> 0;
		c = crcStep(c, b >>> 24);
	};
	ascii(password).forEach(mix);
	return plain.map((byte) => {
		const word = (c | 2) & 0xffff;
		mix(byte);
		return byte ^ ((Math.imul(word, word ^ 1) >>> 8) & 0xff);
	});
}

/** AES-256 as WinZip has it: little-endian counter, ten bytes of HMAC on the end. */
async function winZipAes(password: string, plain: Uint8Array, seed: number): Promise<Uint8Array> {
	const salt = noise(16, seed);
	const base = await crypto.subtle.importKey('raw', ascii(password), 'PBKDF2', false, [
		'deriveBits'
	]);
	const derived = new Uint8Array(
		await crypto.subtle.deriveBits(
			{ name: 'PBKDF2', hash: 'SHA-1', salt, iterations: 1000 },
			base,
			66 * 8
		)
	);
	const key = await crypto.subtle.importKey('raw', derived.slice(0, 32), 'AES-CTR', false, [
		'encrypt'
	]);
	const blocks = Array.from({ length: Math.ceil(plain.length / 16) }, async (_, i) => {
		const counter = concat(littleEndian([4, i + 1]), new Uint8Array(12));
		const block = plain.slice(i * 16, i * 16 + 16);
		return new Uint8Array(
			await crypto.subtle.encrypt({ name: 'AES-CTR', counter, length: 64 }, key, block)
		);
	});
	const body = concat(...(await Promise.all(blocks)));
	const mac = await crypto.subtle.importKey(
		'raw',
		derived.slice(32, 64),
		{ name: 'HMAC', hash: 'SHA-1' },
		false,
		['sign']
	);
	const tag = new Uint8Array(await crypto.subtle.sign('HMAC', mac, body)).slice(0, 10);
	return concat(salt, derived.slice(64), body, tag);
}

/** An entry only its password opens. */
export async function locked(
	name: string,
	inside: Uint8Array,
	password: string,
	{ aes = false, deflate = false, seed = 1 } = {}
): Promise<Put> {
	const plain = deflate ? await deflated(inside, 'deflate-raw') : inside;
	const method = deflate ? 8 : 0;
	const crc = crcOf(inside);
	if (!aes) {
		const head = noise(12, seed);
		head[11] = crc >>> 24;
		const data = zipCrypto(password, concat(head, plain));
		return { name, data, method, size: inside.length, flags: 1, crc };
	}
	const extra = concat(
		littleEndian([2, 0x9901], [2, 7], [2, 2]),
		ascii('AE\x03'),
		littleEndian([2, method])
	);
	const data = await winZipAes(password, plain, seed);
	return { name, data, method: 99, size: inside.length, flags: 1, extra };
}
