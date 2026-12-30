import {
	fermat,
	gcd,
	invert,
	iroot,
	knownText,
	KNOWN_TEXT_E,
	longestFirst,
	messageBytes,
	modpow,
	parse,
	RSA_LIMIT,
	textAround,
	threeClose,
	totient,
	wiener,
	type Around
} from './rsa';

export const KEY_SIZE = 64 << 10;
export const MODULI_TRIED = 64;
export const CIPHERTEXTS_TRIED = 16;
export const THREES_TRIED = 512;
/** The most numbers read under one name, and so the most pieces of one message. */
export const NUMBERS_READ = 512;
/** Bits below which any two numbers may share a factor, and any few bytes may read as text. */
const REAL_KEY = 256n;
/** Below this a lone number is more likely a count or a date than a ciphertext. */
const LOOSE_LEAST = 1n << 64n;
const FERMAT_TIME = 2_000;

export type RsaFile = { name: string; bytes: Uint8Array };

export type RsaFound = {
	/** What made it possible, as the end of "decrypted …". */
	how: string;
	/** Whether this is a key, with nothing on hand that it decrypts. */
	key: boolean;
	/** The files it came from, as places in the list, the one it reads first. */
	from: number[];
	bytes: Uint8Array;
};

/** What was not tried, by how many. */
export type RsaLeft = {
	/** Keys and certificates that hold no RSA key Trawl reads. */
	unread: number;
	/** Numbers too long to use. */
	numbers: number;
	moduli: number;
	ciphertexts: number;
	threes: number;
	/** Checks the clock stopped. */
	checks: number;
};

export type RsaSolved = { found: RsaFound[]; left: RsaLeft; spent: number };

type Values = Partial<Record<'n' | 'e' | 'c' | 'd' | 'p' | 'q', bigint>>;
type Private = { d?: bigint; p?: bigint; q?: bigint; r?: bigint; how: string; from: number[] };
type Modulus = {
	n: bigint;
	/** In bytes. */
	size: number;
	e?: bigint;
	/** The file that gave e. */
	eFrom?: number;
	from: number;
	key?: Private;
	used?: boolean;
};
type Ciphertext = {
	/** Several where one message was encrypted a piece at a time. */
	blocks: bigint[];
	n?: bigint;
	e?: bigint;
	from: number;
	/** Its file alone gives n, e and c, which the walk through that file has tried. */
	walked: boolean;
	done: boolean;
	/** The moduli it could belong to, the likeliest first. */
	fits: Modulus[];
};

const byteLength = (value: bigint) => Math.ceil(value.toString(16).length / 2);
const toNumber = (bytes: Uint8Array) =>
	BigInt(`0x${Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('') || '0'}`);
const isReal = ({ n }: Modulus) => n >> (REAL_KEY - 1n) > 0n;

type Node = { tag: number; start: number; end: number };

/** The values laid end to end between two offsets, or null when one runs past the end. */
function nodes(bytes: Uint8Array, start: number, end: number): Node[] | null {
	const found: Node[] = [];
	let at = start;
	while (at < end) {
		if (found.length === 16 || at + 2 > end) return null;
		const tag = bytes[at];
		let length = bytes[at + 1];
		at += 2;
		if (length & 0x80) {
			const count = length & 0x7f;
			if (count === 0 || count > 3 || at + count > end) return null;
			length = bytes.subarray(at, at + count).reduce((sum, byte) => sum * 256 + byte, 0);
			at += count;
		}
		if (at + length > end) return null;
		found.push({ tag, start: at, end: at + length });
		at += length;
	}
	return found;
}

const INTEGER = 0x02;
const BIT_STRING = 0x03;
const OCTET_STRING = 0x04;
const SEQUENCE = 0x30;
const VERSION = 0xa0;
/** rsaEncryption, 1.2.840.113549.1.1.1. */
const RSA_IDENTIFIER = '6,9,42,134,72,134,247,13,1,1,1';

/** The RSA key in a PKCS #1, PKCS #8 or public key structure, or a certificate. */
export function readDer(bytes: Uint8Array, labelled: boolean): Values | null {
	if (bytes.length > KEY_SIZE || bytes[0] !== SEQUENCE) return null;
	const whole = nodes(bytes, 0, bytes.length);
	return whole?.length === 1 ? keyIn(bytes, whole[0], labelled) : null;
}

function keyIn(bytes: Uint8Array, node: Node, labelled: boolean): Values | null {
	const parts = nodes(bytes, node.start, node.end);
	if (!parts) return null;
	const inside = (part: Node | undefined) =>
		part?.tag === SEQUENCE ? nodes(bytes, part.start, part.end) : null;
	const isRsa = (part: Node) => {
		const algorithm = inside(part);
		return bytes.subarray(part.start, algorithm?.[0]?.end).join() === RSA_IDENTIFIER;
	};
	const wrapped = (start: number, end: number) => {
		const key = nodes(bytes, start, end);
		return key?.length === 1 ? integersIn(bytes, inside(key[0]), true) : null;
	};
	const shape = parts.map(({ tag }) => tag).join();

	if (shape === [SEQUENCE, SEQUENCE, BIT_STRING].join()) {
		const signed = inside(parts[0]);
		const key = signed?.[signed[0]?.tag === VERSION ? 6 : 5];
		return key && inside(key)?.length === 2 ? keyIn(bytes, key, true) : null;
	}
	if (shape === [SEQUENCE, BIT_STRING].join()) {
		const [algorithm, { start, end }] = parts;
		return isRsa(algorithm) && bytes[start] === 0 ? wrapped(start + 1, end) : null;
	}
	if (shape.startsWith([INTEGER, SEQUENCE, OCTET_STRING].join())) {
		const [, algorithm, { start, end }] = parts;
		return isRsa(algorithm) ? wrapped(start, end) : null;
	}

	return integersIn(bytes, parts, labelled);
}

/** The two PKCS #1 keys, which are integers and nothing else. */
function integersIn(bytes: Uint8Array, parts: Node[] | null, labelled: boolean): Values | null {
	if (!parts || ![2, 9].includes(parts.length)) return null;
	if (parts.some(({ tag }) => tag !== INTEGER)) return null;
	const numbers = parts.map(({ start, end }) => {
		const negative = bytes[start] >= 0x80;
		return start === end || negative || end - start > 1025
			? null
			: toNumber(bytes.subarray(start, end));
	});
	if (parts.length === 9) numbers.shift();
	const [n, e, d, p, q] = numbers;
	if (!n || !e || n >= RSA_LIMIT || (parts.length === 9 && (!d || !p || !q))) return null;
	// Two integers in a row are also how a signature is written.
	if (!labelled && (n < 1n << 511n || e >= n || e % 2n === 0n || e === 1n)) return null;
	return { n, e, d: d ?? undefined, p: p ?? undefined, q: q ?? undefined };
}

function readPem(text: string, take: (key: Values | null) => void): void {
	const open = '-----BEGIN ';
	for (let at = text.indexOf(open); at >= 0; at = text.indexOf(open, at)) {
		at += open.length;
		const label = /^[A-Z0-9 ]{1,40}(?=-----)/.exec(text.slice(at, at + 46))?.[0];
		if (!label) continue;
		const start = at + label.length + 5;
		const end: number = text.indexOf('-----', start);
		at = end < 0 ? text.length : end;
		if (!/KEY$|^CERTIFICATE$/.test(label)) continue;
		const closed = end >= 0 && text.startsWith(`-----END ${label}-----`, end);
		if (!closed || end - start > KEY_SIZE * 2) {
			take(null);
			continue;
		}
		const der = fromBase64(text.slice(start, end));
		take(der && readDer(der, true));
	}
}

function fromBase64(text: string): Uint8Array | null {
	try {
		return Uint8Array.from(atob(text.replace(/\s+/g, '')), (char) => char.charCodeAt(0));
	} catch {
		return null;
	}
}

const NAMED = /(?<![a-z0-9_])(ciphertext|ct|[necdpq])[_ ]?(\d{0,3})["']?\s*[=:]\s*/gi;
const NUMBER = /["']?(0x[0-9a-f]+|\d+)L?(?!\w|\.\d)/iy;

/** A number as text, or null when it is too long to use. */
function sized(digits: string): bigint | null {
	const hex = /^0x/i.test(digits);
	const length = digits.replace(/^0x/i, '').replace(/^0+/, '').length;
	if (length > (hex ? 2048 : 2467)) return null;
	const value = BigInt(digits);
	return value < RSA_LIMIT ? value : null;
}

/** The numbers a text names, put together by the number after the name and by their order. */
function readText(text: string, tooLong: () => void): { values: Values; blocks: bigint[] }[] {
	/** Null holds the place of a number too long to use. */
	const named = new Map<string, (bigint | null)[]>();
	const cut = new Set<string>();
	const suffixes = new Set<string>();
	let lists = true;
	NAMED.lastIndex = 0;
	for (let match = NAMED.exec(text); match; match = NAMED.exec(text)) {
		const name = match[1].toLowerCase().replace(/^c.+/, 'c');
		const key = `${name}${match[2]}`;
		let digits: string[] = [];
		if (text[NAMED.lastIndex] === '[') {
			const start = NAMED.lastIndex + 1;
			const end: number = lists ? text.indexOf(']', start) : -1;
			lists = end >= 0;
			if (lists) {
				digits = text.slice(start, end).match(/0x[0-9a-f]+|\d+/gi) ?? [];
				NAMED.lastIndex = end;
			}
		} else {
			NUMBER.lastIndex = NAMED.lastIndex;
			const number = NUMBER.exec(text);
			if (number) digits = [number[1]];
		}
		const known = named.get(key) ?? [];
		named.set(key, known);
		for (const run of digits) {
			const fits = known.length < NUMBERS_READ;
			const value = fits ? sized(run) : null;
			if (fits) known.push(value);
			else cut.add(key);
			if (value === null) tooLong();
		}
		if (known.length > 0) suffixes.add(match[2]);
	}

	const groups: { values: Values; blocks: bigint[] }[] = [];
	for (const suffix of suffixes) {
		const all = (name: string) => named.get(name + suffix) ?? [];
		const shared = (name: string) => {
			const plain = named.get(name) ?? [];
			return plain.length === 1 ? plain[0] : undefined;
		};
		const [ns, cs] = [all('n'), all('c')];
		const pieces = cs.length > 1 && ns.length < 2;
		const count = Math.max(ns.length, pieces ? 1 : cs.length, all('d').length, all('p').length);
		for (let at = 0; at < count; at += 1) {
			const values: Values = {};
			let refused = false;
			for (const name of ['n', 'e', 'd', 'p', 'q'] as const) {
				const own = all(name);
				const value = own.length === 1 ? own[0] : own[at];
				const given = value === undefined ? shared(name) : value;
				refused ||= name === 'n' && given === null;
				values[name] = given ?? undefined;
			}
			if (refused) continue;
			// One ciphertext beside several moduli could be under any of them.
			const placed = pieces || cs.length === count;
			const parts = (pieces ? cs : cs.slice(at, at + 1)).filter((part) => part !== null);
			const whole = !pieces || (parts.length === cs.length && !cut.has(`c${suffix}`));
			groups.push({ values, blocks: placed && whole ? parts : [] });
			if (!placed && parts.length > 0) groups.push({ values: { e: values.e }, blocks: parts });
		}
	}
	return groups;
}

/** A file that is one ciphertext and nothing else: a number, or the bytes of one. */
function looseNumber(bytes: Uint8Array, lengths: Set<number>): bigint | null {
	const text = bytes.length <= KEY_SIZE ? new TextDecoder('latin1').decode(bytes).trim() : '';
	if (/^(0x[0-9a-f]+|\d+)$/i.test(text)) return sized(text);
	const hex = text.replace(/[\s:]+/g, '');
	if (/^([0-9a-f]{2})+$/i.test(hex) && lengths.has(hex.length / 2)) return BigInt(`0x${hex}`);
	const decoded = /^[a-z0-9+/=\s]+$/i.test(text) ? fromBase64(text) : null;
	if (decoded && lengths.has(decoded.length)) return toNumber(decoded);
	return lengths.has(bytes.length) ? toNumber(bytes) : null;
}

const phiOf = (p: bigint, q: bigint, r?: bigint) => totient(r ? [p, q, r] : [p, q]);

/** Whether taking `d` undoes `e`, on a number that is not its own power. */
const undoes = (d: bigint, e: bigint, n: bigint) => modpow(modpow(2n, e, n), d, n) === 2n;

/** Reads the RSA keys and ciphertexts in the files of a set, and breaks what they allow together. */
export function solveSet(
	files: RsaFile[],
	reads: (bytes: Uint8Array) => boolean,
	time: number,
	flagTags: string[] = []
): RsaSolved {
	const started = performance.now();
	const spent = () => performance.now() - started;
	const found: RsaFound[] = [];
	const left = { unread: 0, numbers: 0, moduli: 0, ciphertexts: 0, threes: 0, checks: 0 };
	/** Whether there is no time for one more check, which is then counted. */
	const late = () => {
		if (spent() <= time) return false;
		left.checks += 1;
		return true;
	};

	const moduli = new Map<bigint, Modulus>();
	const ciphertexts: Ciphertext[] = [];
	const counts = new Map<bigint | undefined, number>();
	const overflow = new Set<bigint>();
	const loose: number[] = [];
	const around: { text: Around; from: number }[] = [];

	const addCiphertext = (one: Omit<Ciphertext, 'done' | 'fits'>) => {
		const least = one.n === undefined ? LOOSE_LEAST : 2n;
		if (one.blocks.some((block) => block < least)) return;
		const count = counts.get(one.e) ?? 0;
		if (count >= CIPHERTEXTS_TRIED) {
			left.ciphertexts += 1;
			return;
		}
		counts.set(one.e, count + 1);
		ciphertexts.push({ ...one, done: false, fits: [] });
	};

	/** @return the modulus these values belong to, where there is one Trawl can use */
	const addKey = (values: Values, from: number): Modulus | undefined => {
		const { e, d, p, q } = values;
		const n = values.n ?? (p && q ? p * q : undefined);
		if (!n || n >= RSA_LIMIT || n % 2n === 0n || n < 1n << 15n) return undefined;
		let modulus = moduli.get(n);
		if (!modulus) {
			if (moduli.size >= MODULI_TRIED) {
				overflow.add(n);
				return undefined;
			}
			moduli.set(n, (modulus = { n, size: byteLength(n), from }));
		}
		if (e && !modulus.e) {
			modulus.e = e;
			modulus.eFrom = from;
		}
		const how = 'with a private key';
		if (p && q && p * q === n && p !== q && p > 1n && q > 1n) {
			if (!modulus.key?.p) modulus.key = { d, p, q, how, from: [from] };
		} else if (d) modulus.key ??= { d, how, from: [from] };
		return modulus;
	};

	for (const [from, { bytes }] of files.entries()) {
		if (late()) break;
		let named = false;
		const der = readDer(bytes, false);
		if (der) {
			addKey(der, from);
			named = true;
		} else if (!bytes.includes(0)) {
			const text = new TextDecoder('latin1').decode(bytes);
			readPem(text, (key) => {
				named = true;
				if (key) addKey(key, from);
				else left.unread += 1;
			});
			const script = new TextDecoder().decode(bytes);
			for (const one of textAround(script)) around.push({ text: one, from });
			const groups = readText(text, () => (left.numbers += 1));
			const alone = groups.length > 0 ? parse(text) : {};
			for (const { values, blocks } of groups) {
				const modulus = addKey(values, from);
				if (blocks.length === 0 || (values.n && !modulus)) continue;
				addCiphertext({
					blocks,
					n: modulus?.n,
					e: values.e,
					from,
					walked:
						blocks.length === 1 &&
						modulus !== undefined &&
						alone.n === modulus.n &&
						alone.e === values.e &&
						alone.c === blocks[0]
				});
			}
			named ||= groups.length > 0;
		}
		if (!named) loose.push(from);
	}
	left.moduli = overflow.size;

	const keys = [...moduli.values()];
	const lengths = new Set(keys.map(({ size }) => size));
	for (const from of loose) {
		const c = keys.length > 0 ? looseNumber(files[from].bytes, lengths) : null;
		if (c !== null) addCiphertext({ blocks: [c], from, walked: false });
	}

	if (keys.length === 0) left.ciphertexts = 0;

	for (const one of ciphertexts) {
		const { n, blocks } = one;
		const length = Math.max(...blocks.map(byteLength));
		const near = ({ size }: Modulus) => Number(size !== length);
		// The walk had no e to try where another file gives it.
		const own = n === undefined ? undefined : moduli.get(n);
		one.walked &&=
			one.e !== undefined ||
			own?.eFrom === undefined ||
			own.eFrom === one.from ||
			own.key?.from.join() === `${one.from}`;
		one.fits =
			n !== undefined
				? [moduli.get(n)!]
				: keys
						.filter((key) => isReal(key) && blocks.every((block) => block < key.n))
						.sort((a, b) => near(a) - near(b));
	}

	/** The files that a ciphertext and its public key came from. */
	const sourcesOf = (one: Ciphertext, { from, eFrom }: Modulus) => [
		one.from,
		...(one.n === undefined ? [from] : []),
		...(one.e === undefined && eFrom !== undefined ? [eFrom] : [])
	];

	const keep = (one: Ciphertext, how: string, from: number[], bytes: Uint8Array) => {
		one.done = true;
		const files = [...new Set(from)];
		if (one.walked && files.length === 1) return;
		found.push({ how, key: false, from: files, bytes });
	};

	/** Whether a message shows by itself that the key was the right one. */
	const plain = (messages: bigint[], size: number, bytes: Uint8Array) =>
		reads(bytes) ||
		messages.every(
			(message) => byteLength(message) === size - 1 && messageBytes(message).length < size - 1
		);

	function decrypt(one: Ciphertext, modulus: Modulus): void {
		const { n, size, e: own, key } = modulus;
		if (one.done || !key || late()) return;
		const e = one.e ?? own;
		let { d } = key;
		if (key.p && key.q && (e || !d))
			d = invert(e ?? 65537n, phiOf(key.p, key.q, key.r)) ?? undefined;
		if (!d || (e && !undoes(d, e, n))) return;
		const messages: bigint[] = [];
		for (const block of one.blocks) {
			if (late()) return;
			const message = modpow(block, d, n);
			if (e && modpow(message, e, n) !== block % n) return;
			messages.push(message);
		}
		const bytes = new Uint8Array(messages.flatMap((message) => [...messageBytes(message)]));
		if (bytes.length === 0) return;
		if ((one.n === undefined || !e) && !plain(messages, size, bytes)) return;
		modulus.used = true;
		// A given d needs no e, so the file with e is no source.
		const source = key.d ? { ...modulus, eFrom: undefined } : modulus;
		keep(one, key.how, [...sourcesOf(one, source), ...key.from], bytes);
	}

	const decryptAll = (only?: Modulus) => {
		for (const one of ciphertexts) {
			for (const modulus of one.fits) {
				if (!only || only === modulus) decrypt(one, modulus);
			}
		}
	};
	decryptAll();

	const broken = new Set<Modulus>();
	const real = keys.filter(isReal);
	for (const [at, a] of real.entries()) {
		for (const b of real.slice(at + 1)) {
			if ((a.key && b.key) || late()) continue;
			const p = gcd(a.n, b.n);
			for (const [one, other] of [
				[a, b],
				[b, a]
			]) {
				const q = one.n / p;
				if (one.key || byteLength(p) * 4 < one.size || p === q || q === 1n) continue;
				one.key = { p, q, how: 'with a prime two keys share', from: [one.from, other.from] };
				broken.add(one);
			}
		}
	}
	for (const modulus of broken) decryptAll(modulus);

	for (const one of ciphertexts) {
		if (one.done || one.walked || one.blocks.length > 1) continue;
		for (const modulus of one.fits) {
			const { n, e: own } = modulus;
			const e = one.e ?? own;
			if (one.done || !e || e < 2n || e > 64n || late()) continue;
			const { root, exact } = iroot(one.blocks[0], e);
			const bytes = messageBytes(root);
			if (!exact || root < 2n || root >= n) continue;
			if (one.n === undefined && !reads(bytes)) continue;
			const small = `by taking a root, because e is only ${e}`;
			keep(one, small, sourcesOf(one, modulus), bytes);
		}
	}

	broadcast();

	const waiting = () =>
		keys.filter(
			(key) =>
				!key.key && ciphertexts.some((one) => !one.done && !one.walked && one.fits.includes(key))
		);
	for (const attack of [wiener, threeClose, fermat]) {
		for (const modulus of waiting()) {
			if (late()) continue;
			const { n, e, from } = modulus;
			const budget = Math.min(FERMAT_TIME, time - spent());
			const factors = attack({ n, e }, budget);
			if (!factors?.p || !factors.q || (factors.p === factors.q && !factors.r)) continue;
			const how =
				attack === wiener
					? 'because its private exponent is too small'
					: 'because its primes are too close together';
			modulus.key = { p: factors.p, q: factors.q, r: factors.r, how, from: [from] };
			broken.add(modulus);
			decryptAll(modulus);
		}
	}

	for (const { n, e, key, used } of broken) {
		if (used || !key?.p || !key.q || late()) continue;
		const d = e && invert(e, phiOf(key.p, key.q, key.r));
		if (d && e && !undoes(d, e, n)) continue;
		const lines = Object.entries({ n, e, p: key.p, q: key.q, r: key.r, d: d || undefined })
			.filter(([, value]) => value !== undefined)
			.map(([name, value]) => `${name} = ${value}\n`);
		const bytes = new TextEncoder().encode(lines.join(''));
		found.push({
			how: key.how,
			key: true,
			from: [...new Set(key.from)],
			bytes
		});
	}

	around.sort((a, b) => longestFirst(a.text, b.text));
	for (const one of ciphertexts) {
		for (const modulus of one.fits) {
			const c = one.blocks[0];
			const e = one.e ?? modulus.e;
			// The walk has tried a file's own text on its own numbers, and any plain root.
			const others = around.filter(({ from }) => !one.walked || from !== one.from);
			if (one.done || one.blocks.length > 1 || others.length === 0) continue;
			if (!e || e > KNOWN_TEXT_E || (one.walked && iroot(c, e).exact)) continue;
			if (late()) continue;
			const texts = others.map(({ text }) => text);
			const solved = knownText({ n: modulus.n, e, c }, texts, flagTags, time - spent());
			if (solved?.message === undefined) {
				late();
				continue;
			}
			const { from } = others.find(({ text }) => text === solved.around)!;
			const bytes = Uint8Array.from(solved.message, (char) => char.charCodeAt(0));
			const how = 'because a script gives the rest of the message';
			keep(one, how, [...sourcesOf(one, modulus), from], bytes);
		}
	}

	return { found, left, spent: spent() };

	/** Hastad's attack: one message sent to three keys under e = 3 is a cube root away. */
	function broadcast(): void {
		const number = (at: number) =>
			files[at].name
				.slice(files[at].name.lastIndexOf('/') + 1)
				.match(/\d+/g)
				?.map(Number)
				.join();
		const sent = ciphertexts.flatMap((one) => {
			if (one.done || one.blocks.length > 1) return [];
			const own = number(one.from);
			const fits = one.n === undefined ? keys.filter(({ from }) => number(from) === own) : [];
			const key =
				one.n === undefined ? (own && fits.length === 1 ? fits[0] : null) : moduli.get(one.n);
			return key && (one.e ?? key.e) === 3n && one.blocks[0] < key.n
				? [{ one, c: one.blocks[0], n: key.n, from: sourcesOf(one, key) }]
				: [];
		});
		let tried = 0;
		for (let i = 0; i < sent.length; i += 1) {
			for (let j = i + 1; j < sent.length; j += 1) {
				for (let k = j + 1; k < sent.length; k += 1) {
					const three = [sent[i], sent[j], sent[k]];
					if (three.some(({ one }) => one.done)) continue;
					if (tried >= THREES_TRIED) {
						left.threes += 1;
						continue;
					}
					tried += 1;
					if (late()) continue;
					const all = three.reduce((product, { n }) => product * n, 1n);
					let sum = 0n;
					for (const { c, n } of three) {
						const others = all / n;
						const inverse = invert(others, n);
						sum = inverse === null ? -1n : sum < 0n ? sum : sum + c * others * inverse;
					}
					if (sum < 0n || three.every(({ c }) => c === three[0].c)) continue;
					const { root, exact } = iroot(sum % all, 3n);
					if (!exact || root < 2n) continue;
					const from = three.flatMap(({ from }) => from);
					three[0].one.walked = false;
					keep(three[0].one, 'from three copies, because e is only 3', from, messageBytes(root));
					for (const { one } of three) one.done = true;
				}
			}
		}
	}
}
