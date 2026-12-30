/**
 * RSA weaknesses that turn up in competitions.
 *
 * The only part of Trawl written in TypeScript rather than Rust, because it
 * needs arbitrary-precision integers and the platform already has them. `BigInt`
 * is no more a dependency than `Math.sqrt` is.
 *
 * None of these attacks break RSA. Each one breaks a key that was built wrong,
 * which is what a competition hands you: primes chosen too close together, an
 * exponent too small for the message, a private exponent small enough to be
 * reconstructed from the public one. A correctly generated key defeats every
 * attack here and Trawl says so rather than grinding.
 */

/** What was pulled out of the pasted text. */
export type Parameters = {
	n?: bigint;
	e?: bigint;
	c?: bigint;
	d?: bigint;
	p?: bigint;
	q?: bigint;
	/** A second modulus, which makes a shared-factor check possible. */
	n2?: bigint;
};

export type Recovery = {
	/** Which weakness this was, in words. */
	attack: string;
	/** What made it work, so the reader can judge the claim. */
	because: string;
	p?: bigint;
	q?: bigint;
	/** A third prime, in a key built from three. */
	r?: bigint;
	d?: bigint;
	/** The decrypted message, when there was a ciphertext to decrypt. */
	message?: string;
};

/** The largest number worth working on, past any real key. A file can name one long enough to
 *  keep a single modpow busy for an hour, and nothing stops a sync call part way. */
export const RSA_LIMIT = 1n << 8192n;

const ZERO = 0n;
const ONE = 1n;
const TWO = 2n;

/** Integer square root, by Newton's method. */
export function isqrt(value: bigint): bigint {
	if (value < ZERO) throw new RangeError('no square root of a negative');
	if (value < TWO) return value;

	let guess = value;
	let next = (guess + ONE) / TWO;
	while (next < guess) {
		guess = next;
		next = (guess + value / guess) / TWO;
	}
	return guess;
}

/** Integer nth root, and whether it was exact. */
export function iroot(value: bigint, n: bigint): { root: bigint; exact: boolean } {
	if (value < ZERO) throw new RangeError('no root of a negative');
	if (value < TWO) return { root: value, exact: true };

	// Bisect rather than iterate Newton, which is fiddly to get right for
	// arbitrary n and only needs to run a few hundred times here.
	let low = ONE;
	let high = ONE << BigInt(Math.ceil((value.toString(2).length + 1) / Number(n)) + 1);

	while (low < high) {
		const middle = (low + high + ONE) / TWO;
		if (middle ** n <= value) low = middle;
		else high = middle - ONE;
	}

	return { root: low, exact: low ** n === value };
}

export function gcd(a: bigint, b: bigint): bigint {
	let x = a < ZERO ? -a : a;
	let y = b < ZERO ? -b : b;
	while (y) [x, y] = [y, x % y];
	return x;
}

/** Modular inverse by the extended Euclidean algorithm. */
export function invert(value: bigint, modulus: bigint): bigint | null {
	let [old_r, r] = [value % modulus, modulus];
	let [old_s, s] = [ONE, ZERO];

	while (r !== ZERO) {
		const quotient = old_r / r;
		[old_r, r] = [r, old_r - quotient * r];
		[old_s, s] = [s, old_s - quotient * s];
	}

	if (old_r !== ONE) return null;
	return ((old_s % modulus) + modulus) % modulus;
}

export function modpow(base: bigint, exponent: bigint, modulus: bigint): bigint {
	let result = ONE;
	let b = base % modulus;
	let e = exponent;

	while (e > ZERO) {
		if (e & ONE) result = (result * b) % modulus;
		b = (b * b) % modulus;
		e >>= ONE;
	}

	return result;
}

/** The message a big integer carries, without PKCS #1 v1.5 padding where that is right. */
export function messageBytes(value: bigint): Uint8Array<ArrayBuffer> {
	let hex = value.toString(16);
	if (hex.length % 2) hex = `0${hex}`;

	const bytes = Uint8Array.from({ length: hex.length / 2 }, (_, at) =>
		parseInt(hex.slice(at * 2, at * 2 + 2), 16)
	);
	// 02, at least eight bytes that are not zero, then a zero. The zero before the 02 is lost
	// from any number.
	const end = bytes[0] === 2 ? bytes.indexOf(0) : -1;
	return end > 8 ? bytes.slice(end + 1) : bytes;
}

/** The same, one character to a byte. */
export function toBytes(value: bigint): string {
	return Array.from(messageBytes(value), (byte) => String.fromCharCode(byte)).join('');
}

/**
 * Reads whatever the challenge handed you.
 *
 * People paste these in every shape there is: `n = 1234`, `n: 0x4d2`, one per
 * line, or as a Python dict or JSON. Rather than demand a format, this looks for
 * each name, in either case, and takes the number after it.
 */
export function parse(text: string): Parameters {
	const found: Parameters = {};

	const read = (name: string, skip = 0): bigint | undefined => {
		const pattern = new RegExp(`\\b${name}["']?\\s*[=:]\\s*["']?(0x[0-9a-f]+|\\d+)`, 'gi');
		const match = [...text.matchAll(pattern)][skip];
		return match && BigInt(match[1]);
	};

	found.n = read('n');
	found.n2 = read('n', 1);
	found.e = read('e');
	found.c = read('c') ?? read('ct') ?? read('ciphertext');
	found.d = read('d');
	found.p = read('p');
	found.q = read('q');

	return found;
}

/** Miller-Rabin over the first twelve primes, for odd numbers. */
export function isPrime(value: bigint): boolean {
	let odd = value - ONE;
	let halvings = 0;
	for (; !(odd & ONE); halvings++) odd >>= ONE;

	return [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n].every((base) => {
		if (value % base === ZERO) return value === base;
		let power = modpow(base, odd, value);
		if (power === ONE) return true;
		for (let i = 1; i < halvings && power !== value - ONE; i++) power = (power * power) % value;
		return power === value - ONE;
	});
}

/** Euler's totient of the product of these primes, where one can come more than once. */
export function totient(primes: bigint[]): bigint {
	return primes.reduce((phi, p, at) => phi * (primes.indexOf(p) === at ? p - ONE : p), ONE);
}

/** Decrypts once the factors are known. */
function finish(
	attack: string,
	because: string,
	primes: bigint[],
	e: bigint,
	c?: bigint
): Recovery {
	const [p, q, r] = primes;
	const n = primes.reduce((product, prime) => product * prime, ONE);
	const d = invert(e, totient(primes));

	return {
		attack,
		because,
		p,
		q,
		r,
		d: d ?? undefined,
		message: d && c !== undefined ? toBytes(modpow(c, d, n)) : undefined
	};
}

/**
 * A message small enough that raising it to e never wrapped the modulus.
 *
 * With e of 3 and no padding, the ciphertext is just the message cubed. Taking
 * the cube root undoes it, and the modulus never enters into it.
 */
export function cubeRoot(found: Parameters): Recovery | null {
	const { c, e } = found;
	if (c === undefined || e === undefined || e > 64n) return null;

	const { root, exact } = iroot(c, e);
	if (!exact) return null;

	return {
		attack: 'Small exponent, no padding',
		because: `The ciphertext is an exact ${e}th power, so the message never wrapped the modulus`,
		message: toBytes(root)
	};
}

/** Longest Fermat runs before giving up. Close primes fall in a handful. */
const FERMAT_ROUNDS = 100_000;

/** Each round is a square root of a number as long as the key, so 100,000 of them on a
 *  2048-bit key take half a minute. Close primes turn up in the first few rounds. */
const FERMAT_BUDGET_MS = 2_000;

/**
 * Primes picked too close together.
 *
 * If p and q are near each other they sit either side of the square root of n,
 * so counting up from there finds them fast. Properly generated primes are
 * nowhere near, and this gives up.
 */
export function fermat(found: Parameters, budget = FERMAT_BUDGET_MS): Recovery | null {
	const { n, e } = found;
	if (n === undefined || n <= ONE || !(n & ONE)) return null;

	let a = isqrt(n);
	if (a * a < n) a += ONE;

	const started = Date.now();
	for (let round = 0; round < FERMAT_ROUNDS; round++) {
		if (Date.now() - started > budget) return null;

		const b2 = a * a - n;
		const b = isqrt(b2);

		if (b * b === b2) {
			const p = a + b;
			const q = a - b;
			if (q > ONE && p * q === n) {
				return finish(
					'Fermat factorisation',
					`p and q differ by only ${(p - q).toString()}, so they sit either side of the square root of n`,
					[p, q],
					e ?? 65537n,
					found.c
				);
			}
		}

		a += ONE;
	}

	return null;
}

/** How far either side of the cube root to look, in odd numbers. */
const CUBE_ROOT_STEPS = 10_000;

/**
 * Three primes picked too close together.
 *
 * They sit around the cube root of n, so dividing by each odd number outward
 * from there meets all three.
 */
export function threeClose(found: Parameters, budget = FERMAT_BUDGET_MS): Recovery | null {
	const { n } = found;
	if (n === undefined || n <= ONE || !(n & ONE)) return null;

	const middle = iroot(n, 3n).root | ONE;
	const started = Date.now();
	const primes: bigint[] = [];
	let rest = n;
	for (let step = 0; step < CUBE_ROOT_STEPS && rest > ONE; step++) {
		if (Date.now() - started > budget) return null;

		const away = BigInt(step * 2);
		for (const factor of new Set([middle - away, middle + away])) {
			while (factor > ONE && rest % factor === ZERO) {
				primes.push(factor);
				rest /= factor;
			}
		}
	}
	if (rest > ONE || primes.length !== 3 || !primes.every(isPrime)) return null;

	const [low, , high] = primes.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
	return finish(
		'Three close primes',
		low === high
			? 'n is one prime cubed, so its cube root is that prime'
			: `n is three primes that differ by only ${high - low}, so they sit around its cube root`,
		primes,
		found.e ?? 65537n,
		found.c
	);
}

/**
 * Two keys that share a prime.
 *
 * Nothing about either modulus looks wrong on its own. Take the greatest common
 * divisor of the two and the shared prime falls straight out, which breaks both
 * keys at once.
 */
export function sharedFactor(found: Parameters): Recovery | null {
	const { n, n2, e } = found;
	if (n === undefined || n2 === undefined || n === n2) return null;

	const shared = gcd(n, n2);
	if (shared === ONE || shared === n) return null;

	const other = n / shared;
	return finish(
		'Shared prime between two keys',
		'Two moduli have a factor in common, which a common divisor finds without factoring either',
		[shared, other],
		e ?? 65537n,
		found.c
	);
}

/**
 * A private exponent small enough to reconstruct from the public one.
 *
 * Wiener's attack. Choosing a small d makes decryption fast and makes d/n a very
 * good rational approximation of e/n, so walking the continued fraction of e/n
 * runs into d within a few steps.
 */
export function wiener(found: Parameters): Recovery | null {
	const { n, e } = found;
	if (n === undefined || e === undefined || e <= ONE) return null;

	// Continued fraction expansion of e/n, each convergent built from the two before it.
	let [a, b] = [e, n];
	let [k, lastK] = [ONE, ZERO];
	let [d, lastD] = [ZERO, ONE];

	while (b !== ZERO) {
		const quotient = a / b;
		[a, b] = [b, a % b];
		[k, lastK] = [quotient * k + lastK, k];
		[d, lastD] = [quotient * d + lastD, d];

		// e/n approximates k/d. The attack reaches no d past a third of the fourth root of n.
		if (d ** 4n > n << 8n) return null;
		if (k === ZERO || d === ZERO) continue;

		// If this d is right, phi comes out whole.
		const phiTimesK = e * d - ONE;
		if (phiTimesK % k !== ZERO) continue;
		const phi = phiTimesK / k;

		// p and q are the roots of x^2 - (n - phi + 1)x + n.
		const sum: bigint = n - phi + ONE;
		const discriminant: bigint = sum * sum - 4n * n;
		if (discriminant < ZERO) continue;

		const root: bigint = isqrt(discriminant);
		if (root * root !== discriminant) continue;

		const p: bigint = (sum + root) / TWO;
		const q: bigint = (sum - root) / TWO;
		if (p * q !== n) continue;

		return {
			attack: "Wiener's attack",
			because: `The private exponent is small enough to fall out of the continued fraction of e over n`,
			p,
			q,
			d,
			message: found.c !== undefined ? toBytes(modpow(found.c, d, n)) : undefined
		};
	}

	return null;
}

/** Factors already given, or a modulus small enough to divide out. */
export function known(found: Parameters): Recovery | null {
	const { n, e, c, d, p, q } = found;

	if (p !== undefined && q !== undefined && (n === undefined || p * q === n)) {
		return finish(
			'Factors were given',
			'p and q were in the input, so nothing had to be broken',
			[p, q],
			e ?? 65537n,
			found.c
		);
	}

	if (n !== undefined && n > ONE && d !== undefined && c !== undefined) {
		if (e === undefined || modpow(TWO, e * d, n) === TWO % n) {
			return {
				attack: 'Private exponent was given',
				because: 'd was in the input, so nothing had to be broken',
				d,
				message: toBytes(modpow(c, d, n))
			};
		}
	}

	// A modulus small enough that trial division reaches its factors.
	if (n !== undefined && n > ONE && n < 10n ** 14n) {
		const primes: bigint[] = [];
		let rest = n;
		for (let factor = TWO; factor * factor <= rest; factor += ONE) {
			for (; rest % factor === ZERO && rest > factor; rest /= factor) primes.push(factor);
		}
		primes.push(rest);
		if (primes.length > 1) {
			return finish(
				'Modulus small enough to factor outright',
				`n is only ${n.toString().length} digits, so its factors can simply be found: ${primes.join(', ')}`,
				primes,
				e ?? 65537n,
				found.c
			);
		}
	}

	return null;
}

/** Text a script writes around a secret before encrypting it. */
export type Around = { before: string; after: string };

export const AROUNDS_TRIED = 4;
/** Each step up in e makes the search far slower, and leaves fewer bytes it can find. */
export const KNOWN_TEXT_E = 7n;
const KNOWN_TEXT_BUDGET_MS = 4_000;

export const longestFirst = (a: Around, b: Around) =>
	b.before.length + b.after.length - a.before.length - a.after.length;

/**
 * The text joined to a name in source code, as in `b'the flag is ' + flag + b'.'`.
 * shortcut: only plain strings joined with +, read f-strings and named prefixes when one turns up
 */
export function textAround(source: string): Around[] {
	const joined =
		/(?:"([^"\\\n]{1,500})"|'([^'\\\n]{1,500})')\s*\+\s*(?!(?:str|repr|hex|bin)\b|[bfru]{1,2}["'])[a-z_][\w.]*(?:\([^()\n]{0,100}\)[\w.]*){0,4}(?:\s*\+\s*b?(?:"([^"\\\n]{1,500})"|'([^'\\\n]{1,500})'))?/gi;
	const found = new Map<string, Around>();
	for (const [, double, single, doubleAfter, singleAfter] of source.matchAll(joined)) {
		const around = { before: double ?? single, after: doubleAfter ?? singleAfter ?? '' };
		found.set(`${around.before}\n${around.after}`, around);
	}
	// A prompt or a label is short, and a sentence around a secret is not.
	return [...found.values()].sort(longestFirst).slice(0, AROUNDS_TRIED);
}

/** A number far beyond a double's range: `m` times 2 to the `x`, with `m` from 0.5 to 1. */
type Float = { m: number; x: number };

function float(m: number, x = 0): Float {
	if (m === 0 || !Number.isFinite(m)) return { m: 0, x: 0 };
	let shift = Math.ceil(Math.log2(Math.abs(m)));
	let scaled = m * 2 ** -shift;
	while (Math.abs(scaled) >= 1) [scaled, shift] = [scaled / 2, shift + 1];
	while (Math.abs(scaled) < 0.5) [scaled, shift] = [scaled * 2, shift - 1];
	return { m: scaled, x: x + shift };
}

function toFloat(value: bigint): Float {
	const size = (value < ZERO ? -value : value).toString(16).length * 4;
	const shift = Math.max(0, size - 64);
	return float(Number(value >> BigInt(shift)), shift);
}

const times = (a: Float, b: Float) => float(a.m * b.m, a.x + b.x);
const over = (a: Float, b: Float) => float(a.m / b.m, a.x - b.x);
function plus(a: Float, b: Float): Float {
	if (a.m === 0 || b.m === 0) return a.m === 0 ? b : a;
	const [big, small] = a.x >= b.x ? [a, b] : [b, a];
	return float(big.m + small.m * 2 ** (small.x - big.x), big.x);
}
const minus = (a: Float, b: Float) => plus(a, { m: -b.m, x: b.x });
const nearest = ({ m, x }: Float) =>
	x <= 53 ? BigInt(Math.round(m * 2 ** x)) : BigInt(Math.round(m * 2 ** 53)) << BigInt(x - 53);
/** Whether a value is further than 0.51 from zero, the slack exact rounding would not leave. */
const far = ({ m, x }: Float) => x > 0 || (x === 0 && Math.abs(m) > 0.51);

/**
 * The rows of a small lattice made short, in place (LLL, with delta 0.99).
 *
 * The rows and their dot products stay whole numbers. Only the Gram-Schmidt
 * values are approximate, which a lattice this small allows, and which keeps
 * the numbers worked on small: in a browser, dividing huge integers is slow.
 * @return false when the clock ran out
 */
function reduce(rows: bigint[][], deadline: number): boolean {
	const size = rows.length;
	const dot = (a: bigint[], b: bigint[]) => a.reduce((sum, value, at) => sum + value * b[at], ZERO);
	const gram = rows.map((a) => rows.map((b) => dot(a, b)));
	const r: Float[][] = rows.map(() => []);
	const mu: Float[][] = rows.map(() => []);
	const orthogonalise = (k: number) => {
		for (let j = 0; j <= k; j++) {
			let value = toFloat(gram[k][j]);
			for (let i = 0; i < j; i++) value = minus(value, times(mu[j][i], r[k][i]));
			r[k][j] = value;
			if (j < k) mu[k][j] = over(value, r[j][j]);
		}
	};
	const delta = float(0.99);

	orthogonalise(0);
	for (let k = 1; k < size;) {
		if (performance.now() > deadline) return false;
		orthogonalise(k);
		let moved = false;
		for (let j = k - 1; j >= 0; j--) {
			if (!far(mu[k][j])) continue;
			const by = nearest(mu[k][j]);
			rows[k] = rows[k].map((value, at) => value - by * rows[j][at]);
			for (let i = 0; i < j; i++) mu[k][i] = minus(mu[k][i], times(toFloat(by), mu[j][i]));
			moved = true;
		}
		if (moved) {
			for (let j = 0; j < size; j++) gram[k][j] = gram[j][k] = dot(rows[k], rows[j]);
			continue;
		}
		const last = mu[k][k - 1];
		const kept = plus(r[k][k], times(times(last, last), r[k - 1][k - 1]));
		if (minus(times(delta, r[k - 1][k - 1]), kept).m <= 0) {
			k++;
			continue;
		}
		[rows[k - 1], rows[k]] = [rows[k], rows[k - 1]];
		[gram[k - 1], gram[k]] = [gram[k], gram[k - 1]];
		for (const row of gram) [row[k - 1], row[k]] = [row[k], row[k - 1]];
		k = Math.max(1, k - 1);
		if (k === 1) orthogonalise(0);
	}
	return true;
}

/** Where a polynomial, lowest power first, is or crosses zero from `low` to `high`, each to
 *  within one. */
function crossings(terms: bigint[], low: bigint, high: bigint): bigint[] {
	const top = terms.findLastIndex((term) => term !== ZERO);
	if (top < 1) return [];
	const at = (x: bigint) => terms.reduceRight((sum, term) => sum * x + term, ZERO);
	const slope = terms.slice(1, top + 1).map((term, power) => term * BigInt(power + 1));
	const turns = [low, ...crossings(slope, low, high), high];
	return turns.flatMap((turn, i) => {
		let [from, to] = [turn, turns[i + 1] ?? turn];
		const below = at(from) < ZERO;
		if (at(to) < ZERO === below) return [from, to];
		while (to - from > ONE) {
			const middle = (from + to) / TWO;
			if (at(middle) < ZERO === below) from = middle;
			else to = middle;
		}
		return [from, to];
	});
}

/**
 * Coppersmith's attack on a message known but for a few bytes in one place.
 *
 * With a small e, those bytes are a small root of a polynomial modulo n. A
 * reduced lattice turns it into one that has the same root in whole numbers,
 * where finding it is ordinary algebra. Encrypting the answer again proves it.
 * shortcut: one power of the polynomial, add its square to reach longer secrets
 */
export function knownText(
	{ n, e, c }: Parameters,
	around: Around[],
	tags: string[],
	budget = KNOWN_TEXT_BUDGET_MS
): (Recovery & { around: Around }) | null {
	if (!n || !e || c === undefined || e < TWO || e > KNOWN_TEXT_E || c >= n) return null;
	const deadline = performance.now() + budget;
	const power = Number(e);
	const bits = n.toString(2).length;
	/** How many bytes always come out, and how many can when the whole message is short. */
	const sure = Math.floor(bits / (4 * power * (power + 1)));
	const most = Math.floor(sure * 1.25) + 1;

	const encoder = new TextEncoder();
	const toNumber = (text: string) =>
		encoder.encode(text).reduce((sum, byte) => (sum << 8n) | BigInt(byte), ZERO);

	const attempt = (before: string, after: string, length: number): bigint | null => {
		const size = encoder.encode(after).length;
		const place = ONE << BigInt(8 * size);
		const bound = ONE << BigInt(8 * length);
		const inverse = invert(place, n);
		if (inverse === null) return null;
		const base = toNumber(before) * bound * place + toNumber(after);
		if (base >= n) return null;

		// (base / place + x) ^ e - c / place ^ e, which is zero modulo n at the missing bytes.
		let terms = [ONE];
		const start = (base * inverse) % n;
		for (let i = 0; i < power; i++) {
			const last = terms;
			terms = [...last, ZERO].map((term, at) => (term * start + (last[at - 1] ?? ZERO)) % n);
		}
		terms[0] = (terms[0] + n - ((c * modpow(inverse, e, n)) % n)) % n;

		const rows = terms.map((_, row) =>
			terms.map((term, at) => {
				const scale = bound ** BigInt(at);
				if (row === power) return term * scale;
				return row === at ? n * scale : ZERO;
			})
		);
		if (!reduce(rows, deadline)) return null;
		const whole = rows[0].map((value, at) => value / bound ** BigInt(at));
		for (const x of new Set(crossings(whole, ZERO, bound))) {
			const message = base + x * place;
			if (message < n && modpow(message, e, n) === c) return message;
		}
		return null;
	};

	const tries = [
		...around.map((text) => ({ text, ...text, least: 1 })),
		...around.flatMap((text) =>
			tags.map((tag) => ({
				text,
				before: `${text.before}${tag}{`,
				after: `}${text.after}`,
				least: Math.max(1, sure - tag.length - 1)
			}))
		)
	];
	for (const { text, before, after, least } of tries) {
		for (let length = least; length <= most; length++) {
			if (performance.now() > deadline) return null;
			const message = attempt(before, after, length);
			if (message === null) continue;
			return {
				around: text,
				attack: 'Part of the message is known',
				because: `The script gives the text around the secret, and e is only ${e}, so the few bytes left can be worked out`,
				message: toBytes(message)
			};
		}
	}
	return null;
}

/** Everything worth trying, in the order it is worth trying. */
export const ATTACKS = [known, sharedFactor, cubeRoot, fermat, threeClose, wiener] as const;

export type Report = {
	found: Parameters;
	recovered: Recovery[];
};

export function attack(text: string, tags: string[] = [], budget = Infinity): Report {
	const started = performance.now();
	const found = parse(text);
	const recovered: Recovery[] = [];

	for (const run of ATTACKS) {
		try {
			const result = run(found);
			if (result) recovered.push(result);
		} catch {
			// One attack failing on odd input should not stop the others.
		}
	}

	if (!recovered.some(({ message }) => message !== undefined)) {
		const time = Math.min(KNOWN_TEXT_BUDGET_MS, budget - (performance.now() - started));
		const result = knownText(found, textAround(text), tags, time);
		if (result) {
			const { attack, because, message } = result;
			recovered.push({ attack, because, message });
		}
	}

	return { found, recovered };
}

/** True when the text names enough of an RSA key to be worth attacking. */
export function looksLikeRsa(text: string): boolean {
	const found = parse(text);
	const named = [found.n, found.e, found.c, found.d, found.p, found.q].filter(
		(v) => v !== undefined
	).length;

	// A modulus alone is not an RSA challenge, and neither is a stray "e = 3".
	return named >= 2 && (found.n !== undefined || (found.p !== undefined && found.q !== undefined));
}
