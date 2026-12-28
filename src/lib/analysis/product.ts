import { gcd, invert, isPrime, messageBytes } from './rsa';

/** Bits in a number worth taking apart: below, any split may read as text, above, few give way. */
const LEAST_BITS = 128;
const MOST_BITS = 400;
/** Ways to split a number that are read. A number made of small primes alone has billions. */
const MOST_SPLITS = 1 << 16;
const ALONE = /^(?:[a-z]\w{0,31}\s*[=:]\s*)?(0x[0-9a-f]{1,100}|\d{1,121})$/i;

/** Curves to try at each bound before moving on to the next, which finds longer factors. */
const BOUNDS = [
	[1_000, 20],
	[5_000, 100],
	[20_000, Infinity]
] as const;

/** The second stage of a curve reaches this many times its bound. */
const FURTHER = 40;
const STEP = 210;
const OFFSETS = Array.from({ length: STEP / 2 }, (_, at) => at).filter(
	(at) => gcd(BigInt(at), BigInt(STEP)) === 1n
);

let sieve: number[] | undefined;

function smallPrimes(): number[] {
	if (sieve) return sieve;
	const composite = new Uint8Array(20_001);
	sieve = [];
	for (let value = 2; value < composite.length; value += 1) {
		if (composite[value]) continue;
		sieve.push(value);
		for (let at = value * value; at < composite.length; at += value) composite[at] = 1;
	}
	return sieve;
}

/** One run of Lenstra's elliptic curve method on a Montgomery curve: a divisor of n, or 1 or n. */
function curve(n: bigint, seed: bigint, bound: number, late: () => boolean): bigint {
	const mod = (value: bigint) => ((value % n) + n) % n;
	const u = mod(seed * seed - 5n);
	const v = mod(4n * seed);
	const bottom = mod(16n * u ** 3n * v);
	const inverse = invert(bottom, n);
	if (inverse === null) return gcd(bottom, n);
	/** The curve's constant, (A + 2) / 4. */
	const constant = mod(mod((v - u) ** 3n * (3n * u + v)) * inverse);
	type Point = [bigint, bigint];
	const double = ([x, z]: Point): Point => {
		const [plus, minus] = [x + z, x - z];
		const sum = (plus * plus) % n;
		const less = (minus * minus) % n;
		const gap = sum - less;
		return [(sum * less) % n, (gap * (less + ((constant * gap) % n))) % n];
	};
	const add = ([a, b]: Point, [c, d]: Point, [x, z]: Point): Point => {
		const one = (a - b) * (c + d);
		const two = (a + b) * (c - d);
		const [plus, minus] = [(one + two) % n, (one - two) % n];
		return [(z * ((plus * plus) % n)) % n, (x * ((minus * minus) % n)) % n];
	};
	const times = (count: number, point: Point): Point => {
		let low = point;
		let high = double(point);
		for (const bit of count.toString(2).slice(1)) {
			const middle = add(low, high, point);
			if (bit === '1') [low, high] = [middle, double(high)];
			else [low, high] = [double(low), middle];
		}
		return low;
	};

	let point: Point = [mod(u ** 3n), mod(v ** 3n)];
	for (const prime of smallPrimes()) {
		if (prime > bound) break;
		if (late()) return 1n;
		let power = prime;
		while (power * prime <= bound) power *= prime;
		point = times(power, point);
	}
	const found = gcd(mod(point[1]), n);
	if (found !== 1n) return found;

	// A factor whose curve needs one more prime, up to FURTHER times the bound. Every such prime
	// is a multiple of STEP give or take one of the offsets.
	const near: bigint[] = [];
	for (const offset of OFFSETS) {
		const [x, z] = times(offset, point);
		const undo = invert(mod(z), n);
		if (undo === null) return gcd(mod(z), n);
		near.push(mod(x * undo));
	}
	const step = times(STEP, point);
	const start = Math.floor(bound / STEP);
	let [last, here] = [times(start, step), times(start + 1, step)];
	let product = 1n;
	for (let at = start + 1; at * STEP < bound * FURTHER; at += 1) {
		const [x, z] = here;
		for (const other of near) product = (product * ((x - other * z) % n)) % n;
		[last, here] = [here, add(here, step, last)];
	}
	return gcd(mod(product), n);
}

/** The primes of a number, or null when they do not come out in time. */
export function factor(value: bigint, late: () => boolean): bigint[] | null {
	const primes: bigint[] = [];
	let rest = value;
	for (const small of smallPrimes()) {
		const prime = BigInt(small);
		while (rest % prime === 0n) {
			primes.push(prime);
			rest /= prime;
		}
	}
	const waiting = rest > 1n ? [rest] : [];
	let seed = 6n;
	for (let n = waiting.pop(); n !== undefined; n = waiting.pop()) {
		if (isPrime(n)) {
			primes.push(n);
			continue;
		}
		let divisor = 1n;
		for (const [bound, curves] of BOUNDS) {
			for (let run = 0; run < curves && (divisor === 1n || divisor === n); run += 1) {
				if (late()) return null;
				divisor = curve(n, seed, bound, late);
				seed += 1n;
			}
		}
		waiting.push(divisor, n / divisor);
	}
	return primes;
}

/**
 * A message cut in two and multiplied together, each half as a number, from a text that holds
 * the product and nothing else. The number is taken apart and every way to split it is read.
 */
export function multiplied(
	text: string,
	reads: (bytes: Uint8Array) => boolean,
	budget: number
): Uint8Array<ArrayBuffer> | null {
	const digits = ALONE.exec(text.trim())?.[1];
	const n = digits ? BigInt(digits) : 0n;
	const bits = n.toString(2).length;
	if (bits < LEAST_BITS || bits > MOST_BITS) return null;

	const started = performance.now();
	const primes = factor(n, () => performance.now() - started > budget);
	if (!primes) return null;
	let divisors = new Set([1n]);
	for (const prime of primes) {
		divisors = new Set([...divisors, ...[...divisors].map((divisor) => divisor * prime)]);
		if (divisors.size > MOST_SPLITS) return null;
	}
	for (const divisor of divisors) {
		const [first, second] = [messageBytes(divisor), messageBytes(n / divisor)];
		if (Math.abs(first.length - second.length) > 1) continue;
		const whole = new Uint8Array([...first, ...second]);
		if (whole.every((byte) => byte >= 0x20 && byte < 0x7f) && reads(whole)) return whole;
	}
	return null;
}
