import { describe, expect, it } from 'vitest';
import {
	attack,
	cubeRoot,
	fermat,
	gcd,
	invert,
	iroot,
	isqrt,
	known,
	knownText,
	looksLikeRsa,
	messageBytes,
	modpow,
	parse,
	sharedFactor,
	textAround,
	threeClose,
	toBytes,
	wiener
} from './rsa';

/** Turns a message into the integer RSA actually encrypts. */
const toNumber = (text: string) =>
	BigInt(`0x${[...text].map((c) => c.charCodeAt(0).toString(16).padStart(2, '0')).join('')}`);

describe('a key built to waste time', () => {
	it('gives up on Fermat within its budget', { timeout: 30_000 }, () => {
		// Every round is a square root of this. Unbudgeted, the rounds take half a minute.
		const started = Date.now();

		expect(fermat({ n: (1n << 2048n) + 1n, e: 65537n })).toBeNull();
		expect(threeClose({ n: (1n << 8191n) + 1n, e: 65537n })).toBeNull();
		expect(Date.now() - started).toBeLessThan(10_000);
	});
});

describe('arithmetic', () => {
	it('takes an integer square root', () => {
		expect(isqrt(0n)).toBe(0n);
		expect(isqrt(1n)).toBe(1n);
		expect(isqrt(144n)).toBe(12n);
		// Rounds down rather than to the nearest.
		expect(isqrt(145n)).toBe(12n);
		expect(isqrt(10n ** 40n)).toBe(10n ** 20n);
	});

	it('takes an integer nth root and says whether it was exact', () => {
		expect(iroot(27n, 3n)).toEqual({ root: 3n, exact: true });
		expect(iroot(28n, 3n)).toEqual({ root: 3n, exact: false });
		expect(iroot(1n << 100n, 2n).exact).toBe(true);
	});

	it('inverts a number against a modulus', () => {
		expect(invert(3n, 11n)).toBe(4n);
		expect((3n * 4n) % 11n).toBe(1n);
		// No inverse exists when they share a factor.
		expect(invert(4n, 8n)).toBeNull();
	});

	it('raises to a power under a modulus', () => {
		expect(modpow(2n, 10n, 1000n)).toBe(24n);
		expect(modpow(4n, 13n, 497n)).toBe(445n);
	});

	it('finds a common divisor', () => {
		expect(gcd(12n, 18n)).toBe(6n);
		expect(gcd(17n, 31n)).toBe(1n);
	});

	it('reads a message out of the number that carries it', () => {
		expect(toBytes(toNumber('hello'))).toBe('hello');
		// Padding sits in front and is stepped over.
		expect(toBytes(BigInt(`0x0002${'ff'.repeat(8)}006869`))).toBe('hi');
	});

	it('takes off nothing that is not padding', () => {
		// Seven bytes of it is one too few.
		const short = `0x02${'ff'.repeat(7)}006869`;
		expect(messageBytes(BigInt(short))).toHaveLength(11);
		// A PNG opens with a byte that is not a character.
		expect([...messageBytes(0x89504e470d0a1a0an)]).toEqual([137, 80, 78, 71, 13, 10, 26, 10]);
	});
});

describe('reading what was pasted', () => {
	it('takes the numbers however they were written', () => {
		const found = parse('n = 3233\ne = 17\nc = 2790');
		expect(found).toMatchObject({ n: 3233n, e: 17n, c: 2790n });
	});

	it('reads hex as readily as decimal', () => {
		expect(parse('n: 0xca1\ne: 0x11').n).toBe(3233n);
	});

	it('reads capitals, and names and numbers in quotes', () => {
		expect(parse('N = 3233\nE = 17')).toMatchObject({ n: 3233n, e: 17n });
		expect(parse('{"n": 3233, "e": "0x11", \'c\': 5}')).toMatchObject({ n: 3233n, e: 17n, c: 5n });
	});

	it('reads a second modulus for the shared factor check', () => {
		const found = parse('n = 100\nn = 200');
		expect(found.n).toBe(100n);
		expect(found.n2).toBe(200n);
	});

	it('knows when a string is not an RSA challenge', () => {
		expect(looksLikeRsa('the quick brown fox jumps over the lazy dog')).toBe(false);
		expect(looksLikeRsa('e = 3')).toBe(false);
		expect(looksLikeRsa('n = 3233')).toBe(false);
		expect(looksLikeRsa('n = 3233, e = 17')).toBe(true);
	});
});

describe('attacks', () => {
	it('decrypts when the factors were handed over', () => {
		// The textbook example: p = 61, q = 53, e = 17. Its usual d of 413 comes
		// from the Carmichael function; the inverse against (p-1)(q-1) is 2753,
		// and both decrypt correctly because they agree modulo 780.
		const found = known(parse('p = 61\nq = 53\ne = 17\nc = 2790'));

		expect(found?.attack).toBe('Factors were given');
		expect(found?.d).toBe(2753n);
		expect(modpow(2790n, found!.d!, 3233n)).toBe(65n);
	});

	it('uses a private exponent it was given, unless it is not for this key', () => {
		expect(known(parse('n = 3233\nd = 2753\nc = 2790'))?.message).toBe('A');
		expect(known(parse('n = 3233\ne = 17\nd = 413\nc = 2790'))?.message).toBe('A');
		// Too large to divide out, so nothing else is found either.
		const n = (1n << 89n) - 1n;
		expect(known({ n: n * n, e: 17n, d: 2753n, c: 5n })).toBeNull();
	});

	it('factors a modulus small enough to divide out', () => {
		const found = known(parse('n = 3233\ne = 17\nc = 2790'));

		// Trial division reaches the smaller factor first, so which one is called
		// p is an accident of the search rather than a fact about the key.
		expect([found?.p, found?.q].sort()).toEqual([53n, 61n]);
		expect(found?.d).toBe(2753n);
	});

	it('undoes a small exponent with no padding', () => {
		// Cubed without ever reaching the modulus, so the modulus is irrelevant.
		const message = toNumber('attack at dawn');
		const found = cubeRoot({ c: message ** 3n, e: 3n });

		expect(found?.attack).toBe('Small exponent, no padding');
		expect(found?.message).toBe('attack at dawn');
	});

	it('leaves a properly wrapped small exponent alone', () => {
		// Cubed and reduced, so no exact cube root exists and this must decline.
		const n = 3233n;
		const c = modpow(65n, 3n, n);
		expect(cubeRoot({ c, e: 3n })).toBeNull();
	});

	it('splits primes chosen too close together', () => {
		// Two primes a few apart, which Fermat finds almost immediately.
		const p = 1000003n;
		const q = 1000033n;
		const found = fermat({ n: p * q, e: 65537n });

		expect(found?.attack).toBe('Fermat factorisation');
		expect([found?.p, found?.q].sort()).toEqual([q, p].sort());
	});

	it('recovers a message through Fermat', () => {
		const p = 1000003n;
		const q = 1000033n;
		const n = p * q;
		const e = 65537n;
		const d = invert(e, (p - 1n) * (q - 1n))!;
		const c = modpow(toNumber('hi'), e, n);

		const found = fermat({ n, e, c });
		expect(found?.message).toBe('hi');
		expect(found?.d).toBe(d);
	});

	it.each([
		['apart', [1000003n, 1000033n, 1000037n]],
		['with one used twice', [1000003n, 1000003n, 1000037n]],
		['all the same', [1000003n, 1000003n, 1000003n]]
	])('reads a message under three close primes, %s', (_, primes) => {
		const n = primes.reduce((product, prime) => product * prime, 1n);
		const found = threeClose({ n, e: 65537n, c: modpow(toNumber('three'), 65537n, n) });
		expect([found?.p, found?.q, found?.r]).toEqual(primes);
		expect(found?.message).toBe('three');
	});

	it('takes only primes for the three', () => {
		// 1001 is 7 x 11 x 13, and the other two are prime.
		expect(threeClose({ n: 1001n * 1009n * 1013n, e: 65537n })).toBeNull();
		expect(threeClose({ n: 1000003n * 1000033n, e: 65537n })).toBeNull();
		// 1194649 is 1093 squared, and passes a test in base 2 alone.
		expect(threeClose({ n: 1194649n * 1194659n * 1194671n, e: 65537n })).toBeNull();
	});

	it('finds every prime of a small modulus', () => {
		const n = 10007n * 10009n * 10037n;
		const { recovered } = attack(`n = ${n}\ne = 65537\nc = ${modpow(toNumber('abc'), 65537n, n)}`);
		expect(recovered.map(({ message }) => message)).toEqual(['abc', 'abc']);
		expect(recovered[0]).toMatchObject({ p: 10007n, q: 10009n, r: 10037n });
	});

	it('uses a given p and q only when they make n', () => {
		const primes = [1000003n, 1000033n, 1000037n];
		const n = primes[0] * primes[1] * primes[2];
		const c = modpow(toNumber('three'), 65537n, n);
		const { recovered } = attack(
			`n = ${n}\ne = 65537\np = ${primes[0]}\nq = ${primes[1]}\nc = ${c}`
		);
		expect(recovered.map(({ message }) => message)).toEqual(['three']);
	});

	it('reads a message under one prime squared', () => {
		const n = 1000003n ** 2n;
		expect(fermat({ n, e: 65537n, c: modpow(toNumber('two'), 65537n, n) })?.message).toBe('two');
	});

	it('breaks two keys that share a prime', () => {
		const shared = 1000003n;
		const first = shared * 1000033n;
		const second = shared * 1000037n;

		const found = sharedFactor({ n: first, n2: second, e: 65537n });
		expect(found?.attack).toBe('Shared prime between two keys');
		expect(found?.p).toBe(shared);
	});

	it('leaves two unrelated keys alone', () => {
		// Genuinely coprime. 3233 is 61 x 53 and 3599 is 59 x 61, which share a
		// prime, so they were the wrong pair to call unrelated.
		expect(sharedFactor({ n: 3233n, n2: 2021n, e: 17n })).toBeNull();
	});

	it('reconstructs a private exponent that was chosen too small', () => {
		// Wiener's condition: d below the fourth root of n over three.
		const p = 1000003n;
		const q = 1000033n;
		const n = p * q;
		const phi = (p - 1n) * (q - 1n);

		let d = 17n;
		while (gcd(d, phi) !== 1n) d += 2n;
		const e = invert(d, phi)!;

		const found = wiener({ n, e });
		expect(found?.attack).toBe("Wiener's attack");
		expect(found?.d).toBe(d);
	});

	it('finds a small exponent hundreds of steps along', () => {
		// 2 ** 1279 - 1 and 2 ** 2203 - 1 are prime, and d is 618 bits long.
		const p = (1n << 1279n) - 1n;
		const q = (1n << 2203n) - 1n;
		const phi = (p - 1n) * (q - 1n);
		let d = 3n ** 390n + 2n;
		while (gcd(d, phi) !== 1n) d += 2n;
		expect(wiener({ n: p * q, e: invert(d, phi)! })?.d).toBe(d);
	});

	it('gives up on a key with nothing wrong with it', () => {
		// Primes far apart, ordinary exponent, no small d. Nothing here works,
		// and inventing an answer would be worse than saying so.
		const p = 1000003n;
		const q = 15485863n;
		const n = p * q;

		expect(fermat({ n, e: 65537n })).toBeNull();
		expect(wiener({ n, e: 65537n })).toBeNull();
		expect(sharedFactor({ n, e: 65537n })).toBeNull();
		expect(cubeRoot({ n, e: 65537n })).toBeNull();
	});
});

describe('a message known but for a few bytes', () => {
	// The attack never uses the primes, so any large odd number stands in for a modulus.
	const n = 10n ** 308n + 7n;
	const before = 'Good evening. The boats are in, the nets are dry, and tonight the word is ';
	const seal = (message: string, e = 3n) => ({ n, e, c: modpow(toNumber(message), e, n) });

	it.each([3n, 4n, 5n])('works out the rest under e = %s', { timeout: 20_000 }, (e) => {
		const message = `${before}pilchard`;
		const found = knownText(seal(message, e), [{ before, after: '' }], [], 15_000);
		expect(found).toMatchObject({ attack: 'Part of the message is known', message });
	});

	it('reaches a longer secret when it knows the tag', { timeout: 20_000 }, () => {
		const after = ', over.';
		const message = `${before}flag{lanterns_on_the_quay}${after}`;
		const around = [{ before, after }];
		expect(knownText(seal(message), around, [], 15_000)).toBeNull();
		expect(knownText(seal(message), around, ['CTF', 'flag'], 15_000)?.message).toBe(message);
	});

	it('is not held up by other text in the script', { timeout: 20_000 }, () => {
		const labels = ['[+] ', '> ', '? ', '! ', '# '].map((label) => `print("${label}" + name)`);
		const script = [...labels, `m = b'${before}' + secret`].join('\n');
		const { n, e, c } = seal(`${before}pilchard`);
		const { recovered } = attack(`${script}\nn = ${n}\ne = ${e}\nc = ${c}`);
		expect(recovered).toEqual([
			{
				attack: 'Part of the message is known',
				because: expect.any(String),
				message: `${before}pilchard`
			}
		]);
	});

	it('gives nothing it cannot prove', { timeout: 20_000 }, () => {
		const around = [{ before, after: '' }];
		expect(knownText(seal(`${before}${'x'.repeat(50)}`), around, ['flag'])).toBeNull();
		expect(knownText(seal(`Not that. ${before}pilchard`), around, ['flag'])).toBeNull();
		expect(knownText(seal(`${before}pilchard`, 65537n), around, ['flag'])).toBeNull();
		expect(knownText({ n, e: 3n }, around, ['flag'])).toBeNull();
	});

	it('stops within its budget', () => {
		const large = 10n ** 2466n + 7n;
		const c = modpow(toNumber(before.repeat(12)), 7n, large);
		const started = performance.now();
		expect(knownText({ n: large, e: 7n, c }, [{ before, after: '' }], ['flag'], 500)).toBeNull();
		expect(performance.now() - started).toBeLessThan(2_000);
	});

	it.each([
		["m = bytes_to_long(b'the word is ' + flag)", 'the word is ', ''],
		['m = "<" + open("flag.txt", "rb").read().strip() + b">"', '<', '>'],
		[`m = "Here's the word: " + flag`, "Here's the word: ", ''],
		["print('n = ' + str(n))", undefined, undefined],
		["m = b'the word is ' + b'pilchard'", undefined, undefined],
		["x = 'a' * 4", undefined, undefined]
	])('reads the text around a name in %s', (source, before, after) => {
		expect(textAround(source)).toEqual(before === undefined ? [] : [{ before, after }]);
	});
});

describe('the whole run', () => {
	it('reports every attack that worked', () => {
		const report = attack('n = 3233\ne = 17\nc = 2790');

		expect(report.found.n).toBe(3233n);
		expect(report.recovered.length).toBeGreaterThan(0);
		expect(report.recovered[0].message).toBeDefined();
	});

	it('reports nothing on a string that is not a key', () => {
		const report = attack('the quick brown fox jumps over the lazy dog');
		expect(report.recovered).toEqual([]);
	});

	it('survives nonsense without throwing', () => {
		expect(() => attack('n = 0\ne = 0\nc = 0')).not.toThrow();
		expect(() => attack('n = 1\ne = 1')).not.toThrow();
		expect(() => attack('')).not.toThrow();
	});
});
