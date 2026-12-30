import { createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { invert, modpow } from './rsa';
import {
	CIPHERTEXTS_TRIED,
	MODULI_TRIED,
	NUMBERS_READ,
	readDer,
	solveSet,
	type RsaFile
} from './rsa-set';

const utf8 = (text: string) => new TextEncoder().encode(text);
const latin1 = (bytes: Uint8Array) => Buffer.from(bytes).toString('latin1');
const toNumber = (bytes: Uint8Array) => BigInt(`0x${Buffer.from(bytes).toString('hex')}`);
const toBytes = (value: bigint, size = 0) => {
	const hex = value.toString(16);
	return new Uint8Array(
		Buffer.from(hex.padStart(Math.max(size * 2, hex.length + (hex.length % 2)), '0'), 'hex')
	);
};

function isPrime(value: bigint): boolean {
	for (const small of [3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n]) {
		if (value % small === 0n) return false;
	}
	return modpow(2n, value - 1n, value) === 1n && modpow(3n, value - 1n, value) === 1n;
}

/** The next prime after `from` that leaves e = 3 and 65537 usable. */
function prime(from: bigint): bigint {
	let value = from | 1n;
	while (value % 3n !== 2n || value % 65537n === 1n || !isPrime(value)) value += 2n;
	return value;
}

const start = (seed: bigint) => (1n << 511n) + (1n << 510n) + seed * (1n << 500n) + seed ** 7n;
const [p1, p2, p3, p4, p5, p6, p7] = [1n, 2n, 3n, 4n, 5n, 6n, 7n].map((seed) => prime(start(seed)));
const near = prime(p1 + 2n);

type Pair = { p: bigint; q: bigint; n: bigint; e: bigint; d: bigint };
const pair = (p: bigint, q: bigint, e = 65537n): Pair => ({
	p,
	q,
	n: p * q,
	e,
	d: invert(e, (p - 1n) * (q - 1n))!
});
const smallD = (() => {
	const [p, q] = [p2, p3];
	const phi = (p - 1n) * (q - 1n);
	let d = (1n << 200n) + 1n;
	while (!invert(d, phi)) d += 2n;
	return { p, q, n: p * q, e: invert(d, phi)!, d };
})();

const b64 = (value: bigint) => Buffer.from(toBytes(value)).toString('base64url');
const publicKey = ({ n, e }: Pair) =>
	createPublicKey({ key: { kty: 'RSA', n: b64(n), e: b64(e) }, format: 'jwk' });
const privateKey = ({ p, q, n, e, d }: Pair) =>
	createPrivateKey({
		key: {
			kty: 'RSA',
			n: b64(n),
			e: b64(e),
			d: b64(d),
			p: b64(p),
			q: b64(q),
			dp: b64(d % (p - 1n)),
			dq: b64(d % (q - 1n)),
			qi: b64(invert(q, p)!)
		},
		format: 'jwk'
	});
type PublicForm = 'spki' | 'pkcs1';
const pem = (key: Pair, type: PublicForm = 'spki') =>
	publicKey(key).export({ type, format: 'pem' }) as string;
const der = (key: Pair, type: PublicForm = 'spki') =>
	new Uint8Array(publicKey(key).export({ type, format: 'der' }));

const encrypt = (message: Uint8Array, { n, e }: Pair) => modpow(toNumber(message), e, n);
const padded = (message: Uint8Array, size = 128) =>
	new Uint8Array([0, 2, ...Array(size - 3 - message.length).fill(7), 0, ...message]);

const tlv = (tag: number, ...parts: Uint8Array[]) => {
	const body = Buffer.concat(parts);
	const length = body.length < 128 ? [body.length] : [0x82, body.length >> 8, body.length & 0xff];
	return new Uint8Array([tag, ...length, ...body]);
};
const integer = (value: bigint) => {
	const bytes = toBytes(value);
	return tlv(2, bytes[0] & 0x80 ? new Uint8Array([0, ...bytes]) : bytes);
};
const certificate = (key: Pair) =>
	tlv(
		0x30,
		tlv(0x30, tlv(0xa0, integer(2n)), integer(9n), ...Array(4).fill(tlv(0x30)), der(key)),
		tlv(0x30),
		tlv(3, new Uint8Array(65))
	);

const FLAG = 'flag{across_the_files}';
const readable = (bytes: Uint8Array) => {
	const shown = bytes.filter((byte) => byte >= 32 && byte < 127).length;
	return shown >= bytes.length * 0.85 || latin1(bytes).startsWith('\x89PNG');
};
const file = (name: string, content: string | Uint8Array): RsaFile => ({
	name,
	bytes: typeof content === 'string' ? utf8(content) : content
});
function solve(files: RsaFile[], time = 10_000) {
	const { found, left } = solveSet(files, readable, time, ['flag']);
	return {
		left,
		made: found.map(({ how, key, from, bytes }) => ({
			how,
			key,
			text: latin1(bytes),
			from: from.map((at) => files[at].name)
		}))
	};
}
/** The same answer with the files in either order. */
function both(files: RsaFile[]) {
	const [one, other] = [solve(files), solve([...files].reverse())];
	expect(other.made.map(({ text }) => text).sort()).toEqual(
		one.made.map(({ text }) => text).sort()
	);
	return one;
}

const plain = pair(p1, p4);
const close = pair(p1, near);
const cubed = pair(p5, p6, 3n);

describe('a key in one file and a ciphertext in another', () => {
	const cipher = encrypt(padded(utf8(FLAG)), plain);
	const raw = toBytes(cipher, 128);
	const forms: [string, string | Uint8Array][] = [
		['raw', raw],
		['hex', `${Buffer.from(raw).toString('hex')}\n`],
		['base64', Buffer.from(raw).toString('base64')],
		['one integer', `${cipher}\n`],
		['one hex integer', `0x${cipher.toString(16)}`]
	];
	const keys: [string, string | Uint8Array][] = [
		['PKCS #8 PEM', privateKey(plain).export({ type: 'pkcs8', format: 'pem' }) as string],
		['PKCS #1 PEM', privateKey(plain).export({ type: 'pkcs1', format: 'pem' }) as string],
		['PKCS #8 DER', new Uint8Array(privateKey(plain).export({ type: 'pkcs8', format: 'der' }))],
		['PKCS #1 DER', new Uint8Array(privateKey(plain).export({ type: 'pkcs1', format: 'der' }))],
		['p and q', `p = ${plain.p}\nq = ${plain.q}\ne = 65537`],
		['n and d', `N: 0x${plain.n.toString(16)}\nD: ${plain.d}`]
	];

	it.each(forms)('opens a ciphertext that is %s', (_, content) => {
		const { made } = both([file('flag.enc', content), file('key.pem', keys[0][1])]);
		expect(made).toEqual([
			{ how: 'with a private key', key: false, text: FLAG, from: ['flag.enc', 'key.pem'] }
		]);
	});

	it.each(keys)('opens it with a key as %s', (_, content) => {
		const { made } = both([file('flag.enc', raw), file('key', content)]);
		expect(made.map(({ text }) => text)).toEqual([FLAG]);
	});

	it.each([
		['close primes', close, 'because its primes are too close together'],
		['a small private exponent', smallD, 'because its private exponent is too small']
	])('breaks a public key with %s', (_, key, how) => {
		const sealed = toBytes(encrypt(padded(utf8(FLAG)), key), 128);
		for (const form of ['spki', 'pkcs1'] as const) {
			for (const content of [pem(key, form), der(key, form)]) {
				const { made } = both([file('flag.enc', sealed), file('pub', content)]);
				expect(made).toEqual([{ how, key: false, text: FLAG, from: ['flag.enc', 'pub'] }]);
			}
		}
	});

	it.each([
		['three close primes', near],
		['two close primes, one used twice', p1]
	])('breaks a public key made of %s', (_, second) => {
		const third = prime(near + 2n);
		const n = p1 * second * third;
		const pub = file('pub.txt', `n = ${n}\ne = 65537`);
		const how = 'because its primes are too close together';
		const sealed = file('flag.enc', `${modpow(toNumber(utf8(FLAG)), 65537n, n)}`);
		expect(both([sealed, pub]).made).toEqual([
			{ how, key: false, text: FLAG, from: ['flag.enc', 'pub.txt'] }
		]);

		const other = file(
			'other.enc',
			`${modpow(toNumber(new Uint8Array(150).fill(200)), 65537n, n)}`
		);
		const [key] = both([other, pub]).made;
		expect(key).toMatchObject({ how, key: true, from: ['pub.txt'] });
		expect(key.text).toContain(`r = ${third}\n`);
	});

	it('takes the root of a small message under e = 3', () => {
		const { made } = both([
			file('flag.enc', `${encrypt(utf8(FLAG), cubed)}`),
			file('pub.pem', pem(cubed))
		]);
		expect(made).toMatchObject([{ how: 'by taking a root, because e is only 3', text: FLAG }]);
	});

	it('keeps every byte of a message that is a file', () => {
		const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 13, 10, 26, 10, 0, 0, 0, 13]);
		const sealed = toBytes(encrypt(png, plain), 128);
		const { made } = both([file('flag.enc', sealed), file('key', keys[0][1])]);
		expect(made.map(({ text }) => text)).toEqual([latin1(png)]);
	});

	it('joins a message encrypted a letter at a time', () => {
		const list = [...utf8(FLAG)].map((byte) => modpow(BigInt(byte), plain.e, plain.n));
		const { made } = both([
			file('out.txt', `n = ${plain.n}\ne = 65537\nc = [${list.join(', ')}]`),
			file('key.pem', keys[0][1])
		]);
		expect(made.map(({ text }) => text)).toEqual([FLAG]);
	});

	it.each([
		['close primes', close, padded(utf8(FLAG))],
		['a small private exponent', smallD, padded(utf8(FLAG))],
		['e = 3', cubed, utf8(FLAG)]
	])('takes e from a key with %s beside n and c', (_, key, message) => {
		const { made } = both([
			file('out.txt', `n = ${key.n}\nc = ${encrypt(message, key)}`),
			file('pub.pem', pem(key))
		]);
		expect(made).toMatchObject([{ text: FLAG, from: ['out.txt', 'pub.pem'] }]);
	});

	it('makes nothing of a message with pieces missing', () => {
		const piece = `${encrypt(utf8('A'), plain)}`;
		const key = file('key.pem', keys[0][1]);
		const list = (parts: string[]) =>
			solve([file('out.txt', `n = ${plain.n}\ne = 65537\nc = [${parts}]`), key]);
		const long = list(Array(NUMBERS_READ + 88).fill(piece));
		expect([long.made, long.left.numbers]).toEqual([[], 88]);
		const holed = list([piece, '9'.repeat(3000), piece]);
		expect([holed.made, holed.left.numbers]).toEqual([[], 1]);
		expect(list([piece, piece]).made).toMatchObject([{ text: 'AA' }]);
	});

	it('leaves to the walk what one file already gives', () => {
		const c = encrypt(utf8(FLAG), smallD);
		const text = JSON.stringify({ n: `${smallD.n}`, e: `${smallD.e}`, c: `${c}` });
		expect(solve([file('one.json', text)]).made).toEqual([]);
		const given = `n = ${plain.n}\nd = ${plain.d}\nc = ${encrypt(utf8(FLAG), plain)}`;
		expect(solve([file('one.txt', given)]).made).toEqual([]);
		expect(both([file('one.txt', given), file('pub.pem', pem(plain))]).made).toEqual([]);
	});
});

describe('two keys that share a prime', () => {
	const [a, b] = [pair(p1, p7), pair(p2, p7)];

	it('gives both keys when nothing is encrypted', () => {
		const { made } = both([file('a.crt', certificate(a)), file('b.crt', certificate(b))]);
		expect(made).toHaveLength(2);
		expect(made[0]).toMatchObject({ key: true, how: 'with a prime two keys share' });
		expect(made[0].text).toContain(`d = ${a.d}\n`);
		expect(made[1].text).toContain(`d = ${b.d}\n`);
	});

	it('opens the ciphertext when something is', () => {
		const sealed = toBytes(encrypt(padded(utf8(FLAG)), b), 128);
		const { made } = both([
			file('a.crt', certificate(a)),
			file('b.crt', certificate(b)),
			file('c', sealed)
		]);
		expect(made.find(({ key }) => !key)).toMatchObject({
			text: FLAG,
			from: ['c', 'b.crt', 'a.crt']
		});
	});

	it('reads n1 and n2 from one file, with c under either', () => {
		const text = `n1 = ${a.n}\nn2 = ${b.n}\ne = 65537\nc = ${encrypt(utf8(FLAG), b)}`;
		expect(solve([file('out.txt', text)]).made.map(({ text }) => text)).toContain(FLAG);
		const list = `n = [${a.n}, ${b.n}]\ne = 65537\nc = ${encrypt(utf8(FLAG), b)}`;
		expect(solve([file('out.txt', list)]).made.map(({ text }) => text)).toContain(FLAG);
	});
});

describe('one message under three keys', () => {
	const keys = [pair(p1, p2, 3n), pair(p3, p4, 3n), pair(p5, p6, 3n)];
	const message = utf8(`${FLAG} ${'padding it out so that its cube wraps '.repeat(2)}`);
	const sent = keys.map((key) => ({ n: key.n, c: encrypt(message, key) }));
	const text = latin1(message);

	it('finds it in three files of numbers', () => {
		const { made } = both(
			sent.map(({ n, c }, at) => file(`${at}.txt`, `n = ${n}\ne = 3\nc = ${c}`))
		);
		expect(made).toEqual([
			{
				how: 'from three copies, because e is only 3',
				key: false,
				text,
				from: ['0.txt', '1.txt', '2.txt']
			}
		]);
	});

	it('pairs three keys with three raw ciphertexts by number', () => {
		const files = sent.flatMap(({ c }, at) => [
			file(`key${at + 1}.pem`, pem(keys[at])),
			file(`msg${at + 1}.bin`, toBytes(c, 128))
		]);
		expect(both(files).made).toMatchObject([{ text }]);
		const unnumbered = files.map((one, at) => ({ ...one, name: `${'abcdef'[at]}` }));
		expect(solve(unnumbered, 500).made).toEqual([]);
	});

	it.each([
		['lists', `n = [${sent.map(({ n }) => n)}]\ne = 3\nc = [${sent.map(({ c }) => c)}]`],
		[
			'names',
			`e = 3\n${sent.map(({ n, c }, at) => `n${at + 1} = ${n}\nc${at + 1} = ${c}`).join('\n')}`
		],
		['JSON', JSON.stringify(sent.map(({ n, c }) => ({ n: `${n}`, e: 3, c: `${c}` })))]
	])('finds it in one file, as %s', (_, content) => {
		expect(solve([file('out.txt', content)]).made).toMatchObject([{ text, from: ['out.txt'] }]);
	});

	it('needs three moduli', () => {
		const two = [sent[0], sent[1], sent[1]];
		const files = two.map(({ n, c }, at) => file(`${at}`, `n = ${n}\ne = 3\nc = ${c}`));
		expect(solve(files).made).toEqual([]);
	});
});

describe('a script that gives the rest of the message', () => {
	const before = 'Good evening. The boats are in, the nets are dry, and tonight the word is ';
	const script = file('gen.py', `m = bytes_to_long(b'${before}' + flag)\nc = pow(m, e, n)`);
	const c = encrypt(utf8(before + FLAG), cubed);

	it('works out the flag', { timeout: 30_000 }, () => {
		const { made } = both([script, file('out.txt', `N: ${cubed.n}\nC: ${c}\ne: 3`)]);
		expect(made).toEqual([
			{
				how: 'because a script gives the rest of the message',
				key: false,
				text: before + FLAG,
				from: ['out.txt', 'gen.py']
			}
		]);
	});

	it('reads text that is not all ASCII', { timeout: 30_000 }, () => {
		const accented = before.replace('Good evening', 'Olá, você');
		const sealed = encrypt(utf8(accented + FLAG), cubed);
		const { made } = solve([
			file('gen.py', `m = '${accented}' + flag`),
			file('out.txt', `n = ${cubed.n}\nc = ${sealed}\ne = 3`)
		]);
		expect(made.map(({ text }) => text)).toEqual([latin1(utf8(accented + FLAG))]);
	});

	it('leaves it to the walk when one file holds both', () => {
		const text = `${latin1(script.bytes)}\n# n = ${cubed.n}\n# e = 3\n# c = ${c}`;
		expect(solve([file('gen.py', text), file('notes', 'nothing')]).made).toEqual([]);

		const slow = `${latin1(script.bytes)}\nn = ${10n ** 2466n + 7n}\ne = 7\nc = ${10n ** 2400n + 1n}`;
		const { left } = solve([file('gen.py', slow), file('notes', 'nothing')], 3_000);
		expect(left.checks).toBe(0);
	});

	it('leaves out a message the walk finds without the script', () => {
		const text = `n = ${10n ** 2466n + 7n}\ne = 3\nc = ${toNumber(utf8(before + 'pilchard')) ** 3n}`;
		expect(solve([script, file('out.txt', text)]).made).toEqual([]);
	});

	it('counts the check when the clock stops it', () => {
		const e = 7n;
		const n = 10n ** 2466n + 7n;
		const out = file('out.txt', `n = ${n}\ne = ${e}\nc = ${n - 12345n}`);
		expect(solve([script, out], 3_000).left.checks).toBeGreaterThan(0);
	});
});

describe('files that give nothing', () => {
	const elliptic = generateKeyPairSync('ec', { namedCurve: 'P-256' });
	const message = utf8(FLAG);
	it.each<[string, RsaFile[]]>([
		['unrelated keys', [file('a', pem(plain)), file('b', pem(pair(p2, p3)))]],
		['one key twice', [file('a', pem(plain)), file('b', der(plain))]],
		['small numbers that share a factor', [file('a', 'n = 100015'), file('b', 'n = 100085')]],
		[
			'a square',
			[file('a', `n = ${p1 * p1}\ne = 65537`), file('c', toBytes(encrypt(message, plain), 128))]
		],
		[
			'a ciphertext for another key',
			[
				file('a', privateKey(plain).export({ type: 'pkcs8', format: 'pem' }) as string),
				file('c', toBytes(encrypt(padded(message), pair(p2, p3)), 128))
			]
		],
		[
			'a ciphertext of the wrong length',
			[
				file('a', privateKey(plain).export({ type: 'pkcs8', format: 'pem' }) as string),
				file('c', toBytes(encrypt(padded(message), plain), 129))
			]
		],
		[
			'an ECDSA signature',
			[
				file('a', pem(plain)),
				file('s', new Uint8Array(sign('sha256', message, elliptic.privateKey)))
			]
		]
	])('makes nothing of %s', (_, files) => {
		expect(both(files).made).toEqual([]);
	});

	it.each([
		['an elliptic curve key', elliptic.publicKey.export({ type: 'spki', format: 'pem' }) as string],
		[
			'an OpenSSH key',
			'-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA==\n-----END OPENSSH PRIVATE KEY-----'
		],
		['a key with no end', '-----BEGIN PUBLIC KEY-----\nMIGf'],
		[
			'a key over 64 KB',
			`-----BEGIN PUBLIC KEY-----\n${'A'.repeat(100_000)}\n-----END PUBLIC KEY-----`
		]
	])('says it could not read %s', (_, content) => {
		const { made, left } = solve([file('a', content), file('b', pem(plain))]);
		expect(made).toEqual([]);
		expect(left.unread).toBe(1);
	});
});

describe('DER', () => {
	it('reads a certificate openssl made', () => {
		const text =
			'MIICCDCCAXGgAwIBAgIUDYoeEwnHBALd5s0P09Tz+3rZT0kwDQYJKoZIhvcNAQELBQAwFTETMBEGA1UEAwwKdHJhd2wgdGVzdDAgFw0yNjEyMjQyMjE0NTlaGA8yMTI2MTEzMDIyMTQ1OVowFTETMBEGA1UEAwwKdHJhd2wgdGVzdDCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEA48btxUQcW2ikjoJsqrPTDLQ9mm7nCpYGdnqsw1KUbXZjXK4AR3DZXa11ABGfe22pi3MG5tJuVJahHAdEiSiSCJNJw1shSjQWsnn7Xn96+LYRubG33L0PnY0TZqk600/rUDx+vCRGg8bkhnU4v+hICgpK5M6zKpWmN6g96l0FqFcCAwEAAaNTMFEwHQYDVR0OBBYEFEguxCL4IlC7KGGe3JiiesEDQrToMB8GA1UdIwQYMBaAFEguxCL4IlC7KGGe3JiiesEDQrToMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADgYEAplv47JRZrx6WX5+Z25r3Y7kryfrwOgAl1wjXL97JOQXjK0FJBSgjIbu5ptW4j6TFDUaFtTD2NUSAgGxCGddKEgLR0OljKVp911sUm6y/veH6CBoAdMv05rp9s6hl4fy/vjcSUNfBw2rdrAVb6HbWJIJeICq3vn4lLNS3A/W2/sQ=';
		const bytes = new Uint8Array(Buffer.from(text, 'base64'));
		const key = readDer(bytes, false);
		expect(key?.e).toBe(65537n);
		expect(key?.n?.toString(16)).toMatch(/^e3c6edc5441c5b68a48e826c/);
	});

	const good = [...der(plain, 'pkcs1')];
	const signature = tlv(0x30, integer(p1), integer(p2));
	it.each<[string, number[] | Uint8Array]>([
		['nothing', []],
		['a length past the end', good.slice(0, -1)],
		['bytes after the end', [...good, 0]],
		['an indefinite length', [0x30, 0x80, ...good.slice(4), 0, 0]],
		['a length of length alone', [0x30, 0x84]],
		['an integer over the limit', tlv(0x30, integer(1n << 8192n), integer(3n))],
		['a negative modulus', tlv(0x30, tlv(2, new Uint8Array(128).fill(0xff)), integer(3n))],
		['an empty integer', tlv(0x30, tlv(2), integer(3n))],
		['a signature', signature],
		[
			'a deep nest',
			Array.from({ length: 1000 }).reduce<Uint8Array>(
				(inner) => tlv(0x30, inner),
				new Uint8Array(good)
			)
		]
	])('refuses %s', (_, bytes) => {
		expect(readDer(new Uint8Array(bytes), false)).toBeNull();
	});

	it.each([0n, 1n << 1023n])('uses no modulus of %s', (n) => {
		const files = [
			file('a', tlv(0x30, integer(n), integer(3n))),
			file('b', `n = ${n}\ne = 3\nc = 8`)
		];
		expect(solve(files).made).toEqual([]);
	});
});

describe('limits', () => {
	const size = 1 << 18;
	it.each([
		['n and spaces', `n${' '.repeat(size)}`],
		['n and space, over and over', 'n '.repeat(size / 2)],
		['unclosed lists', 'n=['.repeat(size / 3)],
		['a long list', `n=[${'7,'.repeat(size / 2)}]`],
		['long numbers', `n = ${'9'.repeat(size)}`],
		['quotes and pluses', `'a'+`.repeat(size / 4)],
		['one quote and spaces', `'a'${' '.repeat(size)}`],
		['a name that never ends', `'a'+${'b'.repeat(size)}`],
		['calls', `'a'+${'b()'.repeat(size / 3)}`],
		['open keys', '-----BEGIN PUBLIC KEY-----'.repeat(size / 26)]
	])('is not held up by 256 KB of %s', (_, content) => {
		const started = performance.now();
		expect(solve([file('a', content), file('b', pem(plain))]).made).toEqual([]);
		expect(performance.now() - started).toBeLessThan(2_000);
	});

	it('counts what it leaves out', () => {
		const n = (at: number) => plain.n + 2n * BigInt(at);
		const many = Array.from({ length: MODULI_TRIED + 3 }, (_, at) => `n${at} = ${n(at)}`);
		expect(solve([file('a', many.join('\n'))]).left.moduli).toBe(3);

		const sealed = Array.from({ length: CIPHERTEXTS_TRIED + 2 }, (_, at) =>
			file(`c${at}`, `${n(at) - 5n}`)
		);
		expect(solve([file('k', pem(plain)), ...sealed]).left.ciphertexts).toBe(2);

		expect(solve([file('a', `n = ${'9'.repeat(3000)}`)]).left.numbers).toBe(1);
		expect(solve([file('a', pem(plain)), file('b', pem(cubed))], -1).left.checks).toBeGreaterThan(
			0
		);
	});

	it('tries 512 of the 560 threes that 16 ciphertexts make', () => {
		const primes = Array.from({ length: 32 }, (_, at) =>
			prime((1n << 130n) + BigInt(at) * (1n << 90n))
		);
		const lines = Array.from({ length: 16 }, (_, at) => {
			const modulus = primes[at * 2] * primes[at * 2 + 1];
			return `n${at} = ${modulus}\nc${at} = ${modulus - 12345n - BigInt(at)}`;
		});
		const { made, left } = solve([file('a', `e = 3\n${lines.join('\n')}`)], 2_000);
		expect(made).toEqual([]);
		expect(left.threes).toBe(48);
	});
});
