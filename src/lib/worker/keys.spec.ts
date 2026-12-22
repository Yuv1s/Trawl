import { describe, expect, it } from 'vitest';
import { FOREIGN_KEPT, KEYS_KEPT, KeyPool } from './keys';

function read(text: string, name = 'note.txt') {
	const pool = new KeyPool();
	pool.read(text, name);
	return pool;
}

const texts = (pool: KeyPool) => pool.keys.map((key) => key.text);

describe('the passwords a file gives away', () => {
	it.each([
		['Password: hunter2', 'hunter2'],
		['the pin is 4821.', '4821'],
		['secret = "open sesame"', 'open sesame'],
		['The password is: correct horse battery', 'correct horse battery'],
		['passphrase correct', 'correct'],
		['DB_PASSWORD=s3cr3t!', 's3cr3t!']
	])('reads %s', (line, key) => {
		const pool = read(line);
		expect(texts(pool)).toContain(key);
		expect(pool.keys.find(({ text }) => text === key)?.sure).toBe(true);
	});

	it('takes any other line whole, and knows it is only a guess', () => {
		expect(read('hunter2').keys).toEqual([{ text: 'hunter2', origin: 'note.txt', sure: false }]);
	});

	it('takes every line of a file named for one', () => {
		expect(read('hunter2', 'password.txt').keys[0].sure).toBe(true);
	});

	it('does not see a label inside another word', () => {
		expect(read('monkey: bars').keys.every((key) => !key.sure)).toBe(true);
	});

	it('keeps labelled keys whatever else there is, and says it left some', () => {
		const pool = read(Array.from({ length: KEYS_KEPT + 100 }, (_, i) => `line${i}`).join('\n'));
		expect(pool.keys).toHaveLength(KEYS_KEPT);
		expect(pool.overflowed).toBe(true);
		pool.read('password: late', 'other.txt');
		expect(texts(pool)).toContain('late');
	});

	it('says the last place it saw one, which is the file and not the archive around it', () => {
		const pool = read('password: hunter2', 'vault.zip');
		pool.read('password: hunter2', 'readme.txt');
		expect(pool.keys.find(({ text }) => text === 'hunter2')?.origin).toBe('readme.txt');
	});

	it('keeps the place of one that has opened something', () => {
		const pool = read('password: hunter2', 'readme.txt');
		pool.keys.find(({ text }) => text === 'hunter2')!.used = true;
		pool.read('password: hunter2', 'inside.txt');
		expect(pool.keys.find(({ text }) => text === 'hunter2')?.origin).toBe('readme.txt');
	});

	it('trusts one more when a later line labels it', () => {
		const pool = read('lemon\nthe key is lemon');
		expect(pool.keys.find(({ text }) => text === 'lemon')?.sure).toBe(true);
	});

	it('gives a key one place however often it is written', () => {
		const lines = Array.from({ length: 200 }, (_, i) => `password: word${i}`).join('\n');
		const pool = read(`${lines}\n${lines}\n${lines}`);
		pool.read('password: late', 'other.txt');
		expect(texts(pool)).toContain('word199');
		expect(texts(pool)).toContain('late');
		expect(pool.overflowed).toBe(false);
	});

	it('reads an IV only from a line that names one', () => {
		const iv = '000102030405060708090a0b0c0d0e0f';
		expect(read(iv).ivs).toEqual([]);
		expect(read(`iv: ${iv}`).ivs).toEqual([iv]);
	});

	it('takes labelled lines out of a binary and leaves the rest', () => {
		const pool = new KeyPool();
		const bytes = new TextEncoder().encode('\0\x01.rodata..\0password=hunter2\0GLIBC_2.4\0');
		pool.readBinary(bytes, 'a.out');
		expect(texts(pool)).toContain('hunter2');
		expect(texts(pool)).not.toContain('GLIBC_2.4');
	});

	it.each([
		'password' + ' '.repeat(200_000) + 'x',
		'.'.repeat(200_000) + 'x',
		'key '.repeat(50_000)
	])('stays quick on a line built to be slow', (line) => {
		const started = performance.now();
		read(line);
		expect(performance.now() - started).toBeLessThan(1000);
	});

	describe('given what other files gave up', () => {
		const from = (count: number, sure = false) =>
			Array.from({ length: count }, (_, i) => ({ text: `theirs${i}`, origin: 'b.txt', sure }));

		it("keeps every key of the file's own", () => {
			const own = Array.from({ length: KEYS_KEPT }, (_, i) => `line${i}`).join('\n');
			const pool = new KeyPool();
			pool.seed({ keys: from(FOREIGN_KEPT + 10), ivs: [] });
			pool.read(own, 'a.txt');
			const alone = read(own, 'a.txt');
			expect(texts(pool).filter((text) => !text.startsWith('theirs'))).toEqual(texts(alone));
			expect(pool.keys.filter((key) => key.foreign)).toHaveLength(FOREIGN_KEPT);
		});

		it("leaves room for the file's own labelled keys to count as proof", () => {
			const pool = new KeyPool();
			pool.seed({ keys: from(200, true), ivs: [] });
			pool.read('password: mine', 'a.txt');
			expect(pool.keys.find(({ text }) => text === 'mine')?.sure).toBe(true);
			expect(pool.keys.filter((key) => key.foreign && key.sure)).toHaveLength(32);
		});

		it('counts one the file turns out to hold as its own', () => {
			const pool = new KeyPool();
			pool.seed({ keys: from(1), ivs: [] });
			pool.read('theirs0', 'a.txt');
			expect(pool.keys).toHaveLength(1);
			expect(pool.keys[0].foreign).toBeUndefined();
		});

		it('passes on as unlabelled what only another file labelled', () => {
			const pool = new KeyPool();
			pool.seed({ keys: from(1, true), ivs: [] });
			pool.read('theirs0', 'a.txt');
			expect(pool.keys).toEqual([{ text: 'theirs0', origin: 'a.txt', sure: true, lent: true }]);
		});

		it('marks its own key as lent proof, until the file labels it too', () => {
			const pool = read('theirs0', 'a.txt');
			pool.seed({ keys: from(1, true), ivs: [] });
			expect(pool.keys).toEqual([{ text: 'theirs0', origin: 'a.txt', sure: true, lent: true }]);
			pool.read('password: theirs0', 'inner.txt');
			expect(pool.keys[0].lent).toBeUndefined();
		});
	});
});
