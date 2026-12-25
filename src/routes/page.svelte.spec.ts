import { page, userEvent } from 'vitest/browser';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { render } from 'vitest-browser-svelte';
import { setTourChoice } from '$lib';
import { modpow } from '$lib/analysis/rsa';
import { buildPixelDemo } from '$lib/tour/demo';
import { ascii, concat, littleEndian, locked, noise, zipFile } from '$lib/worker/fixtures';
import type { AnalysisRequest, AnalysisResponse } from '$lib/worker/protocol';
import { TIME_LIMIT } from '$lib/worker/supervisor';
import Page from './+page.svelte';

const WAIT = { timeout: 60_000 };
const FLAG = 'flag{from_two_files}';

const utf8 = (text: string) => new TextEncoder().encode(text);
const file = (name: string, content: string | Uint8Array<ArrayBuffer>) =>
	new File([content], name, { lastModified: 0 });
/** A flag XORed with a password, in hex: readable only with the password. */
const sealed = (password: string) => {
	const key = utf8(password);
	return Array.from(utf8(FLAG), (byte, at) =>
		(byte ^ key[at % key.length]).toString(16).padStart(2, '0')
	).join('');
};

function drop(...files: File[]) {
	const input = document.querySelector<HTMLInputElement>('input[type=file]');
	if (!input) throw new Error('no file input on the page');
	const transfer = new DataTransfer();
	for (const one of files) transfer.items.add(one);
	input.files = transfer.files;
	input.dispatchEvent(new Event('change', { bubbles: true }));
}

const rows = () =>
	[...document.querySelectorAll('.files li')].map((row) => ({
		name: row.querySelector('.name')!.textContent,
		state: row.querySelector('.state')!.textContent!.trim(),
		detail: row.querySelector('.detail')?.textContent ?? '',
		current: row.querySelector('button')!.getAttribute('aria-current') === 'true'
	}));
const settled = (count: number) =>
	expect
		.poll(() => document.querySelector('.files .progress')?.textContent, WAIT)
		.toBe(`${count} files`);
const recovered = () => document.querySelector('.recovered')?.textContent ?? '';

/** A 24-bit BMP, whose rows of 64 pixels need no padding. */
const SIDE = 64;
const bmp = (pixels: Uint8Array) =>
	concat(
		ascii('BM'),
		littleEndian([4, 54 + pixels.length], [4, 0], [4, 54], [4, 40], [4, SIDE], [4, SIDE]),
		littleEndian([2, 1], [2, 24], [4, 0], [4, 0], [4, 0], [4, 0], [4, 0], [4, 0]),
		pixels
	);
const xor = (a: Uint8Array, b: Uint8Array) => a.map((byte, at) => byte ^ b[at]);
const cut = (bytes: Uint8Array, ...at: number[]) =>
	[0, ...at].map((from, i) => bytes.slice(from, at[i]));
const summary = () => rows().map(({ name, state }) => `${name}: ${state}`);
const notes = () => document.querySelector('.files div[role=status]')?.textContent ?? '';

type HiveKey = { name: string; time?: string; values?: [string, string][]; keys?: HiveKey[] };
const utf16 = (text: string) =>
	littleEndian(...Array.from(text, (c): [2, number] => [2, c.charCodeAt(0)]));
/** A registry hive holding one tree of keys, each value of which is text. */
function hiveFile(root: HiveKey): Uint8Array<ArrayBuffer> {
	const cells: Uint8Array[] = [concat(ascii('hbin'), new Uint8Array(28))];
	let end = 32;
	const cell = (...parts: Uint8Array[]) => {
		const body = concat(...parts);
		const size = Math.ceil((4 + body.length) / 8) * 8;
		cells.push(littleEndian([4, 2 ** 32 - size]), body, new Uint8Array(size - 4 - body.length));
		end += size;
		return end - size;
	};
	const list = (offsets: number[]) => offsets.map((at): [4, number] => [4, at]);
	const none = 2 ** 32 - 1;
	const write = ({
		name,
		time = '2024-06-01T12:00:00Z',
		values = [],
		keys = []
	}: HiveKey): number => {
		const stored = values.map(([title, text]) => {
			const data = cell(utf16(text));
			const about = littleEndian(
				[2, title.length],
				[4, text.length * 2],
				[4, data],
				[4, 1],
				[2, 1],
				[2, 0]
			);
			return cell(ascii('vk'), about, ascii(title));
		});
		const valueList = stored.length ? cell(littleEndian(...list(stored))) : none;
		const under = keys.map(write);
		const keyList = under.length
			? cell(ascii('li'), littleEndian([2, under.length], ...list(under)))
			: none;
		const ticks = BigInt(Date.parse(time)) * 10_000n + 116_444_736_000_000_000n;
		return cell(
			ascii('nk'),
			littleEndian([2, 0x20], [4, Number(ticks & 0xffffffffn)], [4, Number(ticks >> 32n)]),
			littleEndian([4, 0], [4, none], [4, under.length], [4, 0], [4, keyList], [4, none]),
			littleEndian([4, stored.length], [4, valueList], [4, none], [4, none]),
			new Uint8Array(20),
			littleEndian([2, name.length], [2, 0]),
			ascii(name)
		);
	};
	const top = write(root);
	const head = concat(
		ascii('regf'),
		new Uint8Array(16),
		littleEndian([4, 1], [4, 5], [4, 1], [4, 0], [4, top], [4, end])
	);
	return concat(head, new Uint8Array(4096 - head.length), ...cells);
}
/** One key inside others that hold nothing else. */
const inside = (path: string, last: HiveKey): HiveKey =>
	path.split('/').reduceRight<HiveKey>((under, name) => ({ name, keys: [under] }), last);

/** What three hives of one machine keep about one stick, whose volume was named after a flag. */
function machine(): Record<'SYSTEM' | 'SOFTWARE' | 'NTUSER.DAT', Uint8Array<ArrayBuffer>> {
	const model = 'Disk&Ven_SanDisk&Prod_Cruzer&Rev_1.26';
	const id = '{0a1b2c3d-1111-2222-3333-444455556666}';
	const stick = `_??_USBSTOR#${model}#4C531001&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}`;
	const seen = { name: '4C531001&0', time: '2024-06-01T12:00:00Z' };
	const name: [string, string] = ['FriendlyName', 'flag{named_the_stick}'];
	return {
		SYSTEM: hiveFile({
			name: 'ROOT',
			keys: [
				inside('ControlSet001/Enum/USBSTOR', { name: model, keys: [seen] }),
				{ name: 'MountedDevices', values: [[`\\??\\Volume${id}`, stick]] },
				{ name: 'Select' }
			]
		}),
		SOFTWARE: hiveFile(
			inside('ROOT/Microsoft/Windows Portable Devices/Devices', {
				name: `SWD#WPDBUSENUM#${stick.toUpperCase()}`,
				time: '2024-06-01T12:00:05Z',
				values: [name]
			})
		),
		'NTUSER.DAT': hiveFile(
			inside('ROOT/Software/Microsoft/Windows/CurrentVersion/Explorer/MountPoints2', {
				name: id.toUpperCase(),
				time: '2024-06-02T08:00:00Z'
			})
		)
	};
}

/** Every kind of thing two or more files can hide between them, with what Trawl makes of each. */
/** A new 2,048-bit private key, and a message padded and encrypted under it. */
async function keyAndCiphertext(message: Uint8Array) {
	const { privateKey, publicKey } = await crypto.subtle.generateKey(
		{
			name: 'RSASSA-PKCS1-v1_5',
			modulusLength: 2048,
			publicExponent: new Uint8Array([1, 0, 1]),
			hash: 'SHA-256'
		},
		true,
		['sign', 'verify']
	);
	const der = new Uint8Array(await crypto.subtle.exportKey('pkcs8', privateKey));
	const body = btoa(String.fromCharCode(...der)).replace(/.{64}/g, '$&\n');
	const { n } = await crypto.subtle.exportKey('jwk', publicKey);
	const hex = (bytes: Iterable<number>) =>
		Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
	const modulus = atob(n!.replaceAll('-', '+').replaceAll('_', '/'));
	const padded = [0, 2, ...Array(253 - message.length).fill(9), 0, ...message];
	const sealed = modpow(
		BigInt(`0x${hex(padded)}`),
		65537n,
		BigInt(`0x${hex(Array.from(modulus, (char) => char.charCodeAt(0)))}`)
	);
	return {
		pem: `-----BEGIN PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----\n`,
		sealed: Uint8Array.from(sealed.toString(16).padStart(512, '0').match(/../g)!, (pair) =>
			parseInt(pair, 16)
		)
	};
}

async function handout(): Promise<{ files: [string, Uint8Array][]; made: string[] }> {
	const share = noise(SIDE * SIDE * 3, 3);
	const secret = new Uint8Array(share.length).map((_, at) =>
		at % (SIDE * 3) > 60 && at > 6000 ? 180 : 20
	);
	const text = utf8('Meet at the harbour wall at nine. flag{one_time_pad} is the word.');
	const pad = noise(text.length, 4);
	const plain = noise(900, 5);
	const changed = plain.slice();
	utf8('flag{byte_differences}').forEach((letter, at) => (changed[at * 30] ^= letter));
	const picture = demo();
	const rsa = await keyAndCiphertext(utf8('flag{a_key_elsewhere}'));
	const vault = zipFile([await locked('in.txt', utf8('flag{locked_and_split}'), 'hunter2')]);
	return {
		files: [
			['share/a.bmp', bmp(share)],
			['share/b.bmp', bmp(xor(share, secret))],
			['pad/key', pad],
			['pad/message', xor(text, pad)],
			['bytes/x.bin', plain],
			['bytes/y.bin', changed],
			...cut(picture, 300, 700).map((part, at): [string, Uint8Array] => [`p/pic.${at}`, part]),
			...cut(vault, 40).map((part, at): [string, Uint8Array] => [`v/v.zip.00${at + 1}`, part]),
			['rsa/flag.enc', rsa.sealed],
			['rsa/key.pem', utf8(rsa.pem)],
			['note.txt', utf8('password: hunter2')]
		],
		made: [
			'a.bmp XOR b.bmp: no flag',
			'flag.enc, decrypted: 1 flag',
			'key XOR message: 1 flag',
			'pic.0 to pic.2, joined: 1 flag',
			'v.zip.001 to v.zip.002, joined: 1 flag',
			'where x.bin and y.bin differ: 1 flag'
		]
	};
}

const RealWorker = window.Worker;
const realTimeout = window.setTimeout;
const demo = () => buildPixelDemo().bytes.slice();

describe('several files at once', () => {
	let unmount: (() => PromiseLike<void>) | undefined;

	beforeEach(async () => {
		setTourChoice('skip');
		unmount = (await render(Page)).unmount;
	});
	afterEach(async () => {
		await unmount?.();
		window.Worker = RealWorker;
		window.setTimeout = realTimeout;
	});

	let workers = 0;
	type Send = (request: AnalysisRequest) => void;
	/** Puts `handle` between the page and its worker, from a fresh page on. */
	async function through(
		handle: (request: AnalysisRequest, send: Send, fail: () => void) => void,
		alter: (answer: AnalysisResponse) => void = () => {}
	) {
		window.Worker = class extends RealWorker {
			constructor(...how: ConstructorParameters<typeof Worker>) {
				super(...how);
				workers += 1;
				// Added before the page's own listener, so it runs first.
				this.addEventListener('message', ({ data }) => alter(data));
			}
			postMessage(request: AnalysisRequest) {
				const fail = () => this.dispatchEvent(new Event('error'));
				handle(request, (sent) => super.postMessage(sent), fail);
			}
		};
		// Anything already running came from the real one.
		await unmount?.();
		unmount = (await render(Page)).unmount;
	}

	it('opens a file with a password from one read before it', WAIT, async () => {
		drop(file('z.txt', sealed('hunter2')), file('b.txt', 'password: hunter2'));
		await settled(2);
		expect(rows().map(({ state }) => state)).toEqual(['no flag', '1 flag']);
		await expect.poll(() => rows()[1].current).toBe(true);
	});

	it('reads one file with a password from another, and opens it', WAIT, async () => {
		drop(file('b.txt', 'password: hunter2'), file('a.txt', sealed('hunter2')));
		await settled(2);

		expect(recovered()).toContain(FLAG);
		expect(recovered()).toContain('a.txt');
		const [first, second] = rows();
		expect(first).toMatchObject({ name: 'a.txt', state: '1 flag', current: true });
		expect(second).toMatchObject({ name: 'b.txt', state: 'no flag', current: false });
	});

	it('makes one USB timeline from the hives of a machine', WAIT, async () => {
		const { SYSTEM, SOFTWARE, 'NTUSER.DAT': user } = machine();
		drop(
			file('NTUSER.DAT', user),
			file('SOFTWARE', SOFTWARE),
			file('SYSTEM', SYSTEM),
			file('SAM', SYSTEM.slice(0, 5000))
		);
		await settled(5);
		const made = rows().at(-1)!;
		expect(made).toMatchObject({ name: 'USB timeline, 3 hives', state: '1 flag' });
		expect(made.detail).toContain('joined from NTUSER.DAT, SOFTWARE and SYSTEM');
		expect(notes()).toContain('could not read 1 registry hive for the USB timeline');
	});

	it('makes the same timeline from hives inside one archive', WAIT, async () => {
		const entries = Object.entries(machine()).map(([name, data]) => ({ name: `C/${name}`, data }));
		drop(file('disk.zip', zipFile(entries)));
		await expect.poll(() => rows().at(-1)?.name, WAIT).toBe('USB timeline, 3 hives');
		expect(rows().at(-1)!.detail).toContain('C/SYSTEM in disk.zip');
	});

	it('shows no list for a lone file', WAIT, async () => {
		drop(file('a.txt', FLAG));
		await expect.poll(recovered, WAIT).toContain(FLAG);
		expect(rows()).toEqual([]);
	});

	it('lists an empty file with its reason, and reads the rest', WAIT, async () => {
		drop(file('a.txt', ''), file('b.txt', FLAG));
		await settled(2);
		expect(rows()[0]).toMatchObject({ state: 'not read' });
		expect(rows()[0].detail).toMatch(/empty/);
		expect(rows()[1].state).toBe('1 flag');
	});

	it('lists the sixty-fifth file, and says why it was not read', WAIT, async () => {
		drop(...Array.from({ length: 65 }, (_, i) => file(`f${100 + i}`, `line ${i}`)));
		await settled(65);
		const last = rows().at(-1)!;
		expect(last).toMatchObject({ name: 'f164', state: 'not read' });
		expect(last.detail).toMatch(/64 files at a time/);
		expect(rows().filter(({ state }) => state === 'not read')).toHaveLength(1);
	});

	async function pressPlane() {
		await page.getByRole('button', { name: /^Bit-plane wall/ }).click();
		await expect.poll(() => document.querySelector('.plane') !== null).toBe(true);
		document.querySelector<HTMLButtonElement>('.plane')!.click();
	}

	/** Opens the first bit plane, and waits until its pixels are drawn. */
	async function openPlane() {
		await pressPlane();
		await expect
			.poll(() => {
				const canvas = document.querySelector<HTMLCanvasElement>('.canvas-scroll canvas');
				return canvas?.getContext('2d')?.getImageData(0, 0, 1, 1).data[3];
			}, WAIT)
			.toBe(255);
	}

	it('answers a panel from the file on screen, whichever was read last', WAIT, async () => {
		drop(file('a.png', buildPixelDemo().bytes.slice()), file('z.txt', 'nothing here'));
		await settled(2);
		await page.getByRole('button', { name: /^a\.png/ }).click();
		await openPlane();
	});

	it('reads the rest after one file ends the worker, and still answers panels', WAIT, async () => {
		await through((request, send, fail) => {
			if (request.kind === 'analyse' && request.name === 'a.bin') setTimeout(fail);
			else send(request);
		});
		drop(file('a.bin', 'x'), file('b.png', demo()), file('c.txt', 'y'));
		await settled(3);
		expect(rows().map(({ state }) => state === 'not read')).toEqual([true, false, false]);
		await page.getByRole('button', { name: /^b\.png/ }).click();
		await openPlane();
	});

	it('goes on after a file that hangs', WAIT, async () => {
		let hung = false;
		window.setTimeout = ((run: () => void, ms?: number) =>
			realTimeout(run, hung && ms === TIME_LIMIT ? 200 : ms)) as typeof setTimeout;
		await through((request, send) => {
			hung = request.kind === 'analyse' && request.name === 'a.bin';
			if (!hung) send(request);
		});
		drop(file('a.bin', 'x'), file('b.txt', FLAG));
		await settled(2);
		expect(rows()[0]).toMatchObject({ state: 'not read' });
		expect(rows()[0].detail).toMatch(/three minutes/);
		expect(rows()[1].state).toBe('1 flag');
	});

	/** Drops three files and holds the second one back until a plane of the first is asked for. */
	async function pressWhileReading(lose: boolean) {
		const waiting: (() => void)[] = [];
		let asked = false;
		await through((request, send, fail) => {
			if (!asked && (waiting.length > 0 || ('name' in request && request.name === 'b.txt'))) {
				waiting.push(() => send(request));
				if (request.kind !== 'plane') return;
				asked = true;
				if (lose) waiting.pop();
				for (const go of waiting) go();
			} else if (lose && asked && request.kind === 'analyse' && request.name === 'c.txt') {
				lose = false;
				realTimeout(fail, 300);
			} else send(request);
		});
		drop(file('a.png', demo()), file('b.txt', 'x'), file('c.txt', FLAG));
		await expect.poll(() => waiting.length > 0, WAIT).toBe(true);
		await pressPlane();
	}

	it('answers a panel while the rest are still being read', WAIT, async () => {
		await pressWhileReading(false);
		await settled(3);
		await expect
			.poll(() => {
				const canvas = document.querySelector<HTMLCanvasElement>('.canvas-scroll canvas');
				return canvas?.getContext('2d')?.getImageData(0, 0, 1, 1).data[3];
			}, WAIT)
			.toBe(255);
		expect(rows()[0].current).toBe(true);
	});

	it('still reads a file that was waiting behind a panel that failed', WAIT, async () => {
		await pressWhileReading(true);
		await settled(3);
		expect(rows()[2]).toMatchObject({ name: 'c.txt', state: '1 flag' });
	});

	it('keeps an answer about one file off another', WAIT, async () => {
		let release: (() => void) | undefined;
		await through((request, send) => {
			if (request.kind === 'plane' && !release) release = () => send(request);
			else send(request);
		});
		drop(file('a.png', demo()), file('z.txt', 'nothing here'));
		await settled(2);
		await page.getByRole('button', { name: /^a\.png/ }).click();
		await pressPlane();
		await page.getByRole('button', { name: /^z\.txt/ }).click();
		await expect.poll(() => rows()[1].current).toBe(true);
		release!();
		await new Promise((done) => realTimeout(done, 300));
		expect(document.querySelector('.canvas-scroll')).toBeNull();
		await page.getByRole('button', { name: /^a\.png/ }).click();
		await openPlane();
	});

	it('reads a hidden payload out of a file that was not read last', WAIT, async () => {
		drop(file('a.png', demo()), file('z.txt', 'nothing here'));
		await settled(2);
		await page.getByRole('button', { name: /^a\.png/ }).click();
		await page.getByRole('button', { name: /^LSB sweep/ }).click();
		await page.getByRole('button', { name: 'Extract everything' }).first().click();
		await expect
			.poll(() => document.querySelector('.extracted pre')?.textContent ?? '', WAIT)
			.not.toBe('');
	});

	it('keeps the files behind a text decoded among them', WAIT, async () => {
		drop(file('a.txt', FLAG), file('b.txt', 'flag{the_other_one}'));
		await settled(2);
		await page.getByRole('button', { name: /^b\.txt/ }).click();
		await page.getByRole('button', { name: 'Peel' }).first().click();
		await page.getByRole('button', { name: 'Back to the files' }).click();
		await expect
			.poll(() => rows().map(({ state, current }) => [state, current]))
			.toEqual([
				['1 flag', false],
				['1 flag', true]
			]);
	});

	it('goes on reading behind a decoded text', WAIT, async () => {
		let release: (() => void) | undefined;
		await through((request, send) => {
			if (request.kind === 'analyse' && request.name === 'b.txt' && !release) {
				release = () => send(request);
				return;
			}
			if (request.kind === 'peel') release?.();
			send(request);
		});
		drop(file('a.txt', FLAG), file('b.txt', 'flag{the_other_one}'));
		await expect.poll(() => release !== undefined, WAIT).toBe(true);
		await page.getByRole('button', { name: 'Peel' }).first().click();
		await page.getByRole('button', { name: 'Back to the files' }).click();
		await settled(2);
		expect(rows().map(({ state }) => state)).toEqual(['1 flag', '1 flag']);
	});

	it.each([
		['is cut short and finds less', '1 flag', /could not finish reading a\.txt again/],
		['fails', '1 flag', /could not finish reading a\.txt again/],
		['gets to the end and finds less', 'no flag', /^\s*$/]
	])('when the second reading %s, shows %s', WAIT, async (how, state, note) => {
		let again = 0;
		await through(
			(request, send, fail) => {
				if (request.kind !== 'analyse' || !request.known || request.name !== 'a.txt') {
					return send(request);
				}
				again = request.id;
				if (how === 'fails') setTimeout(fail);
				else send({ ...request, bytes: utf8('nothing').buffer });
			},
			(answer) => {
				if (!how.startsWith('is cut') || answer.id !== again) return;
				if (answer.status === 'ok' && answer.nested) answer.nested.capped = true;
			}
		);
		drop(file('a.txt', `${FLAG}\n${sealed('elsewhere')}`), file('b.txt', 'password: hunter2'));
		await settled(2);
		expect(again).toBeGreaterThan(0);
		expect(rows()[0].state).toBe(state);
		await expect
			.poll(() => document.querySelector('.files div[role=status]')!.textContent)
			.toMatch(note);
	});

	it.each(['forwards', 'backwards'])(
		'finds what files hide between them, %s',
		WAIT,
		async (way) => {
			const { files, made } = await handout();
			const all = files.map(([name, bytes]) => file(name.replaceAll('/', '_'), bytes.slice()));
			drop(...(way === 'forwards' ? all : all.reverse()));
			await settled(all.length + made.length);
			expect(
				summary()
					.slice(all.length)
					.map((line) => line.replace(/\b(share|pad|bytes|p|v|rsa)_/g, ''))
					.sort()
			).toEqual(made);
			expect(notes()).toBe('');
			for (const flag of [
				'one_time_pad',
				'byte_differences',
				'locked_and_split',
				'a_key_elsewhere'
			]) {
				expect(recovered()).toContain(`flag{${flag}}`);
			}
		}
	);

	it('finds the same inside one archive', WAIT, async () => {
		const { files, made } = await handout();
		drop(file('handout.zip', zipFile(files.map(([name, data]) => ({ name, data })))));
		await settled(1 + made.length);
		expect(summary().slice(1).sort()).toEqual(made);
		expect(rows().find(({ name }) => name.startsWith('a.bmp'))!.detail).toContain(
			'made from share/a.bmp in handout.zip and share/b.bmp in handout.zip'
		);
	});

	it('finds one message sent to three keys in a lone file', WAIT, async () => {
		const message = BigInt(
			`0x${Array.from(utf8('flag{three_copies}'), (byte) => byte.toString(16)).join('')}`
		);
		const n = [1n, 3n, 7n].map((more) => 2n ** 200n + more);
		const c = n.map((modulus) => modpow(message, 3n, modulus));
		drop(file('out.txt', `n = [${n}]\ne = 3\nc = [${c}]`));
		await settled(2);
		expect(summary()[1]).toBe('out.txt, decrypted: 1 flag');
		expect(rows()[1].detail).toContain('decrypted from three copies, because e is only 3');
	});

	it('compares what a key from another file opened', WAIT, async () => {
		const text = utf8('Meet at the harbour wall at nine. flag{after_the_key} is the word.');
		const pad = noise(text.length, 4);
		const vault = zipFile([await locked('pad', pad, 'hunter2')]);
		drop(file('a.zip', vault), file('b.txt', 'password: hunter2'), file('c.bin', xor(text, pad)));
		await expect.poll(summary, WAIT).toContain('pad XOR c.bin: 1 flag');
		await settled(4);
	});

	it('joins text that is a flag or a file only when whole', WAIT, async () => {
		const small = zipFile([{ name: 'a.bin', data: noise(700, 6) }]);
		const encoded = btoa(String.fromCharCode(...small));
		drop(
			...cut(utf8(`the word is ${FLAG}`), 20).map((part, at) => file(`t${at}.txt`, part)),
			...cut(utf8(encoded), 400, 800).map((part, at) => file(`u${at}.txt`, part)),
			file('w1.txt', 'one'),
			file('w2.txt', 'more')
		);
		await settled(9);
		expect(
			rows()
				.slice(7)
				.map(({ name }) => name)
		).toEqual(['t0.txt to t1.txt, joined', 'u0.txt to u2.txt, joined']);
	});

	it('opens an archive in volumes', WAIT, async () => {
		const vault = zipFile([
			{ name: 'a.txt', data: utf8('nothing here') },
			{ name: 'b.txt', data: utf8(`${'x'.repeat(200)} ${FLAG}`) }
		]);
		const [first, last] = cut(concat(ascii('PK\x07\x08'), vault), 160);
		drop(file('v.zip', last), file('v.z01', first));
		await settled(3);
		expect(summary()[2]).toBe('v.z01 to v.zip, joined: 1 flag');
	});

	it('makes nothing from files that only look alike', WAIT, async () => {
		const smooth = (across: number, down: number) =>
			new Uint8Array(SIDE * SIDE * 3).map((_, at) => {
				const [x, y] = [Math.floor(at / 3) % SIDE, Math.floor(at / 3 / SIDE)];
				return 128 + 90 * Math.sin(x * across + y * down);
			});
		const same = noise(500, 9);
		const dropped = [
			file('photo1.bmp', bmp(smooth(0.2, 0.1))),
			file('photo2.bmp', bmp(smooth(0.07, 0.31))),
			file('same1', same),
			file('same2', same),
			file('zeros', new Uint8Array(500)),
			file('part1', noise(40, 1)),
			file('part2', noise(41, 2)),
			file('part4', noise(42, 3))
		];
		drop(...dropped);
		await settled(dropped.length);
		expect(notes()).toBe('');
	});

	it('gets past a damaged image, and compares the others', WAIT, async () => {
		const share = noise(SIDE * SIDE * 3, 3);
		const other = xor(share, new Uint8Array(share.length).fill(20, 0, 6000));
		const broken = demo();
		new DataView(broken.buffer).setUint32(16, SIDE);
		new DataView(broken.buffer).setUint32(20, SIDE);
		drop(file('a.png', broken.slice(0, 40)), file('b.bmp', bmp(share)), file('c.bmp', bmp(other)));
		await settled(4);
		expect(summary()[3]).toContain('b.bmp XOR c.bmp');
		await expect.poll(notes).toContain('could not compare 2 pairs of files');
	});

	it('loses only the pair the worker is lost over', WAIT, async () => {
		let asked = 0;
		await through((request, send, fail) => {
			if (request.kind === 'combine' && ++asked === 1) setTimeout(fail);
			else send(request);
		});
		const text = utf8(`Meet at the harbour wall at nine. ${FLAG} is the word.`);
		const pad = noise(text.length, 4);
		drop(file('a', noise(text.length, 8)), file('b', xor(text, pad)), file('c', pad));
		await settled(4);
		expect(summary()[3]).toBe('b XOR c: 1 flag');
		await expect.poll(notes).toContain('could not compare 1 pair of files');
		expect(asked).toBe(3);
	});

	it('says when a lone archive held more than it compared', WAIT, async () => {
		const large = new Uint8Array(17 << 20);
		drop(
			file(
				'a.zip',
				zipFile([
					{ name: 'b', data: utf8('b') },
					{ name: 'a', data: large }
				])
			)
		);
		await expect.poll(notes, WAIT).toContain('did not compare 1 of these files');
	});

	it(
		'says so when the only entry of an archive among other files was too large to keep',
		WAIT,
		async () => {
			const large = zipFile([{ name: 'a', data: new Uint8Array(17 << 20) }]);
			drop(file('a.zip', large), file('b.txt', 'one'));
			await expect.poll(notes, WAIT).toContain('did not compare 1 of these files');
		}
	);

	it('starts a new worker after a joined file crashes part of it', WAIT, async () => {
		let reading = 0;
		let comparing = 0;
		await through(
			(request, send) => {
				if (request.kind === 'analyse' && request.name.includes('joined')) reading ||= workers;
				if (request.kind === 'combine') comparing = workers;
				send(request);
			},
			(answer) => {
				if (answer.status === 'ok' && answer.name.includes('joined')) answer.crashed.push('zip');
			}
		);
		const [a, b] = [FLAG.slice(0, 7), FLAG.slice(7)];
		drop(file('p.0', a), file('p.1', b), file('x', 'one'), file('y', 'two'));
		await settled(5);
		expect(comparing).toBe(reading + 1);
	});

	it('shows a carved file it already has instead of listing it twice', WAIT, async () => {
		const png = demo();
		const cover = new Uint8Array(png.length + 64);
		cover.set(png, 64);
		drop(file('a.bin', cover), file('b.txt', 'x'));
		await settled(2);
		for (let press = 0; press < 2; press += 1) {
			await page.getByRole('button', { name: /^a\.bin/ }).click();
			await page.getByRole('button', { name: /^Embedded files/ }).click();
			await page.getByRole('button', { name: 'Analyse here' }).first().click();
			await settled(3);
			await expect.poll(() => rows()[2].current, WAIT).toBe(true);
		}
	});

	it('keeps the keyboard on the row it opened, read or not', WAIT, async () => {
		drop(file('a.txt', 'one'), file('b.txt', ''), file('c.txt', 'three'));
		await settled(3);
		const second = document.querySelectorAll<HTMLButtonElement>('.files button')[1];
		second.focus();
		await userEvent.keyboard('{Enter}');
		await expect.element(page.getByRole('heading', { name: 'Analysis failed' })).toBeVisible();
		expect(document.activeElement).toBe(second);
		await userEvent.keyboard('{Tab}{Enter}');
		await expect.poll(() => rows()[2].current).toBe(true);
		await expect
			.element(page.getByRole('heading', { name: 'Analysis failed' }))
			.not.toBeInTheDocument();
	});

	it('sends nothing of the old set once a new one arrives', WAIT, async () => {
		const later: string[] = [];
		let arrived = false;
		await through((request, send) => {
			const old = request.kind === 'analyse' && request.name.startsWith('p');
			if (arrived && (old || request.kind === 'combine')) later.push(request.kind);
			if (!arrived && request.kind === 'analyse' && request.name.includes('joined')) {
				arrived = true;
				const transfer = new DataTransfer();
				transfer.items.add(file('new.txt', FLAG));
				window.dispatchEvent(new DragEvent('drop', { dataTransfer: transfer, bubbles: true }));
			}
			send(request);
		});
		drop(...['pa1', 'pa2', 'pb1', 'pb2', 'pc1', 'pc2'].map((name) => file(name, `${name} text`)));
		await expect.poll(recovered, WAIT).toContain(FLAG);
		expect(arrived).toBe(true);
		expect(later).toEqual([]);
	});

	it('does not list a flag again that a file already shows', WAIT, async () => {
		const plain = `The word is ${FLAG}. Nothing else to see.`;
		drop(
			file('a', plain),
			file(
				'b',
				noise(plain.length, 6).map((byte) => byte | 0x80)
			)
		);
		await settled(2);
		expect(notes()).toBe('');
	});

	it('drops the old set when a new one arrives', WAIT, async () => {
		drop(...Array.from({ length: 12 }, (_, i) => file(`old${i}.txt`, `${FLAG} ${i}`)));
		await expect.poll(() => rows().length, WAIT).toBe(12);
		// The start screen's input is gone by now, so this is a drop on the page.
		const transfer = new DataTransfer();
		transfer.items.add(file('new1.txt', 'x'));
		transfer.items.add(file('new2.txt', 'y'));
		window.dispatchEvent(new DragEvent('drop', { dataTransfer: transfer, bubbles: true }));
		await settled(2);
		expect(rows().map(({ name }) => name)).toEqual(['new1.txt', 'new2.txt']);
		expect(recovered()).not.toContain(FLAG);
	});
});
