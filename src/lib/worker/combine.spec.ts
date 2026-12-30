import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	Combiner,
	COMBINE_TIME,
	HIVE_SIZE,
	HIVES_READ,
	JOIN_SIZE,
	joins,
	MADE_KEPT,
	pairs,
	PAIR_OUTPUT,
	PAIR_SIZE,
	PAIRS_TRIED,
	RSA_SIZE,
	RSA_TIME,
	RSA_TOTAL,
	TLS_SIZE,
	type Source
} from './combine';
import type { RsaSolved } from '$lib/analysis/rsa-set';
import { ascii, concat, littleEndian, zipFile } from './fixtures';
import type { HivesJoined, Made, TlsDecrypted } from './protocol';

function source(name: string, content: Uint8Array | string, more: Partial<Source> = {}): Source {
	const bytes = typeof content === 'string' ? ascii(content) : content;
	const place = more.place ?? '';
	return {
		id: `${place}/${name}`,
		name,
		place,
		size: bytes.length,
		format: null,
		head: bytes.slice(0, 512),
		blob: (end) => new Blob([bytes.slice(0, end)]),
		...more
	};
}

const image = (name: string, width: number, height: number) =>
	source(name, concat(ascii('GIF89a'), littleEndian([2, width], [2, height])), {
		format: 'GIF image'
	});
const names = (groups: Source[][]) => groups.map((group) => group.map(({ name }) => name));
const met = (sources: Source[]) => pairs(sources).map(({ a, b }) => `${a.name}${b.name}`);

describe('which numbered files make a set', () => {
	it('puts them in number order, whatever order they came in', () => {
		const all = ['f.10', 'f.2', 'f.1', 'f.3', 'f.4', 'f.5', 'f.6', 'f.7', 'f.8', 'f.9'];
		const sources = all.map((name) => source(name, name));
		const wanted = Array.from({ length: 10 }, (_, at) => `f.${at + 1}`);
		expect(names(joins(sources))).toEqual([wanted]);
		expect(names(joins([...sources].reverse()))).toEqual([wanted]);
	});

	it.each([
		['a gap', ['f.001', 'f.002', 'f.004']],
		['a start past one', ['f.2', 'f.3']],
		['one number twice', ['f.1', 'f.01', 'f.2']],
		['one file', ['f.1']],
		['different folders', ['a/f.1', 'b/f.2']],
		['numbers in the folder alone', ['1/f', '2/f']],
		['volumes with no end', ['f.z01', 'f.z02']]
	])('makes none of %s', (_, all) => {
		expect(joins(all.map((name) => source(name, name)))).toEqual([]);
	});

	it('keeps two archives apart', () => {
		const sources = [source('f.0', 'a', { place: 'x.zip' }), source('f.1', 'b')];
		expect(joins(sources)).toEqual([]);
	});

	it('reads no numbers in a name thousands of characters long', () => {
		const sources = [1, 2].map((at) => source(`${'1a'.repeat(200)}${at}`, 'x'));
		expect(joins(sources)).toEqual([]);
	});

	it('ends a split archive with its .zip', () => {
		const sources = ['f.zip', 'f.z02', 'f.z01'].map((name) => source(name, name));
		expect(names(joins(sources))).toEqual([['f.z01', 'f.z02', 'f.zip']]);
	});
});

describe('which files are compared', () => {
	it('takes images of one size and other files of one length', () => {
		const sources = [
			image('a', 4, 4),
			image('b', 4, 5),
			image('c', 4, 4),
			source('d', '12'),
			source('e', '123'),
			source('f', '45'),
			source('g', ''),
			source('h', '')
		];
		expect(met(sources)).toEqual(['ac', 'df']);
	});

	it('takes an image that claims no width for an ordinary file', () => {
		const wide = concat(ascii('BM'), new Uint8Array(16), littleEndian([4, 0x80000000], [4, 9]));
		const [pair] = pairs(['a', 'b'].map((name) => source(name, wide, { format: 'BMP image' })));
		expect(pair).toMatchObject({ image: false, output: wide.length });
	});

	it('takes neighbours first and each kind in turn', () => {
		const sources = [
			...['a', 'b', 'c'].map((name) => image(name, 4, 4)),
			source('x', '1'),
			source('y', '2')
		];
		expect(met(sources)).toEqual(['ab', 'xy', 'bc', 'ac']);
	});
});

describe('the checks between files', () => {
	afterEach(() => void vi.restoreAllMocks());

	const xor = (more: Partial<Made> = {}): Made => ({
		how: 'XOR',
		flag: true,
		bytes: ascii('made'),
		...more
	});
	const nothing = { unread: 0, numbers: 0, moduli: 0, ciphertexts: 0, threes: 0, checks: 0 };
	function combiner(
		pair: (a: Source, b: Source) => Made | 'same' | 'failed' | null = () => null,
		shows: (file: File) => boolean = () => false,
		stopped = () => false,
		rsa: (sources: Source[], time: number) => Partial<RsaSolved> | null = () => ({}),
		hives: (sources: Source[], time: number) => Partial<HivesJoined> | null = () => ({}),
		tls: (capture: Source, logs: Source[]) => Partial<TlsDecrypted> | null = () => ({})
	) {
		const asked: string[] = [];
		const read: string[] = [];
		const checks = new Combiner({
			pair: async (a, b) => {
				asked.push(`${a.name} ${b.name}`);
				return pair(a, b);
			},
			shows: async (file) => {
				read.push(await file.text());
				return shows(file);
			},
			rsa: async (sources, time) => {
				const solved = rsa(sources, time);
				return solved && { found: [], left: nothing, spent: 0, ...solved };
			},
			hives: async (sources, time) => {
				const joined = hives(sources, time);
				return joined && { timeline: null, unread: 0, late: 0, volumes: 0, spent: 0, ...joined };
			},
			tls: async (capture, logs) => {
				const found = tls(capture, logs);
				const none = {
					keyed: 0,
					opened: 0,
					partial: 0,
					unread: 0,
					capped: false,
					bytes: ascii('')
				};
				return found && { ...none, ...found };
			},
			stopped
		});
		return { checks, asked, read };
	}

	it('says what each file was made from', async () => {
		const { checks } = combiner((a) => xor({ how: a.name === 'd/a' ? 'minus' : 'differ' }));
		const made = await checks.pass([
			source('d/a', '1', { place: 'x.zip' }),
			source('b', '2'),
			source('p', '12'),
			source('q', '34')
		]);
		expect(made.map(({ name, from }) => [name, from])).toEqual([
			['a minus b', 'made from d/a in x.zip and b'],
			['where p and q differ', 'made from p and q']
		]);
		expect(await made[0].file.text()).toBe('made');
	});

	it('joins what starts a known file, and leaves its pieces out of the pairs', async () => {
		const { checks, asked, read } = combiner();
		const made = await checks.pass([
			source('f.1', '%PDF', { format: 'PDF document' }),
			source('f.2', 'rest')
		]);
		expect(made.map(({ name, from }) => [name, from])).toEqual([
			['f.1 to f.2, joined', '2 pieces joined, f.1 to f.2']
		]);
		expect(await made[0].file.text()).toBe('%PDFrest');
		expect([asked, read]).toEqual([[], []]);
	});

	it('joins nothing when every piece is a whole file', async () => {
		const { checks, read } = combiner(undefined, () => true);
		const whole = zipFile([{ name: 'a', data: ascii('a') }]);
		const zips = ['f1.zip', 'f2.zip'].map((name) => source(name, whole, { format: 'ZIP archive' }));
		const shots = ['s1.gif', 's2.gif'].map((name, at) => image(name, 4, at + 1));
		expect(await checks.pass([...zips, ...shots])).toEqual([]);
		expect(read).toEqual([]);
	});

	it('joins an archive cut between its entries', async () => {
		const whole = zipFile([
			{ name: 'a', data: ascii('one') },
			{ name: 'b', data: ascii('two') }
		]);
		const at = 34;
		const format = 'ZIP archive';
		const { checks } = combiner();
		const made = await checks.pass([
			source('f.1', whole.slice(0, at), { format }),
			source('f.2', whole.slice(at), { format })
		]);
		expect(new Uint8Array(await made[0].file.arrayBuffer())).toEqual(whole);
	});

	it('reads a join it cannot name, and keeps it only when that shows more', async () => {
		const parts = [source('f.0', 'fla'), source('f.1', 'g{}')];
		for (const shows of [true, false]) {
			const { checks, read } = combiner(undefined, () => shows);
			expect(await checks.pass(parts)).toHaveLength(shows ? 1 : 0);
			expect(read).toEqual(['flag{}']);
		}
	});

	it('shows each image in one picture, and every flag', async () => {
		const shots = ['a', 'b', 'c'].map((name) => image(name, 4, 4));
		const pictures = await combiner(() => xor({ flag: false })).checks.pass(shots);
		expect(pictures.map(({ name }) => name)).toEqual(['a XOR b']);
		expect(await combiner(() => xor()).checks.pass(shots)).toHaveLength(3);
	});

	it('tries nothing twice, and what is new the second time', async () => {
		const { checks, asked } = combiner();
		const first = [source('a', '1'), source('b', '2')];
		await checks.pass(first);
		await checks.pass([...first, source('c', '3')]);
		expect(asked).toEqual(['a b', 'b c', 'a c']);
		expect(checks.notes()).toEqual([]);
	});

	it('stops at its number of pairs over both passes, and says how many are left', async () => {
		const { checks, asked } = combiner();
		const many = Array.from({ length: 13 }, (_, at) => source(`f${at}x${'y'.repeat(at)}`, 'one'));
		await checks.pass(many);
		await checks.pass(many);
		expect(asked).toHaveLength(PAIRS_TRIED);
		expect(checks.notes()).toEqual([expect.stringMatching(/^Trawl left 14 pairs of files/)]);
	});

	it('leaves out files, images and joins that are too large', async () => {
		const { checks, asked, read } = combiner(undefined, () => true);
		const size = PAIR_SIZE + 1;
		await checks.pass([
			source('a', 'x', { size }),
			source('b', 'x', { size }),
			image('c', 65535, 65535),
			image('d', 65535, 65535),
			source('p.1', 'x', { size: JOIN_SIZE }),
			source('p.2', 'x', { size: 3 })
		]);
		expect([asked, read]).toEqual([[], []]);
		expect(checks.notes()).toEqual([
			expect.stringMatching(/^Trawl left 2 pairs of files/),
			expect.stringMatching(/^Trawl left 1 set of numbered files/)
		]);
	});

	it('asks for nothing more once a new set has arrived', async () => {
		let gone = false;
		const leave = () => {
			gone = true;
			return false;
		};
		const parts = ['a.1', 'a.2', 'b.1', 'b.2', 'x', 'y'].map((name) => source(name, 'one'));
		const reading = combiner(undefined, leave, () => gone);
		expect(await reading.checks.pass(parts)).toEqual([]);
		expect([reading.read.length, reading.asked]).toEqual([1, []]);
	});

	it('asks about no more pairs once a new set has arrived', async () => {
		let gone = false;
		const reading = combiner(
			() => {
				gone = true;
				return null;
			},
			undefined,
			() => gone
		);
		await reading.checks.pass(['x', 'y', 'z'].map((name) => source(name, 'one')));
		expect(reading.asked).toHaveLength(1);
	});

	it('stops at its total of results, counting what each came to', async () => {
		const large = xor({ bytes: new Uint8Array(PAIR_OUTPUT / 2) });
		const { checks, asked } = combiner(() => large);
		await checks.pass(['a', 'b', 'c', 'd'].map((name) => source(name, 'one')));
		expect(asked).toHaveLength(2);
		expect(checks.notes()).toEqual([
			expect.stringMatching(/^Trawl left 4 pairs .* 128 MB of results/)
		]);
	});

	it('leaves copies out, at no cost to its number of pairs', async () => {
		const copies = Array.from({ length: 80 }, (_, at) => source(`${'y'.repeat(at)}`, 'one'));
		const real = source('real', 'two');
		const { checks, asked } = combiner((_, b) => (b === real ? xor() : 'same'));
		expect(await checks.pass([...copies, real])).toHaveLength(1);
		expect(asked.length).toBeLessThan(200);
		expect(checks.notes()).toEqual([]);
	});

	it('says how many pairs could not be compared', async () => {
		const { checks } = combiner(() => 'failed');
		expect(await checks.pass([source('a', '1'), source('b', '2')])).toEqual([]);
		expect(checks.notes()).toEqual([expect.stringMatching(/^Trawl could not compare 1 pair of/)]);
	});

	it('stops when its time is up, and when it has kept enough', async () => {
		const many = Array.from({ length: 10 }, (_, at) => source(`${'y'.repeat(at)}`, 'one'));
		let now = 0;
		vi.spyOn(performance, 'now').mockImplementation(() => now);
		const slow = combiner(() => {
			now += COMBINE_TIME / 2 + 1;
			return null;
		});
		await slow.checks.pass(many);
		now += COMBINE_TIME * 10;
		await slow.checks.pass(many);
		expect(slow.asked).toHaveLength(2);

		const { checks } = combiner(() => xor());
		expect(await checks.pass(many)).toHaveLength(MADE_KEPT);
		expect(checks.notes()).toHaveLength(1);
	});

	describe('captures and key logs', () => {
		const opening = (
			tls: (capture: Source, logs: Source[]) => Partial<TlsDecrypted> | null,
			stopped = () => false
		) => combiner(undefined, undefined, stopped, undefined, undefined, tls).checks;
		const capture = (name: string, more: Partial<Source> = {}) =>
			source(name, `capture ${name}`, { format: 'packet capture', ...more });
		const log = (name: string, more: Partial<Source> = {}) =>
			source(name, `# a comment\nCLIENT_RANDOM ${'0a'.repeat(32)} ${'0b'.repeat(48)}\n`, more);

		it('opens each capture with every key log, and again only with a new one', async () => {
			const seen: string[] = [];
			const checks = opening((a, logs) => {
				seen.push([a, ...logs].map(({ name }) => name).join(' '));
				return a.name === 'other.pcap'
					? { keyed: 1, opened: 1, bytes: ascii('plain') }
					: { keyed: 2, opened: 1, bytes: ascii(logs.map(({ name }) => name).join()) };
			});
			const files = [capture('a.pcap', { place: 'x.zip' }), log('keys.txt'), source('b', 'text')];
			const [made] = await checks.pass(files);
			expect([made.name, made.from]).toEqual([
				'a.pcap, decrypted',
				'decrypted from a.pcap in x.zip with keys.txt'
			]);
			expect(await made.file.text()).toBe('keys.txt');
			expect(await checks.pass(files)).toEqual([]);

			const more = await checks.pass([...files, capture('other.pcap'), log('more.log')]);
			expect(await Promise.all(more.map(({ file }) => file.text()))).toEqual([
				'keys.txt,more.log',
				'plain'
			]);
			expect(seen).toEqual([
				'a.pcap keys.txt',
				'a.pcap keys.txt more.log',
				'other.pcap keys.txt more.log'
			]);
			expect(checks.notes()).toEqual([expect.stringContaining('could not decrypt 1 TLS')]);
		});

		it('asks nothing without a key log or without a capture', async () => {
			const checks = opening(() => expect.fail('asked'));
			await checks.pass([capture('a.pcap'), source('b', 'CLIENT_RANDOM is a label')]);
			await checks.pass([log('keys.txt'), source('b', 'text')]);
			expect(checks.notes()).toEqual([]);
		});

		it('says what stayed shut', async () => {
			const checks = opening(({ name }) => {
				if (name === 'none') return {};
				if (name === 'failed') return null;
				if (name === 'part') return { keyed: 1, opened: 1, partial: 1, bytes: ascii('plain') };
				if (name === 'empty') return { keyed: 1, opened: 1 };
				return { keyed: 5, opened: 2, unread: 1, capped: true, bytes: ascii('plain') };
			});
			const big = capture('big', { size: TLS_SIZE + 1 });
			const names = ['some', 'none', 'failed', 'part', 'empty'];
			const captures = [...names.map((name) => capture(name)), big];
			const made = await checks.pass([...captures, log('keys.txt')]);
			expect(made.map(({ name }) => name)).toEqual(['some, decrypted', 'part, decrypted']);
			expect(checks.notes()).toEqual([
				expect.stringContaining('left big out'),
				expect.stringContaining('could not finish decrypting TLS in failed'),
				expect.stringContaining('1 TLS connection in some'),
				expect.stringContaining('2 TLS connections in some'),
				expect.stringContaining('kept 64 MB of what it decrypted from some'),
				expect.stringContaining('no secrets for any TLS connection Trawl found in none'),
				expect.stringContaining('only part of 1 TLS connection in part'),
				expect.stringContaining('decrypted from empty carried no data')
			]);
		});

		it('keeps the best of what the key logs gave', async () => {
			const sizes = [9, 5, 8];
			const checks = opening(() => {
				const size = sizes.shift()!;
				return { keyed: 1, opened: size === 9 ? 1 : 0, bytes: ascii('x'.repeat(size)) };
			});
			const files = [capture('a.pcap'), log('1')];
			expect(await checks.pass(files)).toHaveLength(1);
			expect(await checks.pass([...files, log('2')])).toEqual([]);
			expect(await checks.pass([...files, log('2'), log('3')])).toEqual([]);
			expect(checks.notes()).toEqual([]);
		});

		it('leaves a capture to its own keys, and forgets a failure that a new log mends', async () => {
			const seen: string[] = [];
			const checks = opening((a, logs) => {
				seen.push([a, ...logs].map(({ name }) => name).join(' '));
				return logs.length > 1 ? { keyed: 1, opened: 1, bytes: ascii('plain') } : null;
			});
			const own = log('own.pcapng', { format: 'packet capture' });
			expect(await checks.pass([own])).toEqual([]);
			expect(seen).toEqual([]);

			const other = capture('b.pcap');
			await checks.pass([own, other]);
			expect(checks.notes()).toEqual([expect.stringContaining('in b.pcap')]);
			await checks.pass([own, other, log('keys.txt')]);
			expect(seen).toEqual([
				'b.pcap own.pcapng',
				'own.pcapng keys.txt',
				'b.pcap own.pcapng keys.txt'
			]);
			expect(checks.notes()).toEqual([expect.stringContaining('in own.pcapng')]);
		});

		it('says when it ran out of time, and keeps nothing for a set that is gone', async () => {
			const gone = opening(
				() => ({ keyed: 1, opened: 1 }),
				() => true
			);
			expect(await gone.pass([capture('a'), log('b')])).toEqual([]);

			const late = opening(() => expect.fail('asked'));
			let now = 0;
			vi.spyOn(performance, 'now').mockImplementation(() => (now += COMBINE_TIME + 1));
			expect(await late.pass([capture('a'), log('b')])).toEqual([]);
			expect(late.notes()).toContainEqual(expect.stringContaining('did not try the key log'));
		});
	});

	describe('registry hives', () => {
		const joining = (hives: (sources: Source[], time: number) => Partial<HivesJoined> | null) =>
			combiner(undefined, undefined, undefined, undefined, hives).checks;
		const timeline = (text: string, used = [0, 1], left = 0) => ({ text, used, left });
		const files = [source('SYSTEM', 'regf1', { place: 'x.zip' }), source('NTUSER.DAT', 'regf23')];

		it('makes one timeline, and another only when a new hive arrives', async () => {
			const seen: [string, number][] = [];
			const checks = joining((sources, time) => {
				seen.push([sources.map(({ name }) => name).join(' '), time]);
				const used = sources.map((_, at) => at);
				return { timeline: timeline(`of ${used.length}`, used), spent: 4000 };
			});
			const [made] = await checks.pass([...files, source('notes.txt', 'plain')]);
			expect([made.name, made.from]).toEqual([
				'USB timeline, 2 hives',
				'joined from SYSTEM in x.zip and NTUSER.DAT'
			]);
			expect(await made.file.text()).toBe('of 2');
			expect(await checks.pass(files)).toEqual([]);
			expect(checks.notes()).toEqual([]);

			const more = await checks.pass([...files, source('SOFTWARE', 'regf456')]);
			expect(more.map(({ name }) => name)).toEqual(['USB timeline, 3 hives']);
			expect(seen).toEqual([
				['SYSTEM NTUSER.DAT', 10_000],
				['SYSTEM NTUSER.DAT SOFTWARE', 6000]
			]);
			expect(checks.notes()).toEqual([expect.stringContaining('made the USB timeline again')]);
		});

		it('asks nothing of one hive', async () => {
			const checks = joining(() => expect.fail('asked'));
			await checks.pass([files[0], source('b', 'text')]);
			expect(checks.notes()).toEqual([]);
		});

		it('sends the hives it has room for and counts the rest', async () => {
			const sent: number[] = [];
			const checks = joining((sources) => {
				sent.push(sources.length);
				return {};
			});
			const many = Array.from({ length: HIVES_READ + 1 }, (_, at) =>
				source(`h${at}`, `regf${'x'.repeat(at)}`)
			);
			await checks.pass([source('big', 'regf', { size: HIVE_SIZE + 1 }), ...many]);
			expect(sent).toEqual([HIVES_READ]);
			expect(checks.notes()).toContainEqual(expect.stringContaining('left 2 registry hives out'));
		});

		it('says what each limit left out', async () => {
			const checks = joining(() => ({
				timeline: timeline('rows', [0, 1], 1200),
				unread: 1,
				late: 2,
				volumes: 3
			}));
			await checks.pass(files);
			expect(checks.notes()).toEqual([
				expect.stringContaining('could not read 1 registry hive for'),
				expect.stringContaining('left 2 registry hives out'),
				expect.stringContaining('left 1,200 rows off'),
				expect.stringContaining('left 3 volumes out')
			]);
		});

		it('keeps the notes of a timeline when a later one fails', async () => {
			let passes = 0;
			const checks = joining(() =>
				(passes += 1) === 1 ? { timeline: timeline('rows', [0, 1], 7), volumes: 3 } : null
			);
			expect(await checks.pass(files)).toHaveLength(1);
			expect(await checks.pass([...files, source('SOFTWARE', 'regf456')])).toEqual([]);
			expect(checks.notes()).toEqual([
				expect.stringContaining('could not finish a USB timeline of the registry hives it opened'),
				expect.stringContaining('left 7 rows off'),
				expect.stringContaining('left 3 volumes out')
			]);
		});

		it('says when the check failed or never ran', async () => {
			const failing = joining(() => null);
			expect(await failing.pass(files)).toEqual([]);
			expect(failing.notes()).toEqual([expect.stringContaining('could not finish')]);

			const late = joining(() => expect.fail('asked'));
			let now = 0;
			vi.spyOn(performance, 'now').mockImplementation(() => (now += COMBINE_TIME + 1));
			expect(await late.pass(files)).toEqual([]);
			expect(late.notes()).toContainEqual(expect.stringContaining('did not look for a USB'));
		});
	});

	describe('RSA', () => {
		const solving = (rsa: (sources: Source[], time: number) => Partial<RsaSolved> | null) =>
			combiner(undefined, undefined, undefined, rsa).checks;
		const message = (text: string, from = [1, 0], key = false) => ({
			how: 'with a private key',
			key,
			from,
			bytes: ascii(text)
		});
		const files = [source('d/key', 'k', { place: 'x.zip' }), source('d/flag.enc', 'cipher')];

		it('makes a file of each recovery, once', async () => {
			const seen: [number, number][] = [];
			const checks = solving((sources, time) => {
				seen.push([sources.length, time]);
				return {
					found: [message('one'), message('one'), message('n = 1', [0], true)],
					spent: 4000
				};
			});
			const made = await checks.pass(files);
			expect(made.map(({ name, from }) => [name, from])).toEqual([
				['flag.enc, decrypted', 'decrypted with a private key, from d/flag.enc and d/key in x.zip'],
				['key, private key', 'key broken with a private key, from d/key in x.zip']
			]);
			expect(await made[0].file.text()).toBe('one');
			expect(await checks.pass(files)).toEqual([]);
			expect(await checks.pass([...files, source('new', 'later')])).toEqual([]);
			expect(seen).toEqual([
				[2, RSA_TIME],
				[3, RSA_TIME - 4000]
			]);
			expect(checks.notes()).toEqual([]);
		});

		it('leaves out what is too big, and says so only of what looks like keys', async () => {
			const asked: string[][] = [];
			const checks = solving((sources) => (asked.push(sources.map(({ name }) => name)), {}));
			const big = new Uint8Array(RSA_SIZE + 1);
			await checks.pass([
				source('small', 'one'),
				source('noise', big),
				source('list', concat(ascii('{"n": 12'), big)),
				source('pem', concat(ascii('-----BEGIN PUBLIC KEY-----'), big))
			]);
			expect(asked).toEqual([['small']]);
			expect(checks.notes()).toEqual([expect.stringMatching(/^Trawl did not read 2 files that/)]);

			const full = new Uint8Array(RSA_SIZE);
			const many = Array.from({ length: RSA_TOTAL / RSA_SIZE + 1 }, (_, at) =>
				source(`${'y'.repeat(at)}`, full)
			);
			await checks.pass(many);
			expect(asked[1]).toHaveLength(RSA_TOTAL / RSA_SIZE);
		});

		it('stops at the number of files it keeps', async () => {
			const found = Array.from({ length: MADE_KEPT + 2 }, (_, at) => message(`${at}`));
			const checks = solving(() => ({ found }));
			expect(await checks.pass(files)).toHaveLength(MADE_KEPT);
			const later = [...files, source('pub', 'n = 77')];
			expect(await checks.pass(later)).toEqual([]);
			expect(checks.notes()).toEqual(
				expect.arrayContaining([
					expect.stringMatching(/^Trawl left out 2 RSA results/),
					expect.stringMatching(/^Trawl did not check these files for RSA keys/)
				])
			);
		});

		it('says what was left out, and that the check failed', async () => {
			const left = { unread: 2, numbers: 1, moduli: 3, ciphertexts: 0, threes: 48, checks: 1 };
			const checks = solving(() => ({ left }));
			await checks.pass(files);
			expect(checks.notes()).toEqual([
				expect.stringMatching(/^Trawl could not read 2 key blocks\. /),
				expect.stringMatching(
					/^Trawl left 1 number, 3 RSA keys, 48 sets of three ciphertexts and 1 check out of/
				)
			]);
			const failing = solving(() => null);
			expect(await failing.pass(files)).toEqual([]);
			expect(failing.notes()).toEqual(['Trawl could not finish its RSA checks on these files.']);
		});
	});
});
