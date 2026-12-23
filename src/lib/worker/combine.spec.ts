import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	Combiner,
	COMBINE_TIME,
	JOIN_SIZE,
	joins,
	MADE_KEPT,
	pairs,
	PAIR_OUTPUT,
	PAIR_SIZE,
	PAIRS_TRIED,
	type Source
} from './combine';
import { ascii, concat, littleEndian, zipFile } from './fixtures';
import type { Made } from './protocol';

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
	function combiner(
		pair: (a: Source, b: Source) => Made | 'same' | 'failed' | null = () => null,
		shows: (file: File) => boolean = () => false,
		stopped = () => false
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
});
