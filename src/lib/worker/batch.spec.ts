import { afterEach, describe, expect, it, vi } from 'vitest';
import { offer, readSet, RETRY_TIME } from './batch';
import { FOREIGN_IVS, FOREIGN_KEPT, type Key, type Known } from './keys';
import type { Shared } from './protocol';

const key = (text: string, origin = 'inside', sure = false): Key => ({ text, origin, sure });
const holding = (keys: Key[], more: Partial<Shared> = {}): Shared => ({
	keys,
	ivs: [],
	opened: [],
	wantsKeys: false,
	...more
});
const locked = (more: Partial<Shared> = {}) => holding([], { wantsKeys: true, ...more });
const lines = (count: number, tag: string, sure = false) =>
	Array.from({ length: count }, (_, i) => key(`${tag}${i}`, 'inside', sure));

describe('what one file of a set is offered', () => {
	it('says which file each key was in, once', () => {
		const { keys } = offer(
			[
				{ name: 'a.zip', shared: locked() },
				{ name: 'b.txt', shared: holding([key('one', 'b.txt'), key('two', 'line 4')]) }
			],
			0
		);
		expect(keys.map(({ origin }) => origin)).toEqual(['b.txt', 'line 4 in b.txt']);
	});

	it('leaves out what the file already has, and any key a second time', () => {
		const { keys, cut } = offer(
			[
				{ name: 'a', shared: holding([key('mine')], { wantsKeys: true }) },
				{ name: 'b', shared: holding([key('mine'), key('theirs')]) },
				{ name: 'c', shared: holding([key('theirs')]) },
				{ name: 'd', shared: null }
			],
			0
		);
		expect(keys.map(({ text }) => text)).toEqual(['theirs']);
		expect(cut).toBe(false);
	});

	it('offers a word the file holds unlabelled when another file labels it', () => {
		const offered = (mine: boolean, theirs: boolean) =>
			offer(
				[
					{ name: 'a', shared: holding([key('word', 'a', mine)], { wantsKeys: true }) },
					{ name: 'b', shared: holding([key('word', 'b', theirs)]) }
				],
				0
			).keys.length;
		expect(offered(false, true)).toBe(1);
		expect(offered(false, false)).toBe(0);
		expect(offered(true, true)).toBe(0);
	});

	it('lets no long file keep out a key from a short one', () => {
		const { keys, cut } = offer(
			[
				{ name: 'a', shared: locked() },
				{ name: 'b', shared: holding([...lines(5000, 'sure', true), ...lines(5000, 'line')]) },
				{ name: 'c', shared: holding([key('needle')]) }
			],
			0
		);
		expect(keys).toHaveLength(FOREIGN_KEPT);
		expect(keys.map(({ text }) => text)).toContain('needle');
		expect(cut).toBe(true);
	});

	it('keeps a key that opened something ahead of any that did not', () => {
		const { keys } = offer(
			[
				{ name: 'a', shared: locked({ opened: ['line4999'] }) },
				{ name: 'b', shared: holding(lines(5000, 'line')) }
			],
			0
		);
		expect(keys[0].text).toBe('line4999');
	});

	it('says when there were more IVs than it passes on', () => {
		const ivs = Array.from({ length: FOREIGN_IVS + 1 }, (_, i) => `${i}`);
		const given = offer(
			[
				{ name: 'a', shared: locked() },
				{ name: 'b', shared: holding([], { ivs }) }
			],
			0
		);
		expect(given.ivs).toHaveLength(FOREIGN_IVS);
		expect(given.cut).toBe(true);
	});
});

describe('reading a set', () => {
	afterEach(() => vi.useRealTimers());

	/** Files whose result depends only on which keys they are given. */
	async function run(files: ((given: string[]) => Shared | null)[], stopped = () => false) {
		const reads: { at: number; keys: string[] }[] = [];
		const untried = await readSet(
			files.map((_, at) => `f${at}`),
			async (at: number, known?: Known) => {
				const keys = known?.keys.map(({ text }) => text) ?? [];
				reads.push({ at, keys });
				return files[at](keys);
			},
			stopped
		);
		return { reads, untried };
	}

	it('reads what was made, and tries its keys and those of the others on it', async () => {
		const reads: string[] = [];
		const passes = [['made'], ['late'], ['never']];
		const read = async (at: number, known?: Known) => {
			const keys = known?.keys.map(({ text }) => text) ?? [];
			reads.push([at, ...keys].join(' '));
			if (at === 0) return locked({ opened: keys });
			if (at === 1) return holding([key('from the set')]);
			return holding([key(at === 2 ? 'from made' : 'from late')], { wantsKeys: at === 2 });
		};
		const untried = await readSet(
			['a', 'b'],
			read,
			() => false,
			async () => passes.shift() ?? []
		);
		expect(reads.slice(0, 3)).toEqual(['0', '1', '2']);
		expect(reads).toContain('2 from the set');
		expect(reads).toContain('3');
		expect(
			reads
				.findLast((line) => line.startsWith('0'))!
				.split(' from ')
				.slice(1)
				.sort()
		).toEqual(['late', 'made', 'the set']);
		expect(passes).toEqual([['never']]);
		expect(untried).toEqual({ cut: false, late: false, failed: [] });
	});

	it('looks once for what can be made when no key changed anything', async () => {
		let looked = 0;
		await readSet(
			['a'],
			async () => holding([]),
			() => false,
			async () => {
				looked += 1;
				return [];
			}
		);
		expect(looked).toBe(1);
	});

	it('reads a lone file once', async () => {
		const { reads, untried } = await run([() => locked()]);
		expect(reads).toEqual([{ at: 0, keys: [] }]);
		expect(untried).toEqual({ cut: false, late: false, failed: [] });
	});

	it('reads again only the files that want keys, and only when there are some', async () => {
		const { reads } = await run([() => locked(), () => holding([key('k')]), () => holding([])]);
		expect(reads.slice(3)).toEqual([{ at: 0, keys: ['k'] }]);
	});

	it('follows a key found inside a file another key opened', async () => {
		const { reads } = await run([
			(given) => locked({ opened: given.filter((text) => text === 'second') }),
			(given) => (given.includes('first') ? holding([key('second')]) : locked()),
			() => holding([key('first')])
		]);
		expect(reads.at(-1)).toEqual({ at: 0, keys: ['second', 'first'] });
	});

	it('ends when nobody can open anything', async () => {
		const { reads } = await run([
			() => holding([key('a')], { wantsKeys: true }),
			() => holding([key('b')], { wantsKeys: true })
		]);
		expect(reads).toHaveLength(4);
	});

	it('goes on past a file that could not be read, and never reads it again', async () => {
		const { reads } = await run([() => null, () => holding([key('k')]), () => locked()]);
		expect(reads.map(({ at }) => at)).toEqual([0, 1, 2, 2]);
	});

	it('keeps what a file gave up when reading it again fails', async () => {
		let failed = false;
		const { reads, untried } = await run([
			(given) => {
				if (given.length === 0) return holding([key('mine')], { wantsKeys: true });
				failed = true;
				return null;
			},
			() => locked(),
			() => holding([key('k')])
		]);
		expect(failed).toBe(true);
		expect(reads.at(-1)).toEqual({ at: 1, keys: ['mine', 'k'] });
		expect(untried.failed).toEqual(['f0']);
	});

	it('stops when the set is left', async () => {
		let left = false;
		const { reads } = await run(
			[
				() => {
					left = true;
					return holding([key('k')]);
				},
				() => locked()
			],
			() => left
		);
		expect(reads).toHaveLength(1);
	});

	it('stops reading again once its time is up, and says so', async () => {
		vi.useFakeTimers({ toFake: ['performance'] });
		let count = 0;
		const { reads, untried } = await run([
			() => {
				if (count > 0) vi.advanceTimersByTime(RETRY_TIME + 1);
				return holding([key(`a${count++}`)], { wantsKeys: true });
			},
			() => holding([key(`b${count++}`)], { wantsKeys: true })
		]);
		expect(reads).toHaveLength(3);
		expect(untried.late).toBe(true);
	});

	it('reads the slow files again last, so they cannot use up the time', async () => {
		vi.useFakeTimers({ toFake: ['performance'] });
		const slow = () => {
			vi.advanceTimersByTime(170_000);
			return locked();
		};
		const { reads, untried } = await run([
			slow,
			slow,
			slow,
			() => locked(),
			() => holding([key('k')])
		]);
		expect(reads.slice(5).map(({ at }) => at)).toEqual([3, 0, 1]);
		expect(untried.late).toBe(true);
	});

	it('says when a file was not given every key', async () => {
		const { untried } = await run([() => locked(), () => holding(lines(FOREIGN_KEPT + 1, 'line'))]);
		expect(untried.cut).toBe(true);
	});
});
