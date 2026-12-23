import { FOREIGN_IVS, FOREIGN_KEPT, type Key, type Known } from './keys';
import type { Shared } from './protocol';

export const FILES_KEPT = 64;
export const FILE_LIMIT = 256 << 20;
/** How long files are read again for, once each has been read by itself. */
export const RETRY_TIME = 300_000;

/** One from each list in turn, so a long list can't keep the others out. */
function inTurn<T>(lists: T[][]): T[] {
	const longest = Math.max(0, ...lists.map((list) => list.length));
	return Array.from({ length: longest }, (_, at) =>
		lists.flatMap((list) => list.slice(at, at + 1))
	).flat();
}

/** Why some keys were not tried on some files. */
export type Untried = {
	/** There were more keys than one file is given. */
	cut: boolean;
	/** The time for reading files again ran out. */
	late: boolean;
	/** Files that could not be read a second time. */
	failed: string[];
};

type Member = { name: string; shared: Shared | null };

/** Says which file a key was in, unless its origin already does. */
function named({ text, origin, sure }: Key, name: string): Key {
	const says = origin === name || origin.endsWith(` in ${name}`);
	return { text, sure, origin: says ? origin : `${origin} in ${name}` };
}

/**
 * What every other file has that this one doesn't: first the keys that have opened something here, so a
 * later round can't lose them, then half for keys written beside a word like "password".
 */
export function offer(members: Member[], at: number): Known & { cut: boolean } {
	const others = members.filter((member, index) => index !== at && member.shared !== null);
	const keysOf = (sure: boolean) =>
		inTurn(
			others.map(({ name, shared }) =>
				shared!.keys.filter((key) => key.sure === sure).map((key) => named(key, name))
			)
		);
	const own = new Map(members[at].shared?.keys.map(({ text, sure }) => [text, sure]));
	const once = new Map<string, Key>();
	for (const key of [...keysOf(true), ...keysOf(false)]) {
		// One the file holds without a label is worth more when another file labels it.
		const gains = !own.has(key.text) || (key.sure && !own.get(key.text));
		if (gains && !once.has(key.text)) once.set(key.text, key);
	}
	const all = [...once.values()];
	const opened = new Set(members[at].shared?.opened);
	const first = all.filter((key) => opened.has(key.text));
	const sure = all.filter((key) => key.sure && !opened.has(key.text));
	const rest = all.filter((key) => !key.sure && !opened.has(key.text));
	const room = FOREIGN_KEPT - first.length;
	const forSure = Math.max(room >> 1, room - rest.length);
	const keys = [...first, ...sure.slice(0, forSure)];
	keys.push(...rest.slice(0, FOREIGN_KEPT - keys.length));

	const ivs = [...new Set(inTurn(others.map(({ shared }) => shared!.ivs)))];
	return {
		keys,
		ivs: ivs.slice(0, FOREIGN_IVS),
		cut: keys.length < all.length || ivs.length > FOREIGN_IVS
	};
}

/**
 * Reads every file of a set by itself, then reads again each one that another file's key could
 * still change, until no file has a key left to give. `read` answers null for a file that could
 * not be read, whose earlier result stands. `combine` makes files out of those read and answers
 * with their names, which follow the rest: once before keys go round, and once more after, for
 * what the keys opened.
 */
export async function readSet(
	names: string[],
	read: (at: number, known?: Known) => Promise<Shared | null>,
	stopped: () => boolean,
	combine: () => Promise<string[]> = async () => []
): Promise<Untried> {
	const members: Member[] = [];
	const untried: Untried = { cut: false, late: false, failed: [] };
	const seconds: number[] = [];
	const given: Set<string>[] = [];

	async function add(more: string[]) {
		for (const name of more) {
			if (stopped()) return;
			const at = members.push({ name, shared: null }) - 1;
			given.push(new Set());
			const started = performance.now();
			members[at].shared = await read(at);
			seconds[at] = Math.round((performance.now() - started) / 1000);
		}
	}

	/** @return whether any file was read again */
	async function round(): Promise<boolean> {
		const deadline = performance.now() + RETRY_TIME;
		// Quickest first, so a few slow files can't use up the time the others need.
		const order = [...members.keys()].sort((a, b) => seconds[a] - seconds[b]);
		let ever = false;
		for (let again = true; again;) {
			again = false;
			for (const at of order) {
				const member = members[at];
				if (!member.shared?.wantsKeys) continue;
				const { keys, ivs, cut } = offer(members, at);
				untried.cut ||= cut;
				const own = member.shared.ivs;
				const fresh = [
					...keys.map((key) => `${key.sure} ${key.text}`),
					...ivs.filter((iv) => !own.includes(iv))
				].filter((text) => !given[at].has(text));
				if (fresh.length === 0) continue;
				if (stopped()) return false;
				if (performance.now() > deadline) {
					untried.late = true;
					return ever;
				}
				for (const text of fresh) given[at].add(text);
				const shared = await read(at, { keys, ivs });
				if (shared) member.shared = shared;
				else untried.failed.push(member.name);
				again = ever = true;
			}
		}
		return ever;
	}

	await add(names);
	if (!stopped()) await add(await combine());
	if ((await round()) && !stopped()) {
		const more = await combine();
		await add(more);
		if (more.length > 0) await round();
	}
	return untried;
}
