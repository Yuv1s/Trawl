import type { Made } from './protocol';

export const PAIRS_TRIED = 64;
export const PAIR_SIZE = 32 << 20;
export const PAIR_PIXELS = 1 << 24;
export const PAIR_OUTPUT = 128 << 20;
export const JOIN_SIZE = 256 << 20;
export const COMBINE_TIME = 30_000;
export const MADE_KEPT = 16;
export const SOURCES_READ = 256;
/** Enough of a file to name its format and, for an image, its size. */
export const HEAD = 512;
/** Longest name read for a number. A name in an archive can be thousands of digits long. */
const NAME_LENGTH = 255;

/** A file of the set, or one inside an archive of it. */
export type Source = {
	/** The same for the same file each time the checks run. */
	id: string;
	name: string;
	/** Which archive it is in, or nothing for a file by itself. */
	place: string;
	size: number;
	format: string | null;
	head: Uint8Array;
	/** The file, or that many bytes of its start. */
	blob: (end?: number) => Blob;
};

export type MadeFile = { name: string; from: string; file: File };

const base = (name: string) => name.slice(name.lastIndexOf('/') + 1);
const label = ({ name, place }: Source) => (place ? `${name} in ${place}` : name);

/** Width and height from the header of an image whose pixels Trawl decodes. */
export function imageSize(source: Source): [number, number] | null {
	const size = headerSize(source);
	return size && Math.min(...size) > 0 ? size : null;
}

function headerSize({ format, head }: Source): [number, number] | null {
	const view = new DataView(head.buffer, head.byteOffset, head.byteLength);
	if (format === 'PNG image' && head.length >= 24) return [view.getUint32(16), view.getUint32(20)];
	if (format === 'GIF image' && head.length >= 10) {
		return [view.getUint16(6, true), view.getUint16(8, true)];
	}
	if (format === 'BMP image' && head.length >= 26) {
		return [view.getInt32(18, true), Math.abs(view.getInt32(22, true))];
	}
	return null;
}

function grouped<T>(items: T[], keyOf: (item: T) => string): T[][] {
	const groups = new Map<string, T[]>();
	for (const item of items) {
		const key = keyOf(item);
		const group = groups.get(key);
		if (group) group.push(item);
		else groups.set(key, [item]);
	}
	return [...groups.values()];
}

/** Files whose names differ in one number alone, that runs from 0 or 1 with no gap, in order. */
export function joins(sources: Source[]): Source[][] {
	const numbered = sources.flatMap((source) => {
		if (source.name.length > NAME_LENGTH) return [];
		const folder = source.name.length - base(source.name).length;
		return [...source.name.matchAll(/\d+/g)]
			.filter(({ index, 0: digits }) => index >= folder && digits.length < 10)
			.map(({ index, 0: digits }) => ({
				source,
				number: Number(digits),
				before: source.name.slice(0, index),
				after: source.name.slice(index + digits.length)
			}));
	});
	return grouped(numbered, ({ source, before, after }) =>
		JSON.stringify([source.place, before, after])
	).flatMap((group) => {
		group.sort((a, b) => a.number - b.number);
		const [{ number: first, before, after, source }] = group;
		if (first > 1 || group.some(({ number }, at) => number !== first + at)) return [];
		const pieces = group.map((piece) => piece.source);
		if (after === '' && /\.z$/i.test(before)) {
			const last = `${before}ip`.toLowerCase();
			const end = sources.find(
				({ name, place }) => place === source.place && name.toLowerCase() === last
			);
			return end ? [[...pieces, end]] : [];
		}
		return pieces.length > 1 ? [pieces] : [];
	});
}

type Pair = { a: Source; b: Source; image: boolean; output: number };

/**
 * Images of one size and other files of one length, in turn. Those that start alike come first,
 * so copies are known before anything is compared with them, then those nearest each other.
 */
export function pairs(sources: Source[]): Pair[] {
	const measured = sources.map((source, at) => ({
		source,
		at,
		size: imageSize(source),
		start: source.head.join()
	}));
	const lists = [true, false].map((image) =>
		grouped(
			measured.filter(({ size, source }) => (size !== null) === image && source.size > 0),
			({ size, source }) => (size ? size.join() : `${source.size}`)
		)
			.flatMap((group) =>
				group.flatMap((a, i) =>
					group.slice(i + 1).map((b) => ({
						a: a.source,
						b: b.source,
						image,
						output: a.size ? a.size[0] * a.size[1] * 3 : a.source.size,
						unlike: Number(a.start !== b.start),
						apart: b.at - a.at,
						at: a.at
					}))
				)
			)
			.sort((x, y) => x.unlike - y.unlike || x.apart - y.apart || x.at - y.at)
	);
	return Array.from({ length: Math.max(...lists.map((list) => list.length)) }, (_, at) =>
		lists.flatMap((list) => list.slice(at, at + 1))
	).flat();
}

/** Whether an archive holds the record that ends one, which its last piece alone should. */
async function ended(piece: Blob): Promise<boolean> {
	const tail = new Uint8Array(await piece.slice(-(22 + 0xffff)).arrayBuffer());
	return tail.some(
		(byte, at) => byte === 0x50 && tail[at + 1] === 0x4b && tail[at + 2] === 5 && tail[at + 3] === 6
	);
}

const NAMES: Record<Made['how'], (a: string, b: string) => string> = {
	XOR: (a, b) => `${a} XOR ${b}`,
	minus: (a, b) => `${a} minus ${b}`,
	differ: (a, b) => `where ${a} and ${b} differ`
};

/** Compares and joins the files of one set, within limits that cover every pass over it. */
export class Combiner {
	private readonly tried = new Set<string>();
	/** What a limit kept from being tried, each once. */
	private readonly left = { pairs: new Set<string>(), joins: new Set<string>() };
	/** Files the same as one before them, byte for byte. */
	private readonly copies = new Set<string>();
	private failed = 0;
	private readonly pictured = new Set<string>();
	private readonly joined = new Set<string>();
	private compared = 0;
	private output = 0;
	private spent = 0;
	private kept = 0;

	constructor(
		private readonly ask: {
			/** Null when the two make nothing. */
			pair: (a: Source, b: Source, image: boolean) => Promise<Made | 'same' | 'failed' | null>;
			/** Whether reading the joined file shows something no piece does. */
			shows: (file: File) => Promise<boolean>;
			stopped: () => boolean;
		}
	) {}

	async pass(sources: Source[]): Promise<MadeFile[]> {
		const made: MadeFile[] = [];
		const keep = (name: string, from: string, content: Blob) => {
			made.push({ name, from, file: new File([content], name) });
			this.kept += 1;
		};
		const started = performance.now() - this.spent;
		const full = () => {
			this.spent = performance.now() - started;
			return this.spent > COMBINE_TIME || this.kept >= MADE_KEPT;
		};

		for (const pieces of joins(sources)) {
			const id = JSON.stringify(pieces.map((piece) => piece.id));
			if (this.tried.has(id)) continue;
			if (full() || pieces.reduce((sum, { size }) => sum + size, 0) > JOIN_SIZE) {
				this.left.joins.add(id);
				continue;
			}
			this.tried.add(id);
			this.left.joins.delete(id);
			const name = `${base(pieces[0].name)} to ${base(pieces[pieces.length - 1].name)}, joined`;
			const whole = new File(
				pieces.map((piece) => piece.blob()),
				name
			);
			const fits = await this.fits(pieces);
			if (this.ask.stopped()) return [];
			const wanted = fits || (await this.shown(pieces, whole));
			if (this.ask.stopped()) return [];
			if (!wanted) continue;
			for (const piece of pieces) this.joined.add(piece.id);
			const ends = `${label(pieces[0])} to ${label(pieces[pieces.length - 1])}`;
			keep(name, `${pieces.length} pieces joined, ${ends}`, whole);
		}

		for (const { a, b, image, output } of pairs(sources)) {
			const id = JSON.stringify([a.id, b.id]);
			const settled = [this.joined, this.copies].some((ids) => ids.has(a.id) || ids.has(b.id));
			if (this.tried.has(id) || settled) {
				this.left.pairs.delete(id);
				continue;
			}
			if (
				full() ||
				this.compared >= PAIRS_TRIED ||
				Math.max(a.size, b.size) > PAIR_SIZE ||
				(image && output > PAIR_PIXELS * 3) ||
				this.output + output > PAIR_OUTPUT
			) {
				this.left.pairs.add(id);
				continue;
			}
			this.tried.add(id);
			this.left.pairs.delete(id);
			this.compared += 1;
			this.output += output;
			const found = await this.ask.pair(a, b, image);
			if (this.ask.stopped()) return [];
			if (found === 'same') {
				this.copies.add(b.id);
				this.compared -= 1;
				this.output -= output;
				continue;
			}
			if (found === 'failed') this.failed += 1;
			if (!found || found === 'failed') continue;
			// A header can claim less than the image holds.
			this.output += Math.max(found.bytes.length - output, 0);
			if (image && !found.flag) {
				if (this.pictured.has(a.id) || this.pictured.has(b.id)) continue;
				this.pictured.add(a.id).add(b.id);
			}
			const name = NAMES[found.how](base(a.name), base(b.name));
			keep(name, `made from ${label(a)} and ${label(b)}`, new Blob([found.bytes.slice()]));
		}
		full();
		return made;
	}

	/** Whether the names and first bytes already say these are one file cut up. */
	private async fits([first, ...rest]: Source[]): Promise<boolean> {
		if (first.head[0] === 0x50 && first.head[1] === 0x4b) {
			return !(await ended(first.blob()).catch(() => true));
		}
		return first.format !== null && rest.every(({ format }) => format === null);
	}

	private async shown(pieces: Source[], whole: File): Promise<boolean> {
		return pieces.some(({ format }) => format === null) && (await this.ask.shows(whole));
	}

	notes(): string[] {
		const { pairs, joins } = this.left;
		const notes: string[] = [];
		const some = (count: number, one: string) =>
			`${count.toLocaleString()} ${count === 1 ? one : `${one}s`}`;
		if (pairs.size > 0) {
			notes.push(
				`Trawl left ${some(pairs.size, 'pair')} of files uncompared. It compares ${PAIRS_TRIED} pairs, of files up to ${PAIR_SIZE >> 20} MB and images up to 16 million pixels, and stops after ${COMBINE_TIME / 1000} seconds, ${MADE_KEPT} new files or ${PAIR_OUTPUT >> 20} MB of results.`
			);
		}
		if (this.failed > 0) {
			notes.push(
				`Trawl could not compare ${some(this.failed, 'pair')} of files, because one was damaged or in a form it can't decode, or the check stopped part-way.`
			);
		}
		if (joins.size > 0) {
			notes.push(
				`Trawl left ${some(joins.size, 'set')} of numbered files unjoined. It joins up to ${JOIN_SIZE >> 20} MB, and stops after ${COMBINE_TIME / 1000} seconds or ${MADE_KEPT} new files.`
			);
		}
		return notes;
	}
}
