import {
	CIPHERTEXTS_TRIED,
	KEY_SIZE,
	MODULI_TRIED,
	NUMBERS_READ,
	THREES_TRIED,
	type RsaLeft,
	type RsaSolved
} from '$lib/analysis/rsa-set';
import { ROWS_KEPT } from '$lib/analysis/usb-timeline';
import type { HivesJoined, Made, TlsDecrypted } from './protocol';

export const PAIRS_TRIED = 64;
export const PAIR_SIZE = 32 << 20;
export const PAIR_PIXELS = 1 << 24;
export const PAIR_OUTPUT = 128 << 20;
export const JOIN_SIZE = 256 << 20;
export const COMBINE_TIME = 30_000;
export const MADE_KEPT = 16;
export const SOURCES_READ = 256;
/** The largest file read for RSA keys and numbers, and the most of them together. */
export const RSA_SIZE = 256 << 10;
export const RSA_TOTAL = 16 << 20;
export const RSA_TIME = 10_000;
export const HIVES_READ = 8;
export const HIVE_SIZE = 64 << 20;
export const HIVE_TIME = 10_000;
/** The largest capture, and the most of the key logs together, read for TLS. */
export const TLS_SIZE = 64 << 20;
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
export const label = ({ name, place }: Source) => (place ? `${name} in ${place}` : name);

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
export function joins<T extends Pick<Source, 'name' | 'place'>>(sources: T[]): T[][] {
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

/** How a file of keys or of named RSA numbers starts. */
const KEYS_START =
	/^(-----BEGIN |[\s{"']*(n|e|c|ct|ciphertext|d|p|q)[_ ]?\d{0,3}["']?\s*[=:]\s*["'[]?\d)/i;
/** A line of a key log, which may open with comments. */
const KEY_LOG = /\b(CLIENT|SERVER|EXPORTER|EARLY_EXPORTER)_[A-Z_0]+ [\da-f]{64} [\da-f]{64}/i;
const listed = (names: string[]) =>
	names.length < 2 ? names.join() : `${names.slice(0, -1).join(', ')} and ${names.at(-1)}`;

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
	private readonly rsa = {
		read: new Set<string>(),
		/** Files that look like keys and were too big, or too many, to read. */
		unread: new Set<string>(),
		made: new Set<string>(),
		spent: 0,
		failed: false,
		/** Set when the other checks had used up the time or the new files. */
		skipped: false,
		unkept: 0,
		left: null as RsaLeft | null
	};
	private readonly hives = {
		read: new Set<string>(),
		made: new Set<string>(),
		spent: 0,
		/** Hives too big, or too many, to read. */
		over: 0,
		failed: false,
		/** Set when the other checks had used up the time or the new files. */
		skipped: false,
		left: { unread: 0, late: 0, rows: 0, volumes: 0 }
	};

	private readonly tls = {
		/** Captures, each with the key logs it was tried with. */
		tried: new Set<string>(),
		/** What each capture came to at its best. */
		found: new Map<string, { name: string; size: number } & Omit<TlsDecrypted, 'bytes'>>(),
		failed: new Set<string>(),
		/** Captures and key logs too big to read. */
		over: [] as string[],
		/** Set when the other checks had used up the time or the new files. */
		skipped: false
	};

	constructor(
		private readonly ask: {
			/** Null when the two make nothing. */
			pair: (a: Source, b: Source, image: boolean) => Promise<Made | 'same' | 'failed' | null>;
			/** Whether reading the joined file shows something no piece does. */
			shows: (file: File) => Promise<boolean>;
			/** Null when the check failed. */
			rsa: (sources: Source[], time: number) => Promise<RsaSolved | null>;
			/** Null when the check failed. */
			hives: (sources: Source[], time: number) => Promise<HivesJoined | null>;
			/** Null when the check failed. */
			tls: (capture: Source, logs: Source[]) => Promise<TlsDecrypted | null>;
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

		const { captures, logs } = this.tlsSources(sources);
		this.tls.skipped = false;
		for (const capture of captures) {
			const others = logs.filter((log) => log.id !== capture.id);
			if (others.length === 0) continue;
			const id = JSON.stringify([capture, ...others].map((source) => source.id));
			if (this.tls.tried.has(id)) continue;
			if (full()) {
				this.tls.skipped = true;
				break;
			}
			this.tls.tried.add(id);
			const name = label(capture);
			const decrypted = await this.ask.tls(capture, others);
			if (this.ask.stopped()) return [];
			if (!decrypted) {
				this.tls.failed.add(name);
				continue;
			}
			const { bytes, ...found } = decrypted;
			this.tls.failed.delete(name);
			const before = this.tls.found.get(capture.id)?.size ?? 0;
			if (bytes.length < before) continue;
			this.tls.found.set(capture.id, { name, size: bytes.length, ...found });
			if (bytes.length === before) continue;
			keep(
				`${base(capture.name)}, decrypted`,
				`decrypted from ${name} with ${listed(others.map(label))}`,
				new Blob([bytes.slice()])
			);
		}

		const keys = this.keySources(sources);
		if (keys.some(({ id }) => !this.rsa.read.has(id))) {
			if (full()) {
				this.rsa.skipped = keys.some((key) => this.looksLikeKeys(key));
			} else {
				this.rsa.skipped = false;
				const solved = await this.ask.rsa(keys, RSA_TIME - this.rsa.spent);
				if (this.ask.stopped()) return [];
				for (const { id } of keys) this.rsa.read.add(id);
				this.rsa.failed = solved === null;
				this.rsa.left = solved?.left ?? null;
				this.rsa.spent += solved?.spent ?? RSA_TIME;
				for (const { how, key, from, bytes } of solved?.found ?? []) {
					const content = new TextDecoder('latin1').decode(bytes);
					if (this.rsa.made.has(content)) continue;
					if (full()) {
						this.rsa.unkept += 1;
						continue;
					}
					this.rsa.made.add(content);
					const files = from.map((at) => keys[at]);
					keep(
						`${base(files[0].name)}, ${key ? 'private key' : 'decrypted'}`,
						`${key ? 'key broken' : 'decrypted'} ${how}, from ${listed(files.map(label))}`,
						new Blob([bytes.slice()])
					);
				}
			}
		}

		const hives = this.hiveSources(sources);
		if (hives.length > 1 && hives.some(({ id }) => !this.hives.read.has(id))) {
			this.hives.skipped = full();
			if (!this.hives.skipped) {
				const joined = await this.ask.hives(hives, HIVE_TIME - this.hives.spent);
				if (this.ask.stopped()) return [];
				for (const { id } of hives) this.hives.read.add(id);
				this.hives.failed = joined === null;
				this.hives.spent += joined?.spent ?? HIVE_TIME;
				if (joined) {
					// A timeline made earlier stays in the list, so what it left out stays in the notes.
					const { unread, late, volumes, timeline } = joined;
					const seen = this.hives.left;
					this.hives.left = {
						unread: Math.max(seen.unread, unread),
						late: Math.max(seen.late, late),
						volumes: Math.max(seen.volumes, volumes),
						rows: Math.max(seen.rows, timeline?.left ?? 0)
					};
				}
				const timeline = joined?.timeline;
				if (timeline && !this.hives.made.has(timeline.text)) {
					this.hives.made.add(timeline.text);
					keep(
						`USB timeline, ${timeline.used.length} hives`,
						`joined from ${listed(timeline.used.map((at) => label(hives[at])))}`,
						new Blob([timeline.text])
					);
				}
			}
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

	private looksLikeKeys({ head }: Source): boolean {
		return KEYS_START.test(new TextDecoder('latin1').decode(head));
	}

	/** The files small enough to read for keys, up to what one request carries. */
	private keySources(sources: Source[]): Source[] {
		let total = 0;
		return sources.filter((source) => {
			const { id, size } = source;
			if (size === 0) return false;
			if (size <= RSA_SIZE && total + size <= RSA_TOTAL) {
				total += size;
				return true;
			}
			if (this.looksLikeKeys(source)) this.rsa.unread.add(id);
			return false;
		});
	}

	/** The captures and the key logs to try on them, or neither when one is missing. */
	private tlsSources(sources: Source[]): { captures: Source[]; logs: Source[] } {
		const logs = sources.filter(({ head }) => KEY_LOG.test(new TextDecoder('latin1').decode(head)));
		// A capture that carries its own keys is read with them on its own.
		const captures = sources.filter(
			({ format, id }) => format === 'packet capture' && logs.some((log) => log.id !== id)
		);
		this.tls.over = [];
		if (captures.length === 0) return { captures: [], logs: [] };
		const fits = (limit: number) => (source: Source) => {
			if (source.size <= limit) return true;
			this.tls.over.push(label(source));
			return false;
		};
		let room = TLS_SIZE;
		const read = logs.filter((log) => {
			const kept = fits(room)(log);
			if (kept) room -= log.size;
			return kept;
		});
		return { captures: read.length > 0 ? captures.filter(fits(TLS_SIZE)) : [], logs: read };
	}

	/** The registry hives one request carries. */
	private hiveSources(sources: Source[]): Source[] {
		const all = sources.filter(({ head }) => String.fromCharCode(...head.slice(0, 4)) === 'regf');
		const read = all.filter(({ size }) => size <= HIVE_SIZE).slice(0, HIVES_READ);
		this.hives.over = all.length > 1 ? all.length - read.length : 0;
		return read;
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
		return [...notes, ...this.tlsNotes(some), ...this.rsaNotes(some), ...this.hiveNotes(some)];
	}

	private tlsNotes(some: (count: number, one: string) => string): string[] {
		const { over, failed, skipped, found } = this.tls;
		const notes: string[] = [];
		if (over.length > 0) {
			notes.push(
				`Trawl left ${listed(over)} out when it decrypted TLS. It reads captures up to ${TLS_SIZE >> 20} MB, and up to ${TLS_SIZE >> 20} MB of key logs.`
			);
		}
		if (failed.size > 0) {
			notes.push(`Trawl could not finish decrypting TLS in ${listed([...failed])}.`);
		}
		if (skipped) {
			notes.push(
				`Trawl did not try the key log on every capture, because it had already spent ${COMBINE_TIME / 1000} seconds on these files or made ${MADE_KEPT} new ones.`
			);
		}
		for (const { name, size, keyed, opened, partial, unread, capped } of found.values()) {
			if (unread > 0) {
				notes.push(
					`Trawl left ${some(unread, 'TLS connection')} in ${name} encrypted. It decrypts AES-GCM and ChaCha20-Poly1305, and ${unread === 1 ? 'this one uses' : 'these use'} another cipher.`
				);
			}
			const shut = keyed - opened - unread;
			if (shut > 0) {
				notes.push(
					`Trawl could not decrypt ${some(shut, 'TLS connection')} in ${name} that the key log has secrets for. Packets may be missing from the capture.`
				);
			}
			if (capped) {
				notes.push(
					`Trawl kept ${TLS_SIZE >> 20} MB of what it decrypted from ${name}, and left the rest.`
				);
			} else if (partial > 0) {
				notes.push(
					`Trawl decrypted only part of ${some(partial, 'TLS connection')} in ${name}. Packets or secrets may be missing.`
				);
			} else if (opened > 0 && size === 0) {
				notes.push(`What Trawl decrypted from ${name} carried no data.`);
			}
			if (keyed === 0)
				notes.push(`The key log has no secrets for any TLS connection Trawl found in ${name}.`);
		}
		return notes;
	}

	private hiveNotes(some: (count: number, one: string) => string): string[] {
		const { over, failed, skipped, left, made } = this.hives;
		const which = made.size > 0 ? 'the registry hives it opened last' : 'these registry hives';
		const notes: string[] = [];
		if (over > 0) {
			notes.push(
				`Trawl left ${some(over, 'registry hive')} out of the USB timeline. It reads ${HIVES_READ} hives of up to ${HIVE_SIZE >> 20} MB each.`
			);
		}
		if (failed) notes.push(`Trawl could not finish a USB timeline of ${which}.`);
		if (skipped) {
			notes.push(
				`Trawl did not look for a USB timeline in ${which}, because it had already spent ${COMBINE_TIME / 1000} seconds on these files or made ${MADE_KEPT} new ones.`
			);
		}
		if (left.unread > 0) {
			notes.push(
				`Trawl could not read ${some(left.unread, 'registry hive')} for the USB timeline. The file may be damaged or cut short.`
			);
		}
		if (left.late > 0) {
			notes.push(
				`Trawl left ${some(left.late, 'registry hive')} out of the USB timeline, because it stops after ${HIVE_TIME / 1000} seconds.`
			);
		}
		if (left.rows > 0) {
			notes.push(
				`Trawl left ${some(left.rows, 'row')} off the end of the USB timeline. It keeps ${ROWS_KEPT.toLocaleString()}.`
			);
		}
		if (left.volumes > 0) {
			notes.push(
				`Trawl left ${some(left.volumes, 'volume')} out of the USB timeline. It reads 4,096 from each registry key that lists them.`
			);
		}
		if (made.size > 1) {
			notes.push(
				'Trawl made the USB timeline again when it opened more registry hives. Each one names the hives it came from.'
			);
		}
		return notes;
	}

	private rsaNotes(some: (count: number, one: string) => string): string[] {
		const { unread, failed, skipped, unkept, left } = this.rsa;
		const notes: string[] = [];
		if (unread.size > 0) {
			notes.push(
				`Trawl did not read ${some(unread.size, 'file')} that looked like RSA keys or numbers. It reads files up to ${RSA_SIZE >> 10} KB for those, and ${RSA_TOTAL >> 20} MB in all.`
			);
		}
		if (failed) notes.push('Trawl could not finish its RSA checks on these files.');
		if (skipped) {
			notes.push(
				`Trawl did not check these files for RSA keys, because it had already spent ${COMBINE_TIME / 1000} seconds on them or made ${MADE_KEPT} new files.`
			);
		}
		if (unkept > 0) {
			notes.push(
				`Trawl left out ${some(unkept, 'RSA result')}, because it stops after ${COMBINE_TIME / 1000} seconds or ${MADE_KEPT} new files.`
			);
		}
		if (left && left.unread > 0) {
			notes.push(
				`Trawl could not read ${some(left.unread, 'key block')}. It reads RSA keys and certificates up to ${KEY_SIZE >> 10} KB, and none that are encrypted or in OpenSSH form.`
			);
		}
		const cut = left
			? (
					[
						[left.numbers, 'number'],
						[left.moduli, 'RSA key'],
						[left.ciphertexts, 'ciphertext'],
						[left.threes, 'set'],
						[left.checks, 'check']
					] as const
				).filter(([count]) => count > 0)
			: [];
		if (cut.length > 0) {
			notes.push(
				`Trawl left ${listed(cut.map(([count, one]) => (one === 'set' ? `${some(count, one)} of three ciphertexts` : some(count, one))))} out of its RSA checks. It tries ${MODULI_TRIED} keys, ${CIPHERTEXTS_TRIED} ciphertexts for each exponent and ${THREES_TRIED} sets of three, with numbers up to 8,192 bits and ${NUMBERS_READ} to a list, and stops after ${RSA_TIME / 1000} seconds.`
			);
		}
		return notes;
	}
}
