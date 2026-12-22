/** A password or key somebody wrote down in the file, and where. */
export type Key = {
	text: string;
	origin: string;
	/** Labelled as one, and early enough that a flag's tag alone proves it on a letter cipher. */
	sure: boolean;
	/** Set once it has opened something, which fixes where it is said to come from. */
	used?: boolean;
	/** Written in another file of the set, and not in this one. */
	foreign?: boolean;
	/** `sure` only because another file labels it, which this file can't pass on as its own. */
	lent?: boolean;
};

/** What one file hands to the others. */
export type Known = { keys: Key[]; ivs: string[] };

const LONGEST = 64;
/** Places for keys written beside a word like "password", and as many again for the rest, so
 *  neither crowds the other out. */
export const KEYS_KEPT = 512;
/** More keys than this under a letter cipher and one of them makes a tag by chance. */
const SURE_KEPT = 64;
const IVS_KEPT = 8;
/** Places beside a file's own for what the other files in its set gave up. */
export const FOREIGN_KEPT = 512;
const FOREIGN_SURE = 32;
export const FOREIGN_IVS = 4;

const LABEL = /(?<![a-z])(?:pass(?:word|phrase|code|wd)?|pwd|key|secret|pin)s?(?![a-z])/i;
const IV_LABEL = /(?<![a-z])(?:iv|nonce)(?![a-z])/i;
/** Sixteen bytes as hex, as base64, or as they are. */
const IV =
	/(?<![0-9a-z])[0-9a-f]{32}(?![0-9a-z])|[a-z0-9+/]{22}==|(?<=[\s:="'])[^\s"']{16}(?=[\s"']|$)/gi;
/** What stands between a label and its value: `password: x`, `key = x`, `the pin is: x`. */
const SEPARATOR = /(?:\bis\b\s*)?[:=]+|\bis\b/i;
const OPENING = /^["'`“‘([{<]+/;
const CLOSING = /["'`”’)\]}>.,;:!?]+$/;

/**
 * Every key the files being read have given away. It only grows at the end and drops nothing,
 * so whoever has tried the first n of them knows what is left to try.
 */
export class KeyPool {
	readonly keys: Key[] = [];
	readonly ivs: string[] = [];
	/** Whether there were keys it had no place for. */
	overflowed = false;
	private readonly seen = new Map<string, Key>();
	private labelled = 0;
	private sures = 0;
	private rest = 0;

	/** Takes in what other files gave up, beside this file's own keys and never in their place. */
	seed({ keys, ivs }: Known): void {
		let sure = 0;
		for (const { text, origin, sure: labelled } of keys.slice(0, FOREIGN_KEPT)) {
			const proves = labelled && sure < FOREIGN_SURE && this.sures < SURE_KEPT;
			const known = this.seen.get(text);
			if (proves && !known?.sure) {
				sure += 1;
				this.sures += 1;
				if (known) known.sure = known.lent = true;
			}
			if (known) continue;
			const added = { text, origin, sure: proves, foreign: true };
			this.seen.set(text, added);
			this.keys.push(added);
		}
		for (const iv of ivs.slice(0, FOREIGN_IVS)) {
			if (this.ivs.length < IVS_KEPT && !this.ivs.includes(iv)) this.ivs.push(iv);
		}
	}

	/** Reads a text for keys, line by line. `name` can label it, as `EXIF Password` does. */
	read(text: string, origin: string, name = origin): void {
		const all = LABEL.test(name);
		for (const raw of text.split(/[\r\n\0]+/)) {
			const line = raw.trim();
			if (line === '') continue;
			if (IV_LABEL.test(line)) this.readIv(line);
			if (all || LABEL.test(line)) this.readLabelled(line, origin);
			else this.add(line, origin, false);
		}
	}

	/** A binary file's labelled lines. The rest of what is printable in one is noise. */
	readBinary(bytes: Uint8Array, origin: string): void {
		const text = new TextDecoder('latin1').decode(bytes);
		for (const [run] of text.matchAll(/[\x20-\x7e]{6,}/g)) {
			if (run.length > 1024) continue;
			if (IV_LABEL.test(run)) this.readIv(run);
			if (LABEL.test(run)) this.readLabelled(run, origin);
		}
	}

	private readLabelled(line: string, origin: string): void {
		const label = LABEL.exec(line);
		const after = label ? line.slice(label.index + label[0].length) : line;
		const separator = SEPARATOR.exec(after);
		if (separator) this.add(after.slice(separator.index + separator[0].length), origin, true);
		for (const word of after.split(/\s+/)) this.add(word, origin, true);
		this.add(line, origin, true);
		if (label) {
			for (const word of line.slice(0, label.index).split(/\s+/)) this.add(word, origin, true);
		}
	}

	private readIv(line: string): void {
		for (const [iv] of line.matchAll(IV)) {
			if (this.ivs.length < IVS_KEPT && !this.ivs.includes(iv)) this.ivs.push(iv);
		}
	}

	/** One key as written, and again without the quotes or full stop around it. */
	private add(written: string, origin: string, labelled: boolean): void {
		const text = written.trim();
		// Checked before the patterns below run, which are slow on a long line.
		if (text.length > LONGEST + 8) return;
		const bare = text.replace(OPENING, '').replace(CLOSING, '');
		for (const key of [bare, text]) {
			if (key === '' || key.length > LONGEST) continue;
			const known = this.seen.get(key);
			if (known) {
				// A file is read before what is inside it, so the later place is the closer one.
				if (!known.used) {
					known.origin = origin;
					if (known.foreign && known.sure) known.lent = true;
					known.foreign = undefined;
				}
				if (labelled) known.lent = undefined;
				if (labelled && !known.sure && this.sures < SURE_KEPT) {
					this.labelled += 1;
					this.sures += 1;
					known.sure = true;
				}
				continue;
			}
			if ((labelled ? this.labelled : this.rest) >= KEYS_KEPT) {
				this.overflowed = true;
				continue;
			}
			if (labelled) this.labelled += 1;
			else this.rest += 1;
			const sure = labelled && this.sures < SURE_KEPT;
			if (sure) this.sures += 1;
			const added = { text: key, origin, sure };
			this.seen.set(key, added);
			this.keys.push(added);
		}
	}
}
