<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { getScannerToken, getTourChoice, SCANNER_URL, setTourChoice, takeAddress } from '$lib';
	import { flagTagsParameter, matchesFlagTag, readFlagTags, writeFlagTags } from '$lib/flag-config';
	import { setMarkdown, writeupMarkdown } from '$lib/analysis/writeup';
	import { filesIn, named, type Drop, type Dropped } from '$lib/dropped';
	import { soundOf } from '$lib/sound';
	import { FILE_LIMIT, FILES_KEPT, readSet } from '$lib/worker/batch';
	import { Combiner, HEAD, label, RSA_SIZE, SOURCES_READ, type Source } from '$lib/worker/combine';
	import type { Known } from '$lib/worker/keys';
	import AnalysisWorker from '$lib/worker/analysis.worker?worker';
	import { Supervisor } from '$lib/worker/supervisor';
	import DropSurface from '$lib/components/DropSurface.svelte';
	import WebRecon from '$lib/components/WebRecon.svelte';
	import PeelPanel from '$lib/components/PeelPanel.svelte';
	import HeaderControls from '$lib/components/HeaderControls.svelte';
	import TourPrompt from '$lib/components/TourPrompt.svelte';
	import TourOverlay from '$lib/components/TourOverlay.svelte';
	import DownloadPrompt from '$lib/components/DownloadPrompt.svelte';
	import { buildPixelDemo, type SampleFile, type SampleOpen } from '$lib/tour/demo';
	import type { TourStep } from '$lib/tour/types';
	import type { Report } from '$lib/analysis/rsa';
	import Logo from '$lib/components/Logo.svelte';

	import FileList, { type Row } from '$lib/components/FileList.svelte';
	import ToolRack from '$lib/components/ToolRack.svelte';
	import Recovered from '$lib/components/Recovered.svelte';
	import ChunkList from '$lib/components/ChunkList.svelte';
	import ZipView from '$lib/components/ZipView.svelte';
	import PdfView from '$lib/components/PdfView.svelte';
	import BinaryView from '$lib/components/BinaryView.svelte';
	import HiveView from '$lib/components/HiveView.svelte';
	import SqliteView from '$lib/components/SqliteView.svelte';
	import PcapView from '$lib/components/PcapView.svelte';
	import GifFramesView from '$lib/components/GifFramesView.svelte';
	import HexView from '$lib/components/HexView.svelte';
	import StringsView from '$lib/components/StringsView.svelte';
	import SweepView from '$lib/components/SweepView.svelte';
	import SpectrogramView from '$lib/components/SpectrogramView.svelte';
	import RiffView from '$lib/components/RiffView.svelte';
	import CoefficientView from '$lib/components/CoefficientView.svelte';
	import PlaneWall from '$lib/components/PlaneWall.svelte';
	import ChiTrace from '$lib/components/ChiTrace.svelte';
	import RsView from '$lib/components/RsView.svelte';
	import EntropyTrace from '$lib/components/EntropyTrace.svelte';
	import MagicList from '$lib/components/MagicList.svelte';
	import FollowedList from '$lib/components/FollowedList.svelte';
	import ExifView from '$lib/components/ExifView.svelte';
	import PaletteView from '$lib/components/PaletteView.svelte';
	import JpegView from '$lib/components/JpegView.svelte';
	import {
		chiStands,
		flagsFound,
		flagsOf,
		pcapOdd,
		PLANNED,
		tools,
		uniqueByText,
		WRITTEN_BY_HAND
	} from '$lib/analysis/tools';
	import { buildSolvePaths, type SolvePath } from '$lib/analysis/solve-path';
	import {
		COLOR_TYPES,
		isHeaderError,
		isJpegError,
		type AnalysisRequest,
		type AnalysisResponse,
		type KeyAttempt,
		type NestedArtifact,
		type PeelResult,
		type Rotation,
		type Shared
	} from '$lib/worker/protocol';

	/** Plane, extract, peel, patch, hold and stale responses update a panel or start something
	 *  else; none of them become the file-analysis state. */
	type Analysis = Exclude<
		AnalysisResponse,
		| { status: 'plane' }
		| { status: 'extract' }
		| { status: 'peel' }
		| { status: 'keyed' }
		| { status: 'patched' }
		| { status: 'held' }
		| { status: 'identified' }
		| { status: 'made' }
		| { status: 'rsa' }
		| { status: 'hives' }
		| { status: 'tls' }
		| { status: 'stale' }
	>;
	type Finished = Extract<Analysis, { status: 'ok' }>;

	type View =
		| { phase: 'idle' }
		/** `alone` when what is awaited is no file of the set, so nothing else will end the wait. */
		| { phase: 'working'; name: string; alone?: true; text?: string }
		| { phase: 'done'; result: Analysis; bytes: Uint8Array }
		/** A pasted string, which has no file behind it and no tool rack. */
		| { phase: 'text'; input: string; peel: PeelResult; rsa: Report | null; hidden: Rotation[] }
		/** Reaching a live site, which runs against a scanner the person starts themselves. */
		| { phase: 'web' };

	/** Raw, because a result can run to hundreds of thousands of objects and is only ever
	 *  replaced, and a proxy over each of them costs a tab gigabytes to read. */
	let view = $state.raw<View>({ phase: 'idle' });
	let activeTool = $state('flags');
	let selectedChunk = $state(-1);
	let openPlane = $state<{
		channel: number;
		bit: number;
		pixels: Uint8Array | null;
		failed?: string;
	} | null>(null);
	let extracted = $state<
		{ label: string; text: string } | { failed: string } | { waiting: true } | null
	>(null);
	/** A key somebody typed, and what each cipher made of it. */
	let keyed = $state<
		{ key: string; attempts: KeyAttempt[] } | { failed: string } | { waiting: true } | null
	>(null);

	let showTourPrompt = $state(false);
	let tourPending = $state(false);
	let tourActive = $state(false);
	let showDownloadPrompt = $state(false);
	let flagTags = $state<string[]>([]);

	/** Join current flag tags into the single string the worker expects. */
	function flagTagsString(): string {
		return flagTagsParameter(flagTags);
	}

	/** A format label with its article: "a PNG image", "an ELF binary". */
	function described(format: string | null, otherwise: string): string {
		if (!format) return otherwise;
		const article = /^([aeiou]|mp3)/i.test(format) ? 'an' : 'a';
		return `${article} ${format.replace(/ audio$/, ' audio file')}`;
	}

	/** One file of those being read together. A lone file is a set of one. */
	type Member = Dropped & {
		size: number;
		/** The run that gave `result`. */
		id: number;
		reading: boolean;
		result: Analysis | null;
		/** Which files Trawl made this one out of. */
		from?: string;
	};

	let members = $state.raw<Member[]>([]);
	let setNotes = $state.raw<string[]>([]);
	let comparing = $state(false);
	let shown = $state(0);
	/** Until the reader picks a file or a tool, the first file with a flag opens itself. */
	let picked = false;

	let ticket = 0;
	/** Which set is being read. Whatever began under another one is dropped. */
	let setId = 0;
	/** Which file was asked for last, and when, since showing one waits for its bytes. */
	let wanted = 0;
	let choice = 0;
	/** The id panels ask under, and the id the worker holds a file for. */
	let shownId = 0;
	let held = -1;
	/** The worker has crashed or read something huge, and the next file should get a fresh one. */
	let worn = false;
	const HUGE = 32 << 20;
	/** What is waiting for each file, or each pair of them, in the worker. */
	// eslint-disable-next-line svelte/prefer-svelte-reactivity -- nothing on the page reads it
	const runs = new Map<number, (answer: AnalysisResponse | null | 'again') => void>();

	const supervisor = new Supervisor(() => new AnalysisWorker(), {
		answer: received,
		lost: (why, head) => {
			const detail =
				why === 'error'
					? 'The analysis engine could not start. Check your connection, reload the page and try again.'
					: 'This took more than three minutes, so Trawl stopped. A file can be built to make the analysis run forever.';
			held = -1;
			if (view.phase === 'working' && view.text !== undefined && head !== shownId) {
				acceptText(view.text);
			} else if (head === shownId) unanswered(detail);
			else unanswered('Trawl was stuck on another file and had to restart. Try this again.');
			const waiting = [...runs];
			runs.clear();
			// Only the first was being read. The worker never got to the others.
			for (const [id, settle] of waiting) {
				settle(id === head ? { id, status: 'error', name: '', size: 0, detail } : 'again');
			}
		}
	});

	/** Leaves the set behind, with whatever is still running for it. */
	function leave() {
		setId += 1;
		choice += 1;
		shownId = ticket += 1;
		held = -1;
		supervisor.abandon();
		for (const settle of runs.values()) settle(null);
		runs.clear();
		members = [];
		setNotes = [];
		comparing = false;
		shown = wanted = 0;
		picked = false;
		keyed = null;
		openPlane = null;
		extracted = null;
	}

	/** Tells whatever is waiting on the worker that no answer is coming. A finished result stays. */
	function unanswered(detail: string) {
		if (view.phase === 'working' && view.alone) showFailure(view.name, detail);
		if (openPlane && !openPlane.pixels) openPlane = { ...openPlane, failed: detail };
		if (extracted && 'waiting' in extracted) extracted = { failed: detail };
		if (keyed && 'waiting' in keyed) keyed = { failed: detail };
	}

	function showFailure(name: string, detail: string) {
		view = {
			phase: 'done',
			result: { id: shownId, status: 'error', name, size: 0, detail },
			bytes: new Uint8Array()
		};
	}

	/** The tool to open first: whichever found something, most conclusive first. An
	 *  audio file with nothing else to show lands on the spectrogram, since that is
	 *  the one panel a person has to read themselves. */
	function openingTool(analysis: Finished): string {
		const { survey, structure, jpeg } = analysis;

		if (finds(analysis).credible.length) return 'flags';
		if (analysis.hiddenRows) return 'planes';
		if (flagsOf(survey, structure).some((f) => f.credible)) return 'flags';
		if (survey.shifted) return 'magic';
		if (analysis.aes.length) return 'aes';
		if (analysis.zip?.entries.some((e) => (e.flags?.length ?? 0) > 0)) return 'archive';
		// A hive that remembers a device is as specific a finding as a flag in an
		// archive, and it is the only reason to open a hive at all.
		if (analysis.hive?.devices.length) return 'hive';
		// A row deleted from a database and still in the file is the same kind of
		// find: a query would never return it.
		if (analysis.sqlite?.tables.some((t) => t.deleted.length > 0)) return 'sqlite';
		// A flag or a file put back together from a capture, or what somebody typed in
		// one, is a find no scan of the bytes on disk could make.
		if (analysis.pcap && pcapOdd(analysis.pcap)) return 'pcap';
		if (analysis.pdf?.objects.some((o) => o.orphaned || (o.flags?.length ?? 0) > 0)) return 'pdf';
		if (analysis.sweep?.candidates.length) return 'lsb';
		if (analysis.audio?.candidates.length) return 'audio-lsb';
		if (jpeg && !isJpegError(jpeg) && jpeg.candidates.length) return 'jsteg';
		if (analysis.paletteStego?.candidates.length) return 'palette';
		if (
			(survey.exif ?? []).some(
				(e) => e.textual && WRITTEN_BY_HAND.has(e.name) && e.value.trim() !== ''
			)
		)
			return 'exif';
		if (survey.jpegComments.length) return 'jpeg';
		if (analysis.gif?.sources.some((s) => s.lsb.candidates.length > 0)) return 'gif';
		if (jpeg && !isJpegError(jpeg) && jpeg.chi.detected) return 'jpeg-chi';
		if (chiStands(analysis.chi, analysis.rs)) return 'chi';
		if (analysis.rs?.detected) return 'rs';
		// Nothing stood out, so open the panel that reads this kind of file. An archive
		// goes first, because everything it holds also shows up as an embedded file.
		if (analysis.zip) return 'archive';
		if (survey.magic.some((m) => m.embedded)) return 'magic';
		if (analysis.wav !== null || analysis.spectrogram) return 'spectrogram';
		if (analysis.pdf) return 'pdf';
		if (analysis.binary) return 'binary';
		if (analysis.hive) return 'hive';
		if (analysis.sqlite) return 'sqlite';
		if (analysis.pcap) return 'pcap';
		return structure ? 'chunks' : 'strings';
	}

	function received(result: AnalysisResponse) {
		const settle = runs.get(result.id);
		if (settle) {
			runs.delete(result.id);
			settle(result);
			return;
		}
		if (result.id !== shownId || result.status === 'held' || result.status === 'ok') return;
		if (result.status === 'identified' || result.status === 'made') return;

		if (result.status === 'error') {
			unanswered(result.detail);
			return;
		}

		if (result.status === 'stale') {
			// The worker was replaced since this file was read, so it no longer holds it.
			unanswered('Trawl had to restart and no longer has this file loaded. Drop it again.');
			return;
		}

		if (result.status === 'keyed') {
			keyed = { key: result.key, attempts: result.attempts };
			return;
		}

		if (result.status === 'patched') {
			void openBytes(result.bytes, result.name);
			return;
		}

		if (result.status === 'peel') {
			const { input, peel, rsa, hidden } = result;
			view = { phase: 'text', input, peel, rsa, hidden };
			return;
		}

		if (result.status === 'plane') {
			if (openPlane?.channel === result.channel && openPlane?.bit === result.bit) {
				openPlane = { ...openPlane, pixels: result.pixels };
			}
			return;
		}

		if (result.status === 'extract') {
			// Non-printable bytes become dots so a binary payload stays legible
			// as a shape rather than filling the pane with control characters.
			const text = Array.from(result.bytes, (b) =>
				b === 10 || b === 13 || (b >= 0x20 && b < 0x7f) ? String.fromCharCode(b) : '.'
			)
				.join('')
				.replace(/\.{80,}/g, (run) => `${'.'.repeat(24)} [${run.length} unreadable bytes] `);

			extracted = { label: result.label, text };
		}
	}

	/** A set stays loaded, and goes on being read, behind a text decoded among its files. */
	function acceptText(text: string) {
		const among = members.length > 1;
		if (among) {
			picked = true;
			choice += 1;
			shownId = ++ticket;
			keyed = null;
		} else leave();
		view = { phase: 'working', name: 'pasted text', alone: true, text };
		supervisor.post({ kind: 'peel', id: shownId, text, flagTags: flagTagsString() }, among);
	}

	/** Applies a key the reader already has, which no amount of text would give up. */
	function requestKey(key: string) {
		if (view.phase !== 'text') return;
		keyed = { waiting: true };
		supervisor.post(
			{ kind: 'withKey', id: shownId, text: view.input, key, flagTags: flagTagsString() },
			members.length > 1
		);
	}

	function update(at: number, change: Partial<Member>) {
		members = members.map((member, index) => (index === at ? { ...member, ...change } : member));
	}

	const refused = (name: string, size: number, detail: string): Analysis => ({
		id: 0,
		status: 'error',
		name,
		size,
		detail
	});

	function member({ name, file, why }: Dropped, limit = Infinity): Member {
		const size = file?.size ?? 0;
		const reason =
			why ??
			(size === 0 ? 'This file is empty, so there is nothing to analyse.' : null) ??
			(size > limit
				? `Trawl reads files up to ${limit >> 20} MB when there are several. Drop this one by itself.`
				: null);
		const result = reason === null ? null : refused(name, size, reason);
		return { name, file, size, id: 0, reading: false, result };
	}

	/** By path, then size, then date, so the order files were dropped in can't change a result. */
	function inOrder(a: Dropped, b: Dropped): number {
		if (a.name !== b.name) return a.name < b.name ? -1 : 1;
		const [x, y] = [a.file, b.file];
		return (x?.size ?? 0) - (y?.size ?? 0) || (x?.lastModified ?? 0) - (y?.lastModified ?? 0);
	}

	async function acceptDrop(drop: Promise<Drop>) {
		leave();
		const set = setId;
		view = { phase: 'working', name: 'your files' };
		const { files, notes } = await drop;
		if (set === setId) await accept(files, notes);
	}

	async function accept(files: Dropped[], notes: string[] = []) {
		leave();
		const set = setId;
		if (files.length === 0) {
			showFailure('', ['There are no files in this folder.', ...notes].join(' '));
			return;
		}

		const ordered = [...files].sort(inOrder);
		const all = ordered.map((file) => member(file, files.length > 1 ? FILE_LIMIT : undefined));
		const readable = [...all.keys()].filter((at) => all[at].result === null);
		for (const at of readable.splice(FILES_KEPT)) {
			const { name, size } = all[at];
			all[at].result = refused(name, size, `Trawl reads ${FILES_KEPT} files at a time.`);
		}
		members = all;
		setNotes = notes;
		await show(readable[0] ?? 0);

		const gone = () => set !== setId;
		let skipped = 0;
		const combiner = new Combiner({
			pair: compare,
			shows: showsMore,
			rsa: solveRsa,
			hives: joinHives,
			tls: decryptTls,
			stopped: gone
		});
		const untried = await readSet(
			readable.map((at) => all[at].name),
			(index, known) => analyse(readable[index], known),
			gone,
			async () => {
				comparing = true;
				const found = await sourcesOf(readable);
				if (gone()) return [];
				skipped = found.skipped;
				const made = await combiner.pass(found.sources);
				if (gone()) return [];
				comparing = false;
				for (const { name, file, from } of made) {
					readable.push(members.length);
					members = [...members, { ...member({ name, file }), from }];
				}
				return made.map(({ name }) => name);
			}
		);
		if (gone()) return;
		const left = [...notes];
		if (untried.cut) {
			left.push(
				'These files hold more possible passwords than Trawl will try, so some were not tried on the other files.'
			);
		}
		if (untried.late) {
			left.push('Trawl ran out of time to try every password on the other files.');
		}
		for (const name of new Set(untried.failed)) {
			left.push(
				`Trawl could not finish reading ${name} again with passwords from the other files. What it shows is from the first read.`
			);
		}
		if (skipped > 0) {
			left.push(
				`Trawl did not compare ${skipped.toLocaleString()} of these files with the others. It could not keep a full copy of them, or there are more than ${SOURCES_READ}.`
			);
		}
		setNotes = [...left, ...combiner.notes()];
	}

	/** The files of the set that Trawl did not make, and what is whole inside their archives. */
	async function sourcesOf(readable: number[]) {
		const set = setId;
		const sources: Omit<Source, 'head' | 'format'>[] = [];
		let skipped = 0;
		for (const at of readable) {
			const { name, file, size, from, result } = members[at];
			if (from !== undefined) continue;
			sources.push({ id: `${at}`, name, place: '', size, blob: (end) => file!.slice(0, end) });
			const inside = (result?.status === 'ok' && result.zip?.entries) || [];
			for (const [index, entry] of inside.entries()) {
				const { uncompressed, bytes, readError } = entry;
				if (uncompressed === 0 || (entry.encrypted && !entry.openedWith)) continue;
				if (!bytes || readError || bytes.length !== uncompressed) {
					if (inside.length > 1 || readable.length > 1) skipped += 1;
					continue;
				}
				sources.push({
					id: `${at}/${index}`,
					name: entry.name,
					place: name,
					size: bytes.length,
					blob: (end) => new Blob([bytes.slice(0, end)])
				});
			}
		}
		skipped += sources.splice(SOURCES_READ).length;
		// A lone file can still hold several RSA keys.
		if (sources.length < 2 && !(sources[0]?.size <= RSA_SIZE)) return { sources: [], skipped };

		const heads = await Promise.all(
			sources.map(async ({ blob }) => {
				const head = await blob(HEAD)
					.arrayBuffer()
					.catch(() => new ArrayBuffer(0));
				return new Uint8Array(head);
			})
		);
		if (set !== setId) return { sources: [], skipped };
		const answer = await tell((id) => ({ kind: 'identify', id, heads }));
		if (answer?.status !== 'identified') return { sources: [], skipped };
		return {
			sources: sources.map((source, at) => ({
				...source,
				head: heads[at],
				format: answer.formats[at]
			})),
			skipped
		};
	}

	/** Every flag already on show, or passed over for a reason, in any file of the set. */
	function flagsSeen(): Set<string> {
		return new Set(
			members.flatMap(({ result }) => {
				if (result?.status !== 'ok') return [];
				const { credible, swept } = finds(result);
				const open = flagsOf(result.survey, result.structure);
				return [...open, ...credible, ...swept].map(({ text }) => text);
			})
		);
	}

	/** The files that text in this one decoded to, as their format and size. */
	const decodedIn = (artifacts: NestedArtifact[]): { format: string; size: number }[] =>
		artifacts.flatMap(({ source, format, size, children }) => [
			...(source === 'mantis' && format ? [{ format, size }] : []),
			...decodedIn(children)
		]);

	const compare: ConstructorParameters<typeof Combiner>[0]['pair'] = async (one, two, image) => {
		const seen = [...flagsSeen()].join('\n');
		const answer = await tell(async (id) => {
			const [a, b] = await Promise.all([one, two].map(({ blob }) => blob().arrayBuffer()));
			return { kind: 'combine', id, a, b, image, flagTags: flagTagsString(), seen };
		});
		if (answer?.status === 'error') worn = true;
		return answer?.status === 'made' ? answer.made : 'failed';
	};

	const solveRsa: ConstructorParameters<typeof Combiner>[0]['rsa'] = async (sources, time) => {
		const answer = await tell(async (id) => {
			const files = await Promise.all(
				sources.map(async ({ name, blob }) => ({ name, bytes: await blob().arrayBuffer() }))
			);
			return { kind: 'rsa', id, files, flagTags: flagTagsString(), time };
		});
		if (answer?.status === 'error') worn = true;
		return answer?.status === 'rsa' ? answer : null;
	};

	const joinHives: ConstructorParameters<typeof Combiner>[0]['hives'] = async (sources, time) => {
		const answer = await tell(async (id) => {
			const files = await Promise.all(
				sources.map(async (source) => ({
					name: label(source),
					bytes: await source.blob().arrayBuffer()
				}))
			);
			return { kind: 'hives', id, files, time };
		});
		if (answer?.status === 'error') worn = true;
		return answer?.status === 'hives' ? answer : null;
	};

	const decryptTls: ConstructorParameters<typeof Combiner>[0]['tls'] = async (capture, logs) => {
		const answer = await tell(async (id) => {
			// A line break after each, since a log can end without one.
			const all = new Blob(logs.flatMap((log) => [log.blob(), '\n']));
			const [bytes, log] = await Promise.all([capture.blob().arrayBuffer(), all.arrayBuffer()]);
			return { kind: 'tls', id, capture: bytes, log };
		});
		if (answer?.status === 'error') worn = true;
		return answer?.status === 'tls' ? answer : null;
	};

	/** Whether a file made by joining others shows a flag, or decodes to a file, that they do not. */
	async function showsMore(file: File): Promise<boolean> {
		const result = await run(file, file.name);
		if (result?.status !== 'ok') return false;
		const seen = flagsSeen();
		const { credible, swept } = finds(result);
		if ([...credible, ...swept].some(({ text }) => !seen.has(text))) return true;
		const before = members.flatMap(({ result: other }) =>
			other?.status === 'ok' ? decodedIn(other.nested?.roots ?? []) : []
		);
		return decodedIn(result.nested?.roots ?? []).some(({ format, size }) =>
			before.every((other) => other.format !== format || other.size < size)
		);
	}

	/** Has the worker answer for the set, asking again if it was lost before getting to this. */
	async function tell(
		build: (id: number) => AnalysisRequest | null | Promise<AnalysisRequest | null>
	): Promise<AnalysisResponse | null> {
		const set = setId;
		for (;;) {
			const id = ++ticket;
			const request = await Promise.resolve(build(id)).catch(() => null);
			if (set !== setId || !request) return null;
			if (worn && !supervisor.busy) {
				supervisor.renew();
				worn = false;
			}
			held = request.kind === 'analyse' ? id : -1;
			const answer = await new Promise<AnalysisResponse | null | 'again'>((settle) => {
				runs.set(id, settle);
				supervisor.post(request, true);
			});
			if (set !== setId) return null;
			if (answer !== 'again') return answer;
		}
	}

	async function run(file: File, name: string, known?: Known): Promise<Analysis | null> {
		const set = setId;
		let unread = false;
		const answer = await tell(async (id) => {
			const bytes = await file.arrayBuffer().catch(() => null);
			unread = bytes === null;
			if (!bytes) return null;
			const sound = await soundOf(bytes);
			return { kind: 'analyse', id, name, bytes, flagTags: flagTagsString(), known, sound };
		});
		if (set !== setId) return null;
		if (unread) {
			const why =
				'The browser could not read this file. If it is a folder, drop what is inside it.';
			return refused(name, file.size, why);
		}
		if (answer?.status !== 'ok' && answer?.status !== 'error') return null;
		worn ||= answer.status !== 'ok' || answer.crashed.length > 0 || file.size > HUGE;
		return answer;
	}

	/** Reads one file of the set, and keeps an earlier result if reading it again fails. */
	async function analyse(at: number, known?: Known): Promise<Shared | null> {
		const { file, name, size } = members[at];
		update(at, { reading: true });
		let result = await run(file!, name, known);
		if (!result) return null;
		if (result.status === 'error') result = { ...result, name, size };

		const earlier = members[at].result;
		// Other files' keys can take the time that found more without them. A flag gone from a read
		// that got to the end was a wrong one.
		const worse =
			earlier?.status === 'ok' &&
			(result.status !== 'ok' ||
				result.crashed.length > earlier.crashed.length ||
				(result.nested?.capped && flagCount({ ...members[at], result }) < flagCount(members[at])));
		if (worse) {
			update(at, { reading: false });
			return null;
		}
		update(at, { reading: false, id: result.id, result });
		const elsewhere = view.phase === 'text' || (view.phase === 'working' && view.alone);
		const first = !picked && flagCount(members[wanted]) === 0 && flagCount(members[at]) > 0;
		if (!elsewhere && (at === wanted || first)) await show(at);
		return result.status === 'ok' ? result.shared : null;
	}

	/** Puts one file of the set on screen, whatever state it is in. */
	async function show(at: number) {
		const { file, name, id, result } = members[at];
		// Read again with more keys while it was on screen: keep the reader's place.
		if (
			at === shown &&
			at === wanted &&
			view.phase === 'done' &&
			view.result.status === 'ok' &&
			result?.status === 'ok'
		) {
			view = { ...view, result };
			if (!picked) activeTool = openingTool(result);
			return;
		}

		wanted = at;
		const asked = ++choice;
		const bytes = result?.status === 'ok' ? await file!.arrayBuffer().catch(() => null) : null;
		if (asked !== choice) return;
		shown = at;
		shownId = id || ++ticket;
		openPlane = null;
		extracted = null;
		if (!result) view = { phase: 'working', name };
		else if (result.status !== 'ok') view = { phase: 'done', result, bytes: new Uint8Array() };
		else if (!bytes) showFailure(name, 'The browser can no longer read this file.');
		else {
			view = { phase: 'done', result, bytes: new Uint8Array(bytes) };
			selectedChunk = result.structure?.chunks[0]?.offset ?? -1;
			activeTool = openingTool(result);
		}
	}

	function chooseFile(at: number) {
		picked = true;
		void show(at);
	}

	/**
	 * The same path a dropped file takes, from bytes already in hand: a sample, an image Remora
	 * pulled off a site, or something out of a file already open, which joins the list if there
	 * is one.
	 */
	async function openBytes(bytes: Uint8Array, name: string) {
		const opened = { name, file: new File([bytes.slice()], name) };
		if (members.length < 2) return accept([opened]);
		const set = setId;
		for (const [at, { name: other, file, size }] of members.entries()) {
			if (other !== name || size !== bytes.length || !file) continue;
			const there = new Uint8Array(await file.arrayBuffer().catch(() => new ArrayBuffer(0)));
			if (set !== setId) return;
			if (there.length === size && there.every((byte, i) => byte === bytes[i])) {
				return chooseFile(at);
			}
		}
		members = [...members, member(opened)];
		const at = members.length - 1;
		picked = true;
		void show(at);
		if (members[at].result === null) await analyse(at);
	}

	type Asked<T = AnalysisRequest> = T extends { kind: 'analyse' | 'hold' } ? never : Omit<T, 'id'>;

	/** Asks about the file on screen, which the worker may have to be handed again first. */
	async function ask(request: Asked) {
		picked = true;
		const id = shownId;
		if (held !== id) {
			const bytes = await members[shown]?.file?.arrayBuffer().catch(() => null);
			const sound = bytes && (await soundOf(bytes));
			if (id !== shownId) return;
			if (!bytes) {
				unanswered('The browser can no longer read this file.');
				return;
			}
			supervisor.post({ kind: 'hold', id, bytes, sound });
			held = id;
		}
		supervisor.post({ ...request, id } as AnalysisRequest);
	}

	/** The last part of a URL's path, readable, for naming what it points at. */
	function fileNameOf(address: string): string {
		const last = address.split('/').pop()?.split('?')[0] || 'image';
		try {
			return decodeURIComponent(last);
		} catch {
			return last;
		}
	}

	/**
	 * A tab opened by Remora's "Check with Trawl" carries a one-time code in
	 * `?analyse=`. This fetches the image it stands for through the scanner, the one
	 * thing that can reach the target, and runs it through the offline tools like a
	 * dropped file, so the recon list is left untouched in the tab it came from.
	 */
	async function analyseFromScanner(code: string) {
		const address = takeAddress(code);
		// Reloading the tab, or following someone else's link, lands here.
		if (!address) {
			view = { phase: 'idle' };
			return;
		}

		const name = fileNameOf(address);
		leave();
		const set = setId;
		view = { phase: 'working', name, alone: true };

		const token = getScannerToken();
		if (!token) {
			showFailure(
				name,
				'This browser is not paired with a scanner. Start one from Web exploration.'
			);
			return;
		}

		try {
			const res = await fetch(`${SCANNER_URL}/fetch?url=${encodeURIComponent(address)}`, {
				headers: { Authorization: `Bearer ${token}` }
			});
			if (set !== setId) return;
			if (res.ok) {
				const cut = res.headers.get('X-Trawl-Truncated') === '1';
				const bytes = new Uint8Array(await res.arrayBuffer());
				if (set === setId) await openBytes(bytes, cut ? `${name} · first 32 MB` : name);
			} else {
				const reason = await res.text();
				if (set === setId) {
					showFailure(name, `The scanner could not fetch this image: ${reason}`);
				}
			}
		} catch {
			if (set === setId) {
				showFailure(name, 'Could not reach the scanner. Check it is still running and try again.');
			}
		}
	}

	function startTour() {
		setTourChoice('tour');
		showTourPrompt = false;
		tourPending = true;
		const demo = buildPixelDemo();
		leave();
		void openBytes(demo.bytes, demo.name);
	}

	function skipTour() {
		setTourChoice('skip');
		showTourPrompt = false;
	}

	function finishTour() {
		tourActive = false;
		showDownloadPrompt = true;
	}

	/** Load a sample straight into the tools, so a newcomer can watch them run
	 *  without downloading a file and dropping it back in. A paste sample goes to
	 *  Mantis as text, exactly as if its one line had been pasted in. */
	function runSample(file: SampleFile, open: SampleOpen = 'drop') {
		showDownloadPrompt = false;
		if (open === 'paste') acceptText(new TextDecoder().decode(file.bytes).trim());
		else {
			leave();
			void openBytes(file.bytes, file.name);
		}
	}

	$effect(() => {
		if (view.phase === 'done' && tourPending) {
			tourPending = false;
			tourActive = true;
		}
	});

	const tourSteps: TourStep[] = [
		{
			target: '[data-tour="identity"]',
			title: 'One file, every tool at once',
			body: 'This sample image has a flag hidden in its low bits. Every tool in the rack had already run on it when this page appeared.'
		},
		{
			target: '[data-tour="recovered"]',
			title: 'Finds collect at the top',
			body: 'A flag shows up here as soon as any tool finds one. This one came out of the red channel.'
		},
		{
			target: '[data-tour="rack"]',
			title: 'Every tool that ran',
			body: "Tools that found something are marked. Tools that don't apply to this file say why. Click any of them to see its output.",
			onenter: () => (activeTool = 'lsb')
		},
		{
			target: '[data-tour="pane"]',
			title: 'LSB sweep',
			body: 'This tries every channel, bit position and bit order at once. Press Extract everything on a result to read all of it as text.',
			onenter: () => (activeTool = 'lsb')
		},
		{
			target: '[data-tour="pane"]',
			title: 'Chi-square attack',
			body: 'This one estimates how much of the image carries a payload without reading it. A flat trace means nothing shows at this scale, and a short message can still be hiding.',
			onenter: () => (activeTool = 'chi')
		},
		{
			target: '[data-tour="pane"]',
			title: 'Bit-plane wall',
			body: 'Every bit plane of every channel, drawn as its own picture. A hidden payload usually looks like noise where the image should have structure, or structure where it should have noise.',
			onenter: () => (activeTool = 'planes')
		},
		{
			target: '[data-tour="theme-github"]',
			title: 'Theme and source',
			body: 'Switch between light and dark here, or open the repository on GitHub.'
		},
		{
			target: '[data-tour="new-file"]',
			title: 'New file',
			body: 'This clears the current file and goes back to the start screen, where you can drop a file, paste a string or scan a live site. When you finish the tour, the sample library opens so you can try more files.'
		}
	];

	onMount(() => {
		flagTags = readFlagTags();
		// Started now so the worker and the wasm are already loaded if the network
		// goes away, which is what keeps an open tab working offline.
		supervisor.start();

		const code = new URLSearchParams(window.location.search).get('analyse');
		if (code) void analyseFromScanner(code);
		else if (getTourChoice() === null) showTourPrompt = true;
	});

	function updateFlagTags(tags: string[]) {
		flagTags = writeFlagTags(tags);
	}

	let toolOutput = $state<HTMLElement>();

	/** On a phone the output sits below the whole rack, and without this, picking a
	 *  tool would look like it did nothing. */
	async function selectTool(id: string) {
		picked = true;
		activeTool = id;
		if (!window.matchMedia('(max-width: 860px)').matches) return;
		await tick();
		toolOutput?.scrollIntoView({ block: 'start' });
		toolOutput?.focus({ preventScroll: true });
	}

	function requestPlane(channel: number, bit: number) {
		openPlane = { channel, bit, pixels: null };
		void ask({ kind: 'plane', channel, bit });
	}

	function repairSize() {
		if (view.phase !== 'done' || view.result.status !== 'ok') return;
		const { structure, hiddenRows } = view.result;
		const repair = structure?.ihdrRepair;
		const height = repair?.recoveredHeight ?? hiddenRows?.held;
		if (!height) return;

		const name = `${view.result.name} · repaired`;
		view = { phase: 'working', name, alone: true };
		void ask({
			kind: 'patchIhdr',
			name,
			width: repair?.recoveredWidth ?? dimensions.width,
			height
		});
	}

	function requestExtract(channels: string, bit: number, msbFirst: boolean, columnMajor: boolean) {
		extracted = { waiting: true };
		void ask({ kind: 'extract', channels, bit, msbFirst, columnMajor });
	}

	function requestExtractPalette(msbFirst: boolean) {
		extracted = { waiting: true };
		void ask({ kind: 'extractPalette', msbFirst });
	}

	function requestExtractJpeg(includeDc: boolean, msbFirst: boolean) {
		extracted = { waiting: true };
		void ask({ kind: 'extractJpeg', includeDc, msbFirst });
	}

	function requestExtractAudio(
		label: string,
		channelIndex: number | null,
		bit: number,
		msbFirst: boolean
	) {
		extracted = { waiting: true };
		void ask({ kind: 'extractAudio', label, channelIndex, bit, msbFirst });
	}

	function reset() {
		leave();
		view = { phase: 'idle' };
	}

	/** Hands the current analysis off as Markdown, to the clipboard or as a file. */
	async function exportWriteup(action: 'copy' | 'download'): Promise<void> {
		const read = members.flatMap(({ name, result, from }) => {
			if (result?.status !== 'ok') return [];
			const { credible, swept } = finds(result);
			return [{ name, from, markdown: writeupMarkdown(result, credible, swept) }];
		});
		if (read.length === 0) return;
		const unread = members.flatMap(({ name, result }) => {
			if (result?.status === 'ok') return [];
			return [{ name, why: result?.status === 'error' ? result.detail : 'Not read yet.' }];
		});
		const markdown = members.length > 1 ? setMarkdown(read, unread, setNotes) : read[0].markdown;

		if (action === 'copy') {
			await navigator.clipboard.writeText(markdown);
			return;
		}

		const url = URL.createObjectURL(new Blob([markdown], { type: 'text/markdown' }));
		const link = document.createElement('a');
		const base =
			members.length > 1
				? `${members.length}-files`
				: read[0].name.replace(/\.[a-z0-9]+$/i, '') || 'analysis';
		link.href = url;
		link.download = `${base}-trawl.md`;
		link.click();
		requestAnimationFrame(() => URL.revokeObjectURL(url));
	}

	function pick(event: Event) {
		const input = event.currentTarget as HTMLInputElement;
		const { files, notes } = named(input.files ?? []);
		if (files.length > 0) void accept(files, notes);
		input.value = '';
	}

	/** The start screen takes its own drops and pastes. Everywhere else lands here,
	 *  and without this a dropped file would navigate the tab away from the app. */
	function droppedFile(event: DragEvent) {
		event.preventDefault();
		if (view.phase === 'idle') return;
		if (event.dataTransfer?.types.includes('Files')) void acceptDrop(filesIn(event.dataTransfer));
	}

	function pastedFile(event: ClipboardEvent) {
		if (view.phase === 'idle') return;
		const target = event.target as HTMLElement | null;
		if (target?.tagName === 'INPUT' || target?.tagName === 'TEXTAREA') return;
		if (event.clipboardData?.files.length) void acceptDrop(filesIn(event.clipboardData));
	}

	type Finds = ReturnType<typeof flagsFound> & { tags: string[]; paths: SolvePath[] };
	/** Kept with each result, since a set asks for every file's again whenever one of them changes. */
	const gathered = new WeakMap<Finished, Finds>();

	function finds(result: Finished): Finds {
		const kept = gathered.get(result);
		if (kept?.tags === flagTags) return kept;
		const paths = buildSolvePaths({ fileName: result.name, ...result });
		const made = { ...flagsFound(result, flagTags), tags: flagTags, paths };
		gathered.set(result, made);
		return made;
	}

	function flagCount({ result }: Member): number {
		if (result?.status !== 'ok') return 0;
		const { credible, swept } = finds(result);
		return credible.length + swept.length;
	}

	const rows = $derived(
		members.map((entry): Row => {
			const { name, size, result, reading, from } = entry;
			const read = result?.status === 'ok';
			const kind = read ? `${result.survey.format ?? 'unidentified'} · ` : '';
			return {
				name,
				state: reading
					? result
						? 'retrying'
						: 'reading'
					: !result
						? 'waiting'
						: read
							? 'read'
							: 'failed',
				detail: [
					result?.status === 'error' ? result.detail : `${kind}${size.toLocaleString()} B`,
					...(from ? [from] : [])
				].join(' · '),
				flags: flagCount(entry)
			};
		})
	);

	/** Every file's flags together, each once, naming the first file it was in. */
	const setFlags = $derived(
		members.length < 2
			? []
			: uniqueByText(
					members.flatMap(({ name, result }) => {
						if (result?.status !== 'ok') return [];
						const { credible, swept } = finds(result);
						return [
							...credible.map(({ text, region }) => ({ text, origin: `${region} in ${name}` })),
							...swept.map(({ text, origin }) => ({ text, origin: `${origin} in ${name}` }))
						];
					})
				)
	);
	const setPaths = $derived(
		members.length < 2
			? []
			: uniqueByText(
					members.flatMap(({ name, result }) => {
						if (result?.status !== 'ok') return [];
						return finds(result).paths.map(({ text, steps }) => ({
							text,
							steps: steps[0] === name ? steps : [name, ...steps]
						}));
					})
				)
	);

	const finished = $derived(
		view.phase === 'done' && view.result.status === 'ok' ? view.result : null
	);

	const survey = $derived(finished?.survey ?? null);
	const structure = $derived(finished?.structure ?? null);
	const sweep = $derived(finished?.sweep ?? null);
	const wall = $derived(finished?.wall ?? null);
	const chi = $derived(finished?.chi ?? null);
	const rs = $derived(finished?.rs ?? null);
	const pixelError = $derived(finished?.pixelError ?? null);
	const wav = $derived(finished?.wav ?? null);
	const audio = $derived(finished?.audio ?? null);
	const spectrogram = $derived(finished?.spectrogram ?? null);
	const jpegRaw = $derived(finished?.jpeg ?? null);
	const jpeg = $derived(jpegRaw && !isJpegError(jpegRaw) ? jpegRaw : null);
	const jpegError = $derived(jpegRaw && isJpegError(jpegRaw) ? jpegRaw.error : null);
	const paletteStego = $derived(finished?.paletteStego ?? null);
	const zip = $derived(finished?.zip ?? null);
	const pdf = $derived(finished?.pdf ?? null);
	const binary = $derived(finished?.binary ?? null);
	const hive = $derived(finished?.hive ?? null);
	const sqlite = $derived(finished?.sqlite ?? null);
	const pcap = $derived(finished?.pcap ?? null);
	const nested = $derived(finished?.nested ?? null);
	const gif = $derived(finished?.gif ?? null);
	const aes = $derived(finished?.aes ?? []);

	const audioError = $derived(finished?.audioError ?? null);

	/** The decoder knows the size for every format; the PNG header only for one. */
	const dimensions = $derived.by(() => {
		if (wall) return { width: wall.width, height: wall.height };
		if (!structure || isHeaderError(structure.header)) return { width: 0, height: 0 };
		return { width: structure.header.width, height: structure.header.height };
	});

	const built = $derived(
		survey
			? tools({
					survey,
					structure,
					hiddenRows: finished?.hiddenRows,
					wav,
					jpeg: jpegRaw,
					paletteStego,
					sweep,
					wall,
					chi,
					rs,
					audio,
					spectrogram,
					zip,
					pdf,
					binary,
					hive,
					sqlite,
					pcap,
					aes,
					nested,
					gif,
					pixelError,
					audioError
				})
			: []
	);
	const current = $derived(built.find((t) => t.id === activeTool) ?? null);

	const allFlags = $derived(survey ? flagsOf(survey, structure) : []);
	const credibleFlags = $derived(finished ? finds(finished).credible : []);
	/** Shaped like a flag, but with a tag that isn't in the person's formats. */
	const otherShapes = $derived(
		uniqueByText(allFlags.filter((f) => f.credible && !matchesFlagTag(f.text, flagTags)))
	);
	const suppressedFlags = $derived(allFlags.filter((f) => !f.credible));
	/** Flags to draw before stopping. A file can hold ten thousand, each of them a row
	 *  in the page, and the writeup still lists every one. */
	const FLAGS_SHOWN = 200;
	/** How many of those get their surrounding bytes, which are dozens of elements each. */
	const CONTEXTS_SHOWN = 20;
	/** Text chunks to draw, each of which can hold pages of text. */
	const TEXT_CHUNKS_SHOWN = 100;

	const sweepFlags = $derived(finished ? finds(finished).swept : []);

	/** For each recovered flag, the route it was reached by, shown in the Cod-end. */
	const solvePaths = $derived(finished ? finds(finished).paths : []);

	/** Both sweeps feed one view, so a find looks the same wherever it came from. */
	const pixelRows = $derived(
		sweep?.candidates.map((c) => ({
			title: c.channels,
			chips: [
				`bit ${c.bit}`,
				`${c.msbFirst ? 'msb' : 'lsb'} first`,
				...(c.columnMajor ? ['by column'] : [])
			],
			reason: c.reason,
			preview: c.preview,
			readable: c.readable,
			flags: c.flags,
			onextract: () => requestExtract(c.channels, c.bit, c.msbFirst, c.columnMajor ?? false)
		})) ?? null
	);

	const jpegRows = $derived(
		jpeg?.candidates.map((c) => ({
			title: c.includeDc ? 'all coefficients' : 'skipping DC',
			chips: [`${c.msbFirst ? 'msb' : 'lsb'} first`],
			reason: c.reason,
			preview: c.preview,
			readable: c.readable,
			flags: c.flags,
			onextract: () => requestExtractJpeg(c.includeDc, c.msbFirst)
		})) ?? null
	);

	const paletteRows = $derived(
		paletteStego?.candidates.map((c) => ({
			title: 'palette indices',
			chips: [`${c.msbFirst ? 'msb' : 'lsb'} first`],
			reason: c.reason,
			preview: c.preview,
			readable: c.readable,
			flags: c.flags,
			onextract: () => requestExtractPalette(c.msbFirst)
		})) ?? null
	);

	const audioRows = $derived(
		audio?.candidates.map((c) => ({
			title: c.channels,
			chips: [`bit ${c.bit}`, `${c.msbFirst ? 'msb' : 'lsb'} first`],
			reason: c.reason,
			preview: c.preview,
			readable: c.readable,
			flags: c.flags,
			onextract: () => requestExtractAudio(c.channels, c.channelIndex, c.bit, c.msbFirst)
		})) ?? null
	);

	const chunk = $derived(structure?.chunks.find((c) => c.offset === selectedChunk) ?? null);

	const chunkBytes = $derived.by(() => {
		if (view.phase !== 'done' || !chunk) return new Uint8Array();
		return view.bytes.subarray(chunk.dataOffset, chunk.dataOffset + chunk.length);
	});

	const trailingBytes = $derived.by(() => {
		if (view.phase !== 'done' || !structure?.trailing) return new Uint8Array();
		const { offset, length } = structure.trailing;
		return view.bytes.subarray(offset, offset + length);
	});

	/** Byte window around a hit, snapped to a 16-byte row so the hex lines up. */
	function contextAround(offset: number, length: number) {
		if (view.phase !== 'done') return { start: 0, bytes: new Uint8Array() };
		const start = Math.max(0, (offset - 32) & ~0xf);
		const end = Math.min(view.bytes.length, offset + length + 48);
		return { start, bytes: view.bytes.subarray(start, end) };
	}

	/** Names the chunk a candidate sits inside, so a hit points somewhere. */
	const flagSources = $derived.by(() => {
		const sources: Record<number, string> = {};
		for (const found of allFlags) sources[found.offset] = found.region;
		return sources;
	});

	const summary = $derived.by(() => {
		if (!structure || isHeaderError(structure.header)) return null;
		const { width, height, bitDepth, colorType } = structure.header;
		return `${width} × ${height} · ${bitDepth}-bit ${COLOR_TYPES[colorType] ?? `type ${colorType}`}`;
	});

	const hits = $derived(built.filter((t) => t.status === 'hit').length);

	const RACK_BARS = [72, 58, 80, 64, 50, 76, 60];
	const PANE_BARS = [90, 72, 96, 65, 84, 58, 92, 70, 78, 62];
</script>

<svelte:window
	onpaste={pastedFile}
	ondragover={(event) => event.preventDefault()}
	ondrop={droppedFile}
/>

<svelte:head>
	<title>Trawl</title>
	<meta
		name="description"
		content="Local CTF toolkit for steganography, cryptography and forensics."
	/>
	<link rel="canonical" href="https://trawlctf.vercel.app/" />
	<meta property="og:type" content="website" />
	<meta property="og:title" content="Trawl" />
	<meta
		property="og:description"
		content="Local CTF toolkit for steganography, cryptography and forensics. Nothing leaves your machine."
	/>
	<meta property="og:url" content="https://trawlctf.vercel.app/" />
	<meta property="og:image" content="https://trawlctf.vercel.app/og.png" />
	<meta property="og:image:width" content="1200" />
	<meta property="og:image:height" content="630" />
	<meta
		property="og:image:alt"
		content="Trawl showing a flag it found hidden in the pixels of a PNG."
	/>
	<meta name="twitter:card" content="summary_large_image" />
	<meta name="twitter:image" content="https://trawlctf.vercel.app/og.png" />
</svelte:head>

{#if view.phase === 'idle'}
	<DropSurface
		onfiles={acceptDrop}
		ontext={acceptText}
		onweb={() => (view = { phase: 'web' })}
		ontour={startTour}
		ondemos={() => (showDownloadPrompt = true)}
	/>
{:else if view.phase === 'web'}
	<WebRecon onreset={reset} />
{:else if view.phase === 'text'}
	<PeelPanel
		input={view.input}
		peel={view.peel}
		rsa={view.rsa}
		hidden={view.hidden}
		{keyed}
		onkey={requestKey}
		onback={members.length > 1 ? () => chooseFile(wanted) : undefined}
		onreset={reset}
	/>
{:else}
	<div class="shell" role="region" aria-label="Analysis">
		<header>
			<div class="identity" data-tour="identity">
				<button type="button" class="home" onclick={reset} aria-label="Back to Trawl">
					<Logo size={22} />
				</button>
				<span class="name"
					>{view.phase === 'working' ? view.name : view.result.name || 'Trawl'}</span
				>
				{#if view.phase === 'done'}
					<span class="meta mono">{view.result.size.toLocaleString()} B</span>
					{#if summary}
						<span class="meta mono">{summary}</span>
					{:else if survey?.format}
						<span class="meta mono">
							{survey.format}{dimensions.width
								? ` · ${dimensions.width} × ${dimensions.height}`
								: ''}
						</span>
					{/if}
				{/if}
			</div>

			<div class="right">
				{#if survey}
					<span class="tally mono" class:live={hits > 0}>
						{hits} of {built.length} tools hit
					</span>
				{/if}
				<button type="button" class="reset" onclick={reset} data-tour="new-file">New file</button>
				<HeaderControls
					dataTour="theme-github"
					onDemos={() => (showDownloadPrompt = true)}
					onExport={members.some(({ result }) => result?.status === 'ok')
						? exportWriteup
						: undefined}
					{flagTags}
					onFlagTags={updateFlagTags}
				/>
			</div>
		</header>

		{#if members.length > 1 && setFlags.length > 0}
			<Recovered
				candidates={[]}
				sources={{}}
				fromPixels={setFlags}
				paths={setPaths}
				onpeel={acceptText}
			/>
		{/if}

		{#if view.phase === 'done' && view.result.status !== 'ok' && members.length < 2}
			{@render failure(view.result.detail)}
		{:else}
			{#if finished?.crashed.length}
				<p class="crashed" role="status">
					Trawl's {finished.crashed.join(', ')}
					{finished.crashed.length === 1 ? 'reader' : 'readers'} crashed on this file, so those results
					are missing. That is a bug in Trawl.
				</p>
			{/if}

			{#if finished?.notes?.length}
				<ul class="limits" role="status" aria-label="What Trawl stopped short of on this file">
					{#each finished.notes as note (note)}
						<li>{note}</li>
					{/each}
				</ul>
			{/if}

			{#if members.length < 2 && (credibleFlags.length > 0 || sweepFlags.length > 0)}
				<div data-tour="recovered">
					<Recovered
						candidates={credibleFlags}
						sources={flagSources}
						fromPixels={sweepFlags}
						paths={solvePaths}
						onpeel={acceptText}
					/>
				</div>
			{/if}

			<div class="body">
				<aside class="rack-pane" data-tour={survey ? 'rack' : undefined}>
					{#if members.length > 1 || setNotes.length > 0}
						<FileList {rows} {comparing} notes={setNotes} current={shown} onselect={chooseFile} />
					{/if}
					{#if survey}
						<ToolRack {built} planned={PLANNED} active={activeTool} onselect={selectTool} />
					{:else if view.phase === 'working'}
						<div class="skeleton" aria-hidden="true">
							{#each RACK_BARS as width, i (i)}<span style="width: {width}%"></span>{/each}
						</div>
						<p class="working label">
							{view.name === 'pasted text'
								? 'Reading the text'
								: view.name === 'your files'
									? 'Reading the files'
									: 'Reading the file'}
						</p>
					{/if}
				</aside>

				{#if view.phase === 'working'}
					<main class="pane">
						<div class="skeleton" aria-hidden="true">
							{#each PANE_BARS as width, i (i)}<span style="width: {width}%"></span>{/each}
						</div>
					</main>
				{:else if view.result.status !== 'ok'}
					<main class="pane">{@render failure(view.result.detail)}</main>
				{:else if survey}
					<main
						class="pane"
						aria-label="Tool output"
						data-tour="pane"
						tabindex="-1"
						bind:this={toolOutput}
					>
						{#if current}
							<div class="pane-head">
								<h2>{current.name}</h2>
								<p>{current.measures}</p>
							</div>
						{/if}

						{#if current?.status === 'pending' && current.scope === 'png' && !structure}
							<p class="clear">
								This tool reads the PNG container, and this file is
								{described(survey.format, 'not a PNG')}. The byte-level tools ran normally.
							</p>
						{:else if current?.status === 'pending' && current.scope === 'pixels'}
							<p class="clear">
								{#if pixelError}
									This tool needs pixels, and this file's could not be decoded: {pixelError}
								{:else}
									This tool needs pixels, and Trawl can't decode {described(
										survey.format,
										'this format'
									)} yet. It decodes PNG, BMP and GIF.
								{/if}
							</p>
						{:else if activeTool === 'riff' && !wav}
							<p class="clear">
								This tool reads the chunks of a WAV, and this file is
								{described(survey.format, 'not audio')}. The other tools ran normally.
							</p>
						{:else if activeTool === 'audio-lsb' && audio?.combinations === 0}
							<p class="clear">
								This tool reads WAV, and 16-bit FLAC from 8 to 96 kHz. MP3 and most Ogg files don't
								keep the exact samples, so a message in the low bits would not survive in one. The
								spectrogram and tones ran normally.
							</p>
						{:else if current?.status === 'pending' && current.scope === 'audio' && !wav && !audioError}
							<p class="clear">
								This tool reads WAV, FLAC, MP3 and Ogg sound, and this file is
								{described(survey.format, 'not audio')}. The byte-level tools ran normally.
							</p>
						{:else if current?.status === 'pending' && current.scope === 'jpeg'}
							<p class="clear">
								This tool reads the numbers a JPEG stores after compression, and
								{jpegError
									? `this file could not be read: ${jpegError}`
									: `this file is ${described(survey.format, 'not a JPEG')}`}. The byte-level tools
								ran normally.
							</p>
						{:else if activeTool === 'jsteg'}
							<SweepView
								rows={jpegRows}
								combinations={jpeg?.combinations ?? 0}
								over="{(jpeg?.blocks ?? 0).toLocaleString()} blocks"
								blocked="The coefficients could not be read, so no sweep ran."
								error={jpegError}
								{extracted}
								onpeel={acceptText}
							/>
						{:else if activeTool === 'jpeg-chi' && jpeg}
							<ChiTrace
								chi={jpeg.chi}
								error={jpegError}
								blocked="The coefficients could not be read, so the test did not run."
							/>
							<CoefficientView {jpeg} />
						{:else if activeTool === 'spectrogram'}
							<SpectrogramView {spectrogram} toneFindings={audio?.tones ?? []} error={audioError} />
						{:else if activeTool === 'audio-lsb'}
							<SweepView
								rows={audioRows}
								combinations={audio?.combinations ?? 0}
								over="{(audio?.samples ?? 0).toLocaleString()} samples"
								blocked="The samples could not be read, so no sweep ran."
								error={audioError}
								{extracted}
								onpeel={acceptText}
							/>
						{:else if activeTool === 'riff'}
							<RiffView {wav} />
						{:else if activeTool === 'archive'}
							{#if zip}
								<ZipView archive={zip} {nested} onanalyse={openBytes} onpeel={acceptText} />
							{:else}
								<p class="clear">This file is not a ZIP archive, so there is nothing to read.</p>
							{/if}
						{:else if activeTool === 'pdf'}
							{#if pdf}
								<PdfView doc={pdf} onpeel={acceptText} />
							{:else}
								<p class="clear">This file is not a PDF document, so there is nothing to read.</p>
							{/if}
						{:else if activeTool === 'sqlite'}
							{#if sqlite}
								<SqliteView db={sqlite} />
							{:else}
								<p class="clear">
									This file is not a SQLite database, so there is nothing to read.
								</p>
							{/if}
						{:else if activeTool === 'pcap'}
							{#if pcap}
								<PcapView cap={pcap} />
							{:else}
								<p class="clear">This file is not a packet capture, so there is nothing to read.</p>
							{/if}
						{:else if activeTool === 'hive'}
							{#if hive}
								<HiveView {hive} />
							{:else}
								<p class="clear">This file is not a registry hive, so there is nothing to read.</p>
							{/if}
						{:else if activeTool === 'binary'}
							{#if binary}
								<BinaryView {binary} />
							{:else}
								<p class="clear">
									This file is not an ELF or PE binary, so there is nothing to read.
								</p>
							{/if}
						{:else if activeTool === 'gif'}
							<GifFramesView {gif} {nested} />
						{:else if activeTool === 'aes'}
							{#if aes.length === 0}
								<p class="clear">
									Nothing here forms a key, an IV and a payload that decrypt to readable text. AES
									needs all three, and a wrong key produces noise. Apart from Windows Group Policy
									passwords, whose key Microsoft published, a file without its own key shows nothing
									here. When a file does carry one, the key and IV are usually hex in the metadata,
									with the payload in base64 nearby.
								</p>
							{:else}
								<ul class="findings">
									{#each aes as solved, i (solved.keyHex + solved.ivHex + i)}
										<li>
											{#each new Set(solved.flags) as flag (flag)}
												<span class="mono big flagged">{flag}</span>
											{/each}
											<div class="aes-meta">
												<span class="keyword">AES-{solved.bits} · CBC</span>
												<span
													><span class="label">key</span>
													<span class="mono muted">{solved.keyHex}</span></span
												>
												<span
													><span class="label">iv</span>
													<span class="mono muted">{solved.ivHex}</span></span
												>
											</div>
											<pre class="aes-plain mono">{solved.text}</pre>
										</li>
									{/each}
								</ul>
								<p class="scale-note">
									A wrong key makes AES output random bytes, so Trawl only shows a decryption that
									reads as text. That lets this tool run on every file without reporting noise. A
									key that starts 4e9906e8 is the one Microsoft published for Group Policy
									passwords.
								</p>
							{/if}
						{:else if activeTool === 'magic'}
							<MagicList
								hits={survey.magic}
								size={survey.size}
								bytes={view.bytes}
								{nested}
								omitted={survey.magicOmitted}
								shifted={survey.shifted}
								onanalyse={openBytes}
							/>
						{:else if activeTool === 'exif'}
							<ExifView entries={survey.exif} />
						{:else if activeTool === 'jpeg'}
							<JpegView
								segments={survey.jpegSegments}
								comments={survey.jpegComments}
								trailing={survey.jpegTrailing}
							/>
						{:else if activeTool === 'entropy'}
							<EntropyTrace
								values={survey.entropy.values}
								window={survey.entropy.window}
								size={survey.size}
								marker={structure?.trailing?.offset ?? null}
							/>
						{:else if activeTool === 'chi'}
							<ChiTrace
								{chi}
								error={pixelError}
								disputed={!!chi?.detected && !chiStands(chi, rs)}
							/>
						{:else if activeTool === 'rs'}
							<RsView {rs} {chi} error={pixelError} />
						{:else if activeTool === 'planes'}
							{#if finished?.hiddenRows}
								{@const { declared, held } = finished.hiddenRows}
								<div class="repair-callout above">
									<div>
										<span class="label">Hidden rows</span>
										<h3>{declared.toLocaleString()} → {held.toLocaleString()}px high</h3>
										<p>
											The header declares {declared.toLocaleString()} rows, but the file holds
											{held.toLocaleString()}. An image viewer leaves the rest out. Put the height
											right and run every tool again.
										</p>
									</div>
									<button type="button" onclick={repairSize}>Repair and re-analyse</button>
								</div>
							{/if}
							<PlaneWall
								{wall}
								error={pixelError}
								width={dimensions.width}
								height={dimensions.height}
								open={openPlane}
								onopen={requestPlane}
								onclose={() => (openPlane = null)}
							/>
						{:else if activeTool === 'lsb'}
							<SweepView
								rows={pixelRows}
								combinations={sweep?.combinations ?? 0}
								over="{(sweep?.pixels ?? 0).toLocaleString()} pixels"
								blocked="Pixels could not be decoded, so no sweep ran."
								error={pixelError}
								{extracted}
								onpeel={acceptText}
							/>
							{#if sweep?.candidates.length && chi && !chi.detected}
								<p class="scale-note">
									Chi-square and RS stayed quiet on this file, which is what you would expect. They
									estimate what fraction of the image carries a payload, and a short message takes
									up very little of it. Below roughly 5% of the low bits they have nothing to
									measure, so the sweep finds small payloads and those two size large ones.
								</p>
							{/if}
						{:else if activeTool === 'crc' && structure}
							{@const mismatched = structure.chunks.filter((c) => !c.crcOk)}
							{#if mismatched.length > 0}
								<ul class="findings mismatches">
									{#each mismatched as bad (bad.offset)}
										<li>
											<span class="mono flagged">{bad.kind}</span>
											<span class="mono muted">
												at 0x{bad.offset.toString(16)} does not match its stored checksum
											</span>
										</li>
									{/each}
								</ul>
							{/if}
							{#if structure.ihdrRepair}
								{@const repair = structure.ihdrRepair}
								<div class="repair-callout">
									<div>
										<span class="label">Recoverable IHDR edit</span>
										<h3>
											{repair.field === 'width'
												? `${repair.declaredWidth} → ${repair.recoveredWidth}px wide`
												: `${repair.declaredHeight} → ${repair.recoveredHeight}px high`}
										</h3>
										<p>
											The stored IHDR checksum matches those dimensions exactly. Apply them and run
											every tool again.
										</p>
									</div>
									<button type="button" onclick={repairSize}>Repair and re-analyse</button>
								</div>
							{:else if mismatched.length === 0}
								<p class="clear">Every PNG chunk matches its stored checksum.</p>
							{/if}
						{:else if activeTool === 'flags'}
							{#if credibleFlags.length === 0 && otherShapes.length === 0}
								<p class="clear">
									No <code>tag&lbrace;payload&rbrace;</code> shape outside the compressed streams. This
									tool reads the file as it sits on disk, so it can't see a payload written into pixel
									low bits. The LSB sweep reads those.
								</p>
							{:else}
								<ul class="findings">
									{#each credibleFlags.slice(0, FLAGS_SHOWN) as found, i (found.text)}
										{@const window = contextAround(found.offset, found.text.length)}
										<li>
											<span class="mono big flagged">{found.text}</span>
											<span class="mono muted">
												0x{found.offset.toString(16)}
												{#if flagSources[found.offset]}· {flagSources[found.offset]}{/if}
											</span>
											{#if i < CONTEXTS_SHOWN}
												<div class="context">
													<span class="label">Surrounding bytes</span>
													<HexView bytes={window.bytes} baseOffset={window.start} limit={256} />
												</div>
											{/if}
										</li>
									{/each}
								</ul>
							{/if}

							{#if credibleFlags.length > FLAGS_SHOWN}
								<p class="scale-note">
									Showing the first {FLAGS_SHOWN} of {credibleFlags.length.toLocaleString()}. The
									writeup lists them all.
								</p>
							{/if}

							{#if otherShapes.length > 0}
								<details class="suppressed" open={credibleFlags.length === 0}>
									<summary class="label">{otherShapes.length} in other formats</summary>
									<p class="clear">
										These look like flags, but their tags don't end in any of your flag formats, so
										they stay out of the Cod-end. Add the tag under Flag formats if one is yours.
									</p>
									<ul class="quiet mono">
										{#each otherShapes.slice(0, FLAGS_SHOWN) as found (found.text)}
											<li>
												<span>{found.text}</span>
												<span class="muted">0x{found.offset.toString(16)} · {found.region}</span>
											</li>
										{/each}
									</ul>
								</details>
							{/if}

							{#if suppressedFlags.length > 0}
								<details class="suppressed">
									<summary class="label">
										{suppressedFlags.length} suppressed
									</summary>
									<p class="clear">
										These match the flag shape but sit inside a deflate stream, where compressed
										bytes are close to random and the shape turns up by chance, so Trawl doesn't
										count them as finds.
									</p>
									<ul class="quiet mono">
										{#each suppressedFlags.slice(0, FLAGS_SHOWN) as found, i (i)}
											<li>
												<span>{found.text}</span>
												<span class="muted">0x{found.offset.toString(16)} · {found.region}</span>
											</li>
										{/each}
									</ul>
								</details>
							{/if}

							<FollowedList roots={nested?.roots ?? []} />
						{:else if activeTool === 'trailing' && structure}
							{#if structure.trailing}
								<p class="lead">
									{structure.trailing.length.toLocaleString()} bytes sit past IEND, starting at
									<span class="mono">0x{structure.trailing.offset.toString(16)}</span>. A PNG ends
									at IEND, so these bytes didn't get there by accident.
								</p>
								<HexView bytes={trailingBytes} baseOffset={structure.trailing.offset} />
							{:else}
								<p class="clear">
									{structure.chunks.some((c) => c.kind === 'IEND')
										? 'The file ends at IEND. Nothing is appended.'
										: 'The file has no IEND chunk, so it is cut short or a chunk length is wrong.'}
								</p>
							{/if}
						{:else if activeTool === 'text' && structure}
							{#if structure.text.length === 0}
								<p class="clear">No tEXt, zTXt or iTXt chunks.</p>
							{:else}
								<ul class="findings">
									{#each structure.text.slice(0, TEXT_CHUNKS_SHOWN) as text, i (i)}
										<li>
											<span class="keyword mono">{text.kind} · {text.keyword || 'no keyword'}</span>
											{#if text.compressed}
												<span class="muted">
													Compressed, and not read{text.error ? `: ${text.error}` : '.'}
												</span>
											{:else}
												<span class="mono big">{text.text}</span>
												{#if text.error}
													<span class="muted">Read as far as it goes: {text.error}</span>
												{/if}
											{/if}
										</li>
									{/each}
								</ul>
								{#if (structure.textCount ?? structure.text.length) > TEXT_CHUNKS_SHOWN}
									<p class="scale-note">
										Showing the first {TEXT_CHUNKS_SHOWN} of {(
											structure.textCount ?? structure.text.length
										).toLocaleString()} text chunks.
									</p>
								{/if}
							{/if}
						{:else if activeTool === 'palette' && structure}
							<PaletteView palette={structure.palette} stego={paletteStego} />
							{#if paletteStego && paletteStego.groups.length > 0}
								<div class="palette-read">
									<SweepView
										rows={paletteRows}
										combinations={paletteStego.combinations}
										over="{paletteStego.capacityBits.toLocaleString()} carried bits"
										blocked="The pixel data could not be read, so the indices were not swept."
										error={pixelError}
										{extracted}
										onpeel={acceptText}
									/>
								</div>
							{/if}
						{:else if activeTool === 'strings'}
							<StringsView
								total={survey.strings.total}
								sample={survey.strings.sample}
								onpeel={acceptText}
							/>
						{:else if activeTool === 'pixels'}
							<p class="lead">
								Trawl decodes pixels itself because reading them back from a browser canvas
								premultiplies alpha and destroys bit 0.{summary ? ` This file is ${summary}.` : ''}
							</p>
							<p class="clear">
								{sweep
									? 'The LSB sweep, the bit-plane wall, chi-square and RS analysis all read these pixels.'
									: `Decoding failed on this file, so no pixel tool can run. ${pixelError ?? ''}`}
							</p>
						{:else if structure}
							<ChunkList
								chunks={structure.chunks}
								total={structure.chunkCount}
								selected={selectedChunk}
								onselect={(offset) => {
									picked = true;
									selectedChunk = offset;
								}}
							/>
							{#if chunk}
								<div class="hex-head">
									<span class="mono">{chunk.kind}</span>
									<span class="mono muted">
										0x{chunk.offset.toString(16)} · {chunk.length.toLocaleString()} bytes
									</span>
								</div>
								<HexView bytes={chunkBytes} baseOffset={chunk.dataOffset} />
							{/if}
						{/if}
					</main>
				{/if}
			</div>
		{/if}
	</div>
{/if}

{#if showTourPrompt}
	<TourPrompt ontour={startTour} onskip={skipTour} />
{/if}

{#if tourActive}
	<TourOverlay steps={tourSteps} onfinish={finishTour} />
{/if}

{#if showDownloadPrompt}
	<DownloadPrompt onclose={() => (showDownloadPrompt = false)} onrun={runSample} />
{/if}

{#snippet failure(detail: string)}
	<div class="notice">
		<h2>Analysis failed</h2>
		<p>{detail}</p>
		<label class="pick">
			<input type="file" multiple onchange={pick} />
			<span>Select other files</span>
		</label>
		<p class="hint">Dropping or pasting works too.</p>
	</div>
{/snippet}

<style>
	.shell {
		height: 100dvh;
		display: flex;
		flex-direction: column;
	}

	header {
		position: sticky;
		top: 0;
		z-index: 2;
		display: flex;
		flex-wrap: wrap;
		gap: var(--s2) var(--s5);
		align-items: baseline;
		justify-content: space-between;
		padding: var(--s3) var(--s5);
		border-bottom: 1px solid var(--rule);
		background: var(--panel-deep);
	}

	.identity {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--s2) var(--s4);
		min-width: 0;
	}

	.identity :global(.logo) {
		color: var(--muted);
	}

	.home {
		display: flex;
		background: none;
		border: none;
		padding: 0;
		margin: 0;
		cursor: pointer;
		border-radius: var(--radius);
		transition: opacity 120ms var(--ease);
	}

	.home:hover {
		opacity: 0.72;
	}

	.name {
		font-weight: 600;
		font-size: var(--t-mid);
		max-width: min(40ch, 100%);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}

	.meta {
		color: var(--muted);
		font-size: var(--t-data);
	}

	.right {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--s2) var(--s4);
		min-width: 0;
	}

	.tally {
		font-size: var(--t-label);
		text-transform: uppercase;
		letter-spacing: 0.1em;
		color: var(--muted);
	}

	.tally.live {
		color: var(--signal);
	}

	.reset {
		background: none;
		border: 1px solid var(--rule-bright);
		border-radius: var(--radius);
		color: var(--text);
		font: inherit;
		font-size: var(--t-label);
		padding: var(--s1) var(--s3);
		cursor: pointer;
		transition: background-color 120ms var(--ease);
	}

	.reset:hover {
		background: var(--panel-lift);
	}

	.body {
		flex: 1 1 0;
		display: grid;
		grid-template-columns: minmax(280px, 26rem) minmax(0, 1fr);
		min-height: 0;
	}

	.rack-pane {
		border-right: 1px solid var(--rule);
		overflow-y: auto;
		min-height: 0;
	}

	.pane {
		background: var(--panel);
		padding: var(--s4) var(--s5) var(--s6);
		overflow: auto;
		min-height: 0;
	}

	.pane:focus {
		outline: none;
	}

	.pane-head {
		padding-bottom: var(--s3);
		margin-bottom: var(--s4);
		border-bottom: 1px solid var(--rule);
	}

	.pane-head h2 {
		margin: 0;
		font-size: var(--t-title);
		font-weight: 600;
	}

	.pane-head p {
		margin: var(--s1) 0 0;
		color: var(--muted);
	}

	.lead {
		margin: 0 0 var(--s4);
		max-width: 72ch;
		line-height: 1.6;
	}

	.clear {
		margin: 0;
		color: var(--muted);
		max-width: 72ch;
		line-height: 1.6;
	}

	.findings {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		gap: var(--s4);
	}

	.findings li {
		display: grid;
		gap: var(--s1);
		padding-bottom: var(--s3);
		border-bottom: 1px solid var(--rule);
	}

	.big {
		font-size: var(--t-mid);
		overflow-wrap: anywhere;
		user-select: all;
	}

	.palette-read {
		margin-top: var(--s5);
		padding-top: var(--s4);
		border-top: 1px solid var(--rule);
	}

	.aes-meta {
		display: flex;
		flex-wrap: wrap;
		gap: var(--s2) var(--s4);
		align-items: baseline;
	}

	.aes-meta > span {
		min-width: 0;
		overflow-wrap: anywhere;
	}

	.aes-meta .label {
		margin-right: var(--s1);
	}

	.aes-plain {
		margin: var(--s2) 0 0;
		padding: var(--s2) var(--s3);
		background: var(--ground);
		border: 1px solid var(--rule);
		border-radius: var(--radius);
		font-size: var(--t-data);
		line-height: 1.55;
		white-space: pre-wrap;
		overflow-wrap: anywhere;
		color: var(--text);
		user-select: all;
	}

	.mismatches {
		margin-bottom: var(--s4);
	}

	.repair-callout {
		display: grid;
		grid-template-columns: minmax(0, 1fr) auto;
		gap: var(--s5);
		align-items: end;
		padding: var(--s4);
		background: var(--panel-deep);
		border: 1px solid var(--rule);
	}

	.repair-callout.above {
		margin-bottom: var(--s5);
	}

	.repair-callout h3 {
		margin: var(--s1) 0 var(--s2);
		font-size: var(--t-mid);
	}

	.repair-callout p {
		margin: 0;
		max-width: 68ch;
		color: var(--muted);
		font-size: var(--t-label);
		line-height: 1.6;
	}

	.repair-callout button {
		border: 1px solid var(--signal);
		background: var(--signal);
		color: var(--ground);
		padding: var(--s2) var(--s3);
		font: inherit;
		font-weight: 600;
		cursor: pointer;
		transition: transform 160ms cubic-bezier(0.2, 0.8, 0.2, 1);
	}

	.repair-callout button:active {
		transform: translateY(1px);
	}

	.repair-callout button:focus-visible {
		outline: 2px solid var(--signal);
		outline-offset: 3px;
	}

	.scale-note {
		margin: var(--s5) 0 0;
		padding-top: var(--s3);
		border-top: 1px solid var(--rule);
		max-width: 78ch;
		font-size: var(--t-label);
		color: var(--muted);
		line-height: 1.6;
	}

	.suppressed {
		margin-top: var(--s5);
		padding-top: var(--s3);
		border-top: 1px solid var(--rule);
	}

	.suppressed summary {
		cursor: pointer;
		list-style: none;
	}

	.suppressed summary::-webkit-details-marker {
		display: none;
	}

	.suppressed summary::before {
		content: '+ ';
	}

	.suppressed[open] summary::before {
		content: '− ';
	}

	.suppressed .clear {
		margin: var(--s3) 0;
	}

	.quiet {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		gap: var(--s2);
		font-size: var(--t-data);
		color: var(--muted);
	}

	.quiet li {
		display: flex;
		flex-wrap: wrap;
		gap: var(--s3);
	}

	.context {
		margin-top: var(--s3);
		padding: var(--s3);
		background: var(--panel-deep);
		border: 1px solid var(--rule);
		border-radius: var(--radius);
		display: grid;
		gap: var(--s2);
	}

	.keyword {
		font-size: var(--t-label);
		text-transform: uppercase;
		letter-spacing: 0.1em;
		color: var(--muted);
	}

	.muted {
		color: var(--muted);
		font-size: var(--t-data);
	}

	.hex-head {
		display: flex;
		gap: var(--s4);
		align-items: baseline;
		margin: var(--s5) 0 var(--s3);
		padding-bottom: var(--s2);
		border-bottom: 1px solid var(--rule);
	}

	code {
		font-family: var(--mono);
		font-size: 0.92em;
	}

	.skeleton {
		display: grid;
		gap: var(--s2);
		padding: var(--s4);
	}

	.skeleton span {
		height: 14px;
		background: var(--panel-lift);
		border-radius: var(--radius);
		animation: pulse 1.4s var(--ease) infinite;
	}

	.skeleton span:nth-child(2n) {
		animation-delay: 120ms;
	}

	.skeleton span:nth-child(3n) {
		animation-delay: 240ms;
	}

	@keyframes pulse {
		0%,
		100% {
			opacity: 0.4;
		}
		50% {
			opacity: 1;
		}
	}

	.working {
		padding: 0 var(--s4);
		color: var(--muted);
	}

	.crashed {
		margin: 0;
		padding: var(--s2) var(--s5);
		border-bottom: 1px solid var(--rule);
		background: var(--panel-deep);
		color: var(--signal);
		font-size: var(--t-label);
	}

	.limits {
		list-style: none;
		margin: 0;
		padding: var(--s2) var(--s5);
		display: grid;
		gap: var(--s1);
		border-bottom: 1px solid var(--rule);
		background: var(--panel-deep);
		color: var(--text);
		font-size: var(--t-label);
		line-height: 1.5;
		overflow-wrap: anywhere;
	}

	.notice {
		padding: var(--s6) var(--s5);
		max-width: 60ch;
		overflow-y: auto;
	}

	.notice h2 {
		margin: 0;
		font-size: var(--t-title);
		font-weight: 600;
	}

	.notice p {
		margin: var(--s3) 0 0;
		color: var(--muted);
	}

	.pick {
		display: inline-block;
		margin-top: var(--s4);
	}

	.pick input {
		position: absolute;
		width: 1px;
		height: 1px;
		opacity: 0;
	}

	.pick span {
		display: inline-block;
		padding: var(--s2) var(--s4);
		border: 1px solid var(--rule-bright);
		border-radius: var(--radius);
		background: var(--panel-lift);
		cursor: pointer;
	}

	.pick:focus-within span {
		outline: 1px solid var(--text);
		outline-offset: 2px;
	}

	.hint {
		font-size: var(--t-label);
	}

	@media (max-width: 860px) {
		.shell {
			height: auto;
			min-height: 100dvh;
		}

		header {
			position: static;
		}

		.body {
			flex: 1 1 auto;
			grid-template-columns: minmax(0, 1fr);
		}

		.rack-pane {
			overflow: visible;
		}

		.rack-pane {
			border-right: 0;
			border-bottom: 1px solid var(--rule);
		}

		.pane {
			padding: var(--s4);
			overflow: auto visible;
		}

		.repair-callout {
			grid-template-columns: 1fr;
			align-items: start;
		}
	}
</style>
