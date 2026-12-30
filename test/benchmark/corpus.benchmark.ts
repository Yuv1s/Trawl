import { afterAll, describe, it } from 'vitest';
import { commands } from 'vitest/browser';
import { buildSolvePaths } from '$lib/analysis/solve-path';
import { DEFAULT_FLAG_TAGS, flagTagsParameter } from '$lib/flag-config';
import AnalysisWorker from '$lib/worker/analysis.worker?worker';
import { readSet } from '$lib/worker/batch';
import { Combiner, HEAD } from '$lib/worker/combine';
import type { AnalysisRequest, AnalysisResponse } from '$lib/worker/protocol';
import manifest from './manifest.json';

declare module 'vitest/browser' {
	interface BrowserCommands {
		readCorpusFile: (path: string) => Promise<string>;
		printReport: (text: string) => Promise<void>;
	}
}

type Challenge = {
	id: string;
	category: string;
	technique: string;
	source: string;
	/** `samples` reads from the repo's static/samples; otherwise the file is in TRAWL_CORPUS. */
	root?: 'samples';
	files: { path: string; sha256: string }[];
	flag: string;
	selfContained: boolean;
	needs?: string;
};

/** found: in the Cod-end. seen: somewhere in the response, but never called a flag.
 *  failed: a file didn't load, or the worker errored, timed out or lost a reader, so a
 *  miss can't be trusted. */
type Outcome = 'found' | 'seen' | 'missed' | 'failed';
const RANK: Outcome[] = ['missed', 'seen', 'failed', 'found'];

type Result = { outcome: Outcome; detail: string };
type Row = Result & { challenge: Challenge; ms: number; unloaded: boolean };

const ANALYSIS_TIMEOUT_MS = 90_000;

function fromBase64(text: string): Uint8Array<ArrayBuffer> {
	const binary = atob(text);
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
	return bytes;
}

async function sha256(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
	const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
	return Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

async function load(challenge: Challenge, file: Challenge['files'][number]) {
	let bytes: Uint8Array<ArrayBuffer>;
	if (challenge.root === 'samples') {
		const response = await fetch(`/samples/${file.path}`);
		if (!response.ok) throw new Error(`${file.path}: HTTP ${response.status}`);
		bytes = new Uint8Array(await response.arrayBuffer());
	} else {
		bytes = fromBase64(await commands.readCorpusFile(file.path));
	}
	const digest = await sha256(bytes);
	if (digest !== file.sha256)
		throw new Error(`${file.path}: sha256 is ${digest}, not the listed one`);
	return bytes;
}

function ask(request: AnalysisRequest) {
	const worker = new AnalysisWorker();
	let timer: ReturnType<typeof setTimeout> | undefined;
	return new Promise<AnalysisResponse>((resolve, reject) => {
		timer = setTimeout(() => reject(new Error('timed out')), ANALYSIS_TIMEOUT_MS);
		worker.onerror = (event) => reject(new Error(event.message || 'worker error'));
		worker.onmessageerror = () => reject(new Error('worker reply could not be read'));
		worker.onmessage = (event: MessageEvent<AnalysisResponse>) => resolve(event.data);
		worker.postMessage(request);
	}).finally(() => {
		clearTimeout(timer);
		worker.terminate();
	});
}

function mentions(value: unknown, needle: string): boolean {
	if (typeof value === 'string') return value.includes(needle);
	if (value === null || typeof value !== 'object') return false;
	if (ArrayBuffer.isView(value) || value instanceof ArrayBuffer) return false;
	return Object.values(value).some((inner) => mentions(inner, needle));
}

function judge(response: AnalysisResponse, flag: string): Result {
	if (response.status !== 'ok') {
		return { outcome: 'failed', detail: response.status === 'error' ? response.detail : '' };
	}
	const path = buildSolvePaths({ fileName: response.name, ...response }).find((solve) =>
		solve.text.includes(flag)
	);
	if (path) return { outcome: 'found', detail: path.steps.join(' / ') };
	if (response.crashed.length) {
		return { outcome: 'failed', detail: `crashed: ${response.crashed.join(', ')}` };
	}
	const notes = (response.notes ?? []).join(' ');
	return { outcome: mentions(response, flag) ? 'seen' : 'missed', detail: notes };
}

/** Each challenge's own flag prefix joins the defaults, as a person sets their event's format. */
function flagTagsFor(flag: string): string {
	const prefix = flag.includes('{') ? [flag.split('{')[0]] : [];
	return flagTagsParameter([...DEFAULT_FLAG_TAGS, ...prefix]);
}

async function run(challenge: Challenge): Promise<Row> {
	const started = performance.now();
	const row = (result: Result, unloaded = false): Row => ({
		challenge,
		...result,
		unloaded,
		ms: Math.round(performance.now() - started)
	});
	if (!challenge.files.length) return row({ outcome: 'failed', detail: 'no files listed' }, true);
	const files: { name: string; bytes: Uint8Array<ArrayBuffer> }[] = [];
	for (const file of challenge.files) {
		try {
			const name = file.path.split('/').pop() ?? file.path;
			files.push({ name, bytes: await load(challenge, file) });
		} catch (error) {
			return row({ outcome: 'failed', detail: (error as Error).message }, true);
		}
	}
	files.sort((a, b) => (a.name < b.name ? -1 : 1));

	const results: Result[] = [];
	const flagTags = flagTagsFor(challenge.flag);
	const own = [...files];
	// shortcut: only the RSA step joins files here, add pairs, hives and key logs when a challenge needs one
	const combiner = new Combiner({
		pair: async () => null,
		shows: async () => false,
		rsa: async (sources, time) => {
			const sent = await Promise.all(
				sources.map(async ({ name, blob }) => ({ name, bytes: await blob().arrayBuffer() }))
			);
			const answer = await ask({ kind: 'rsa', id: 1, files: sent, flagTags, time }).catch(
				() => null
			);
			return answer?.status === 'rsa' ? answer : null;
		},
		hives: async () => null,
		tls: async () => null,
		stopped: () => false
	});
	const combine = async () => {
		const made = await combiner.pass(
			own.map(({ name, bytes }, at) => ({
				id: `${at}`,
				name,
				place: '',
				size: bytes.length,
				format: null,
				head: bytes.slice(0, HEAD),
				blob: (end?: number) => new Blob([bytes.subarray(0, end)])
			}))
		);
		for (const { name, file } of made)
			files.push({ name, bytes: new Uint8Array(await file.arrayBuffer()) });
		return made.map(({ name }) => name);
	};
	await readSet(
		files.map(({ name }) => name),
		async (at, known) => {
			const { name, bytes } = files[at];
			const response = await ask({
				kind: 'analyse',
				id: 1,
				name,
				bytes: bytes.buffer,
				flagTags,
				known
			}).catch((error: Error) => error);
			if (response instanceof Error) {
				results[at] ??= { outcome: 'failed', detail: response.message };
				return null;
			}
			const read = response.status === 'ok';
			if (read || !results[at]) results[at] = judge(response, challenge.flag);
			return read ? response.shared : null;
		},
		() => results.some(({ outcome }) => outcome === 'found'),
		combine
	);
	const best = results.reduce((a, b) =>
		RANK.indexOf(b.outcome) > RANK.indexOf(a.outcome) ? b : a
	);
	return row(best);
}

function table(rows: Row[]): string {
	const outcomes: Outcome[] = ['found', 'seen', 'missed', 'failed'];
	const categories = [...new Set(rows.map((row) => row.challenge.category))].sort();
	const line = (label: string, subset: Row[]) =>
		[
			label.padEnd(12),
			...outcomes.map((outcome) =>
				String(subset.filter((row) => row.outcome === outcome).length).padStart(7)
			),
			String(subset.length).padStart(7)
		].join('');
	return [
		['category'.padEnd(12), ...[...outcomes, 'total'].map((h) => h.padStart(7))].join(''),
		...categories.map((category) =>
			line(
				category,
				rows.filter((row) => row.challenge.category === category)
			)
		),
		line('all', rows)
	].join('\n');
}

function report(rows: Row[]): string {
	const samples = rows.filter((row) => row.challenge.root === 'samples');
	const corpus = rows.filter((row) => row.challenge.root !== 'samples');
	const contained = corpus.filter((row) => row.challenge.selfContained);
	const outside = corpus.filter((row) => !row.challenge.selfContained);
	const section = (title: string, subset: Row[]) =>
		subset.length ? ['', title, table(subset)] : [];
	const list = (outcome: Outcome) =>
		rows
			.filter((row) => row.outcome === outcome)
			.map(
				({ challenge, detail }) =>
					`  ${challenge.id} [${challenge.category}] ${challenge.technique}` +
					(challenge.selfContained ? '' : ` (needs ${challenge.needs ?? 'more than the files'})`) +
					(detail ? `\n      ${detail}` : '')
			);
	const seconds = (rows.reduce((sum, row) => sum + row.ms, 0) / 1000).toFixed(1);
	return [
		`Trawl benchmark: ${rows.length} of ${manifest.length} challenges in ${seconds} s`,
		'Flag tags: the defaults, plus each challenge’s own prefix.',
		...section('Corpus, solvable from the files alone', contained),
		...section('Corpus, needing more than the files', outside),
		...section('Repo samples', samples),
		...(['seen', 'missed', 'failed'] as const).flatMap((outcome) => {
			const lines = list(outcome);
			return lines.length ? ['', `${outcome}:`, ...lines] : [];
		})
	].join('\n');
}

describe('benchmark corpus', () => {
	const rows: Row[] = [];
	afterAll(() => commands.printReport(report(rows)));

	for (const challenge of manifest as Challenge[]) {
		const timeout = ((challenge.files.length || 1) + 1) * ANALYSIS_TIMEOUT_MS + 30_000;
		it(
			challenge.id,
			async () => {
				const row = await run(challenge);
				rows.push(row);
				await commands.printReport(`${row.outcome.padEnd(7)} ${challenge.id} (${row.ms} ms)`);
				if (row.unloaded) throw new Error(`${challenge.id}: ${row.detail}`);
			},
			timeout
		);
	}
});
