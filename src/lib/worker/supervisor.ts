import type { AnalysisRequest, AnalysisResponse } from './protocol';

/** Far longer than any honest file takes, and short enough to notice a hang. */
export const TIME_LIMIT = 180_000;

/**
 * A new file, paste or key, none of which should wait behind a request that may be hung. An
 * IHDR patch is not one: it reads the file the worker holds, which ending the worker would lose.
 */
const LONG = new Set<AnalysisRequest['kind']>(['analyse', 'peel', 'withKey']);

/**
 * Runs the analysis worker and ends it when it hangs. The worker answers requests in order,
 * once each, so a stretch of `TIME_LIMIT` with requests pending and no answer means the one at
 * the head is hung, however many sit behind it.
 */
export class Supervisor {
	private worker: Worker | null = null;
	/** The ids of what was asked and not answered, oldest first. */
	private pending: number[] = [];
	private timer: ReturnType<typeof setTimeout> | undefined;

	constructor(
		private readonly create: () => Worker,
		private readonly on: {
			answer: (response: AnalysisResponse) => void;
			/** The worker is gone: its script failed, or request `head` ran past the limit. Whatever
			 *  was queued behind that one went with it, unread. */
			lost: (why: 'error' | 'timeout', head: number | undefined) => void;
		}
	) {}

	get busy(): boolean {
		return this.pending.length > 0;
	}

	start(): Worker {
		if (this.worker) return this.worker;

		const worker = this.create();
		this.worker = worker;
		// An old worker can still deliver what it sent before it was replaced, and none of it
		// belongs to the count or the clock now.
		worker.addEventListener('message', (event: MessageEvent<AnalysisResponse>) => {
			if (this.worker !== worker) return;
			this.pending.shift();
			this.watch();
			this.on.answer(event.data);
		});
		worker.addEventListener('error', () => {
			if (this.worker !== worker) return;
			const [head] = this.pending;
			this.stop();
			this.on.lost('error', head);
		});
		return worker;
	}

	/** `waits` is for the next file of a set, which must not end what was asked about the last. */
	post(request: AnalysisRequest, waits = false): void {
		if (!waits && LONG.has(request.kind)) this.abandon();
		const handed =
			'bytes' in request
				? [request.bytes, ...(request.sound && 'wav' in request.sound ? [request.sound.wav] : [])]
				: 'a' in request
					? [request.a, request.b]
					: 'files' in request
						? request.files.map(({ bytes }) => bytes)
						: [];
		this.start().postMessage(request, handed);
		this.pending.push(request.id);
		// Only an answer restarts the clock: a stream of new requests must not keep a hung one alive.
		if (this.pending.length === 1) this.watch();
	}

	/** Ends whatever is still running, since it belongs to something the page has left. */
	abandon(): void {
		if (!this.busy) return;
		this.stop();
		// Started again now, so the wasm is loaded if the network goes away.
		this.start();
	}

	/** A fresh worker, once nothing is running: a crash or a huge file leaves its mark on one. */
	renew(): void {
		if (this.busy) return;
		this.stop();
		this.start();
	}

	stop(): void {
		clearTimeout(this.timer);
		this.pending = [];
		this.worker?.terminate();
		this.worker = null;
	}

	private watch(): void {
		clearTimeout(this.timer);
		if (!this.busy) return;
		this.timer = setTimeout(() => {
			const [head] = this.pending;
			this.abandon();
			this.on.lost('timeout', head);
		}, TIME_LIMIT);
	}
}
