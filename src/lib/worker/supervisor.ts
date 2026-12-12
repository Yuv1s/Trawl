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
	private pending = 0;
	private timer: ReturnType<typeof setTimeout> | undefined;

	constructor(
		private readonly create: () => Worker,
		private readonly on: {
			answer: (response: AnalysisResponse) => void;
			/** The worker is gone: its script failed, or a request ran past the limit. */
			lost: (why: 'error' | 'timeout') => void;
		}
	) {}

	get busy(): boolean {
		return this.pending > 0;
	}

	start(): Worker {
		if (this.worker) return this.worker;

		const worker = this.create();
		this.worker = worker;
		// An old worker can still deliver what it sent before it was replaced, and none of it
		// belongs to the count or the clock now.
		worker.addEventListener('message', (event: MessageEvent<AnalysisResponse>) => {
			if (this.worker !== worker) return;
			this.pending -= 1;
			this.watch();
			this.on.answer(event.data);
		});
		worker.addEventListener('error', () => {
			if (this.worker !== worker) return;
			this.stop();
			this.on.lost('error');
		});
		return worker;
	}

	post(request: AnalysisRequest): void {
		if (LONG.has(request.kind)) this.abandon();
		this.start().postMessage(request);
		this.pending += 1;
		// Only an answer restarts the clock: a stream of new requests must not keep a hung one alive.
		if (this.pending === 1) this.watch();
	}

	/** Ends whatever is still running, since it belongs to something the page has left. */
	abandon(): void {
		if (!this.busy) return;
		this.stop();
		// Started again now, so the wasm is loaded if the network goes away.
		this.start();
	}

	stop(): void {
		clearTimeout(this.timer);
		this.pending = 0;
		this.worker?.terminate();
		this.worker = null;
	}

	private watch(): void {
		clearTimeout(this.timer);
		if (!this.busy) return;
		this.timer = setTimeout(() => {
			this.abandon();
			this.on.lost('timeout');
		}, TIME_LIMIT);
	}
}
