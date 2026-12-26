import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AnalysisRequest, AnalysisResponse } from './protocol';
import { Supervisor, TIME_LIMIT } from './supervisor';

class FakeWorker extends EventTarget {
	readonly posted: AnalysisRequest[] = [];
	readonly moved: Transferable[] = [];
	terminated = false;

	postMessage(request: AnalysisRequest, transfer: Transferable[]) {
		this.posted.push(request);
		this.moved.push(...transfer);
	}

	terminate() {
		this.terminated = true;
	}

	answer(id: number) {
		const response: AnalysisResponse = { id, status: 'stale' };
		this.dispatchEvent(new MessageEvent('message', { data: response }));
	}

	fail() {
		this.dispatchEvent(new Event('error'));
	}
}

const analyse = (id: number): AnalysisRequest => ({
	kind: 'analyse',
	id,
	name: 'file',
	bytes: new ArrayBuffer(1),
	flagTags: ''
});
const plane = (id: number): AnalysisRequest => ({ kind: 'plane', id, channel: 0, bit: 0 });

describe('the worker supervisor', () => {
	let workers: FakeWorker[];
	let answered: number[];
	let lost: string[];
	let heads: (number | undefined)[];
	let supervisor: Supervisor;

	beforeEach(() => {
		vi.useFakeTimers();
		workers = [];
		answered = [];
		lost = [];
		heads = [];
		supervisor = new Supervisor(
			() => {
				const worker = new FakeWorker();
				workers.push(worker);
				return worker as unknown as Worker;
			},
			{
				answer: (response) => answered.push(response.id),
				lost: (why, head) => {
					lost.push(why);
					heads.push(head);
				}
			}
		);
	});

	afterEach(() => {
		vi.useRealTimers();
	});

	it('ends a follow-up that never answers, and sends the next file to a fresh worker', () => {
		supervisor.post(analyse(1));
		workers[0].answer(1);
		supervisor.post(plane(1));

		vi.advanceTimersByTime(TIME_LIMIT - 1);
		expect(workers[0].terminated).toBe(false);
		vi.advanceTimersByTime(1);
		expect(workers[0].terminated).toBe(true);
		expect(lost).toEqual(['timeout']);
		expect(supervisor.busy).toBe(false);

		supervisor.post(analyse(2));
		expect(workers).toHaveLength(2);
		expect(workers[1].posted.map((r) => r.id)).toEqual([2]);
		workers[1].answer(2);
		expect(answered).toEqual([1, 2]);
		expect(workers[1].terminated).toBe(false);
	});

	it('keeps watching a follow-up queued behind an analysis that answers', () => {
		supervisor.post(analyse(1));
		supervisor.post(plane(1));
		vi.advanceTimersByTime(100_000);
		workers[0].answer(1);

		vi.advanceTimersByTime(TIME_LIMIT - 1);
		expect(workers[0].terminated).toBe(false);
		vi.advanceTimersByTime(1);
		expect(workers[0].terminated).toBe(true);
		expect(lost).toEqual(['timeout']);
	});

	it('does not let new follow-ups keep a hung one alive', () => {
		supervisor.post(analyse(1));
		workers[0].answer(1);
		supervisor.post(plane(1));
		vi.advanceTimersByTime(100_000);
		supervisor.post(plane(1));

		vi.advanceTimersByTime(TIME_LIMIT - 100_000);
		expect(workers[0].terminated).toBe(true);
	});

	it('ignores a late answer from a worker it replaced', () => {
		supervisor.post(analyse(1));
		supervisor.post(analyse(2));
		expect(workers[0].terminated).toBe(true);
		vi.advanceTimersByTime(100_000);

		workers[0].answer(1);
		expect(answered).toEqual([]);
		expect(supervisor.busy).toBe(true);

		vi.advanceTimersByTime(TIME_LIMIT - 100_000);
		expect(workers[1].terminated).toBe(true);
		expect(lost).toEqual(['timeout']);
	});

	it('ends a worker with anything pending for a new file, and queues a follow-up behind it', () => {
		supervisor.post(analyse(1));
		workers[0].answer(1);
		supervisor.post(plane(1));
		supervisor.post({ kind: 'patchIhdr', id: 1, name: 'file', width: 1, height: 1 });
		expect(workers).toHaveLength(1);

		supervisor.post({ kind: 'peel', id: 2, text: 'x', flagTags: '' });
		expect(workers[0].terminated).toBe(true);
		expect(workers[1].posted.map((r) => r.kind)).toEqual(['peel']);
	});

	it('ends work the page has left behind and keeps a fresh worker ready, but leaves an idle one be', () => {
		supervisor.post(analyse(1));
		supervisor.abandon();
		expect(workers[0].terminated).toBe(true);
		expect(workers).toHaveLength(2);
		expect(supervisor.busy).toBe(false);

		supervisor.abandon();
		expect(workers).toHaveLength(2);
		expect(workers[1].terminated).toBe(false);

		vi.advanceTimersByTime(TIME_LIMIT);
		expect(lost).toEqual([]);
	});

	it('stops the clock once every request is answered', () => {
		supervisor.post(analyse(1));
		workers[0].answer(1);

		vi.advanceTimersByTime(10 * TIME_LIMIT);
		expect(workers[0].terminated).toBe(false);
		expect(lost).toEqual([]);
	});

	it('drops a worker whose script fails, and hears nothing more from it', () => {
		supervisor.post(analyse(1));
		workers[0].fail();
		expect(lost).toEqual(['error']);
		expect(workers[0].terminated).toBe(true);
		expect(supervisor.busy).toBe(false);

		workers[0].fail();
		vi.advanceTimersByTime(TIME_LIMIT);
		expect(lost).toEqual(['error']);
	});

	it('queues the next file of a set behind what was asked about the last', () => {
		supervisor.post(analyse(1), true);
		workers[0].answer(1);
		supervisor.post(plane(1));
		supervisor.post(analyse(2), true);
		expect(workers).toHaveLength(1);
		expect(workers[0].posted.map((r) => r.kind)).toEqual(['analyse', 'plane', 'analyse']);
	});

	it.each(['timeout', 'error'])('names the request it was on when it was lost: %s', (why) => {
		supervisor.post(analyse(1), true);
		supervisor.post(plane(7));
		supervisor.post(analyse(2), true);
		workers[0].answer(1);
		if (why === 'error') workers[0].fail();
		else vi.advanceTimersByTime(TIME_LIMIT);
		expect(lost).toEqual([why]);
		expect(heads).toEqual([7]);
	});

	it('moves the bytes of a file to the worker, and copies nothing', () => {
		const [first, second] = [new ArrayBuffer(1), new ArrayBuffer(1)];
		supervisor.post({ ...analyse(1), bytes: first } as AnalysisRequest);
		const wav = new ArrayBuffer(1);
		const sound = { wav, exact: true, cutAt: null };
		supervisor.post({ kind: 'hold', id: 1, bytes: second, sound });
		expect(workers[0].moved).toEqual([first, second, wav]);
	});

	it('gives each queued file its own time, and goes on after one hangs', () => {
		supervisor.post(analyse(1), true);
		vi.advanceTimersByTime(TIME_LIMIT);
		expect(lost).toEqual(['timeout']);

		supervisor.post(analyse(2), true);
		workers.at(-1)!.answer(2);
		expect(answered).toEqual([2]);
	});

	it('swaps an idle worker for a fresh one, and never a busy one', () => {
		supervisor.post(analyse(1));
		supervisor.renew();
		expect(workers).toHaveLength(1);

		workers[0].answer(1);
		supervisor.renew();
		expect(workers[0].terminated).toBe(true);
		expect(workers).toHaveLength(2);
	});
});
