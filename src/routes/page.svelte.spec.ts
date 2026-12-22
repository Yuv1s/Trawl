import { page, userEvent } from 'vitest/browser';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { render } from 'vitest-browser-svelte';
import { setTourChoice } from '$lib';
import { buildPixelDemo } from '$lib/tour/demo';
import type { AnalysisRequest, AnalysisResponse } from '$lib/worker/protocol';
import { TIME_LIMIT } from '$lib/worker/supervisor';
import Page from './+page.svelte';

const WAIT = { timeout: 60_000 };
const FLAG = 'flag{from_two_files}';

const utf8 = (text: string) => new TextEncoder().encode(text);
const file = (name: string, content: string | Uint8Array<ArrayBuffer>) =>
	new File([content], name, { lastModified: 0 });
/** A flag XORed with a password, in hex: readable only with the password. */
const sealed = (password: string) => {
	const key = utf8(password);
	return Array.from(utf8(FLAG), (byte, at) =>
		(byte ^ key[at % key.length]).toString(16).padStart(2, '0')
	).join('');
};

function drop(...files: File[]) {
	const input = document.querySelector<HTMLInputElement>('input[type=file]');
	if (!input) throw new Error('no file input on the page');
	const transfer = new DataTransfer();
	for (const one of files) transfer.items.add(one);
	input.files = transfer.files;
	input.dispatchEvent(new Event('change', { bubbles: true }));
}

const rows = () =>
	[...document.querySelectorAll('.files li')].map((row) => ({
		name: row.querySelector('.name')!.textContent,
		state: row.querySelector('.state')!.textContent!.trim(),
		detail: row.querySelector('.detail')?.textContent ?? '',
		current: row.querySelector('button')!.getAttribute('aria-current') === 'true'
	}));
const settled = (count: number) =>
	expect
		.poll(() => document.querySelector('.files .progress')?.textContent, WAIT)
		.toBe(`${count} files`);
const recovered = () => document.querySelector('.recovered')?.textContent ?? '';

const RealWorker = window.Worker;
const realTimeout = window.setTimeout;
const demo = () => buildPixelDemo().bytes.slice();

describe('several files at once', () => {
	let unmount: (() => PromiseLike<void>) | undefined;

	beforeEach(async () => {
		setTourChoice('skip');
		unmount = (await render(Page)).unmount;
	});
	afterEach(async () => {
		await unmount?.();
		window.Worker = RealWorker;
		window.setTimeout = realTimeout;
	});

	type Send = (request: AnalysisRequest) => void;
	/** Puts `handle` between the page and its worker, from a fresh page on. */
	async function through(
		handle: (request: AnalysisRequest, send: Send, fail: () => void) => void,
		alter: (answer: AnalysisResponse) => void = () => {}
	) {
		window.Worker = class extends RealWorker {
			constructor(...how: ConstructorParameters<typeof Worker>) {
				super(...how);
				// Added before the page's own listener, so it runs first.
				this.addEventListener('message', ({ data }) => alter(data));
			}
			postMessage(request: AnalysisRequest) {
				const fail = () => this.dispatchEvent(new Event('error'));
				handle(request, (sent) => super.postMessage(sent), fail);
			}
		};
		// Anything already running came from the real one.
		await unmount?.();
		unmount = (await render(Page)).unmount;
	}

	it('opens a file with a password from one read before it', WAIT, async () => {
		drop(file('z.txt', sealed('hunter2')), file('b.txt', 'password: hunter2'));
		await settled(2);
		expect(rows().map(({ state }) => state)).toEqual(['no flag', '1 flag']);
		await expect.poll(() => rows()[1].current).toBe(true);
	});

	it('reads one file with a password from another, and opens it', WAIT, async () => {
		drop(file('b.txt', 'password: hunter2'), file('a.txt', sealed('hunter2')));
		await settled(2);

		expect(recovered()).toContain(FLAG);
		expect(recovered()).toContain('a.txt');
		const [first, second] = rows();
		expect(first).toMatchObject({ name: 'a.txt', state: '1 flag', current: true });
		expect(second).toMatchObject({ name: 'b.txt', state: 'no flag', current: false });
	});

	it('shows no list for a lone file', WAIT, async () => {
		drop(file('a.txt', FLAG));
		await expect.poll(recovered, WAIT).toContain(FLAG);
		expect(rows()).toEqual([]);
	});

	it('lists an empty file with its reason, and reads the rest', WAIT, async () => {
		drop(file('a.txt', ''), file('b.txt', FLAG));
		await settled(2);
		expect(rows()[0]).toMatchObject({ state: 'not read' });
		expect(rows()[0].detail).toMatch(/empty/);
		expect(rows()[1].state).toBe('1 flag');
	});

	it('lists the sixty-fifth file, and says why it was not read', WAIT, async () => {
		drop(...Array.from({ length: 65 }, (_, i) => file(`f${100 + i}`, `line ${i}`)));
		await settled(65);
		const last = rows().at(-1)!;
		expect(last).toMatchObject({ name: 'f164', state: 'not read' });
		expect(last.detail).toMatch(/64 files at a time/);
		expect(rows().filter(({ state }) => state === 'not read')).toHaveLength(1);
	});

	async function pressPlane() {
		await page.getByRole('button', { name: /^Bit-plane wall/ }).click();
		await expect.poll(() => document.querySelector('.plane') !== null).toBe(true);
		document.querySelector<HTMLButtonElement>('.plane')!.click();
	}

	/** Opens the first bit plane, and waits until its pixels are drawn. */
	async function openPlane() {
		await pressPlane();
		await expect
			.poll(() => {
				const canvas = document.querySelector<HTMLCanvasElement>('.canvas-scroll canvas');
				return canvas?.getContext('2d')?.getImageData(0, 0, 1, 1).data[3];
			}, WAIT)
			.toBe(255);
	}

	it('answers a panel from the file on screen, whichever was read last', WAIT, async () => {
		drop(file('a.png', buildPixelDemo().bytes.slice()), file('z.txt', 'nothing here'));
		await settled(2);
		await page.getByRole('button', { name: /^a\.png/ }).click();
		await openPlane();
	});

	it('reads the rest after one file ends the worker, and still answers panels', WAIT, async () => {
		await through((request, send, fail) => {
			if (request.kind === 'analyse' && request.name === 'a.bin') setTimeout(fail);
			else send(request);
		});
		drop(file('a.bin', 'x'), file('b.png', demo()), file('c.txt', 'y'));
		await settled(3);
		expect(rows().map(({ state }) => state === 'not read')).toEqual([true, false, false]);
		await page.getByRole('button', { name: /^b\.png/ }).click();
		await openPlane();
	});

	it('goes on after a file that hangs', WAIT, async () => {
		let hung = false;
		window.setTimeout = ((run: () => void, ms?: number) =>
			realTimeout(run, hung && ms === TIME_LIMIT ? 200 : ms)) as typeof setTimeout;
		await through((request, send) => {
			hung = request.kind === 'analyse' && request.name === 'a.bin';
			if (!hung) send(request);
		});
		drop(file('a.bin', 'x'), file('b.txt', FLAG));
		await settled(2);
		expect(rows()[0]).toMatchObject({ state: 'not read' });
		expect(rows()[0].detail).toMatch(/three minutes/);
		expect(rows()[1].state).toBe('1 flag');
	});

	/** Drops three files and holds the second one back until a plane of the first is asked for. */
	async function pressWhileReading(lose: boolean) {
		const waiting: (() => void)[] = [];
		let asked = false;
		await through((request, send, fail) => {
			if (!asked && (waiting.length > 0 || ('name' in request && request.name === 'b.txt'))) {
				waiting.push(() => send(request));
				if (request.kind !== 'plane') return;
				asked = true;
				if (lose) waiting.pop();
				for (const go of waiting) go();
			} else if (lose && asked && request.kind === 'analyse' && request.name === 'c.txt') {
				lose = false;
				realTimeout(fail, 300);
			} else send(request);
		});
		drop(file('a.png', demo()), file('b.txt', 'x'), file('c.txt', FLAG));
		await expect.poll(() => waiting.length > 0, WAIT).toBe(true);
		await pressPlane();
	}

	it('answers a panel while the rest are still being read', WAIT, async () => {
		await pressWhileReading(false);
		await settled(3);
		await expect
			.poll(() => {
				const canvas = document.querySelector<HTMLCanvasElement>('.canvas-scroll canvas');
				return canvas?.getContext('2d')?.getImageData(0, 0, 1, 1).data[3];
			}, WAIT)
			.toBe(255);
		expect(rows()[0].current).toBe(true);
	});

	it('still reads a file that was waiting behind a panel that failed', WAIT, async () => {
		await pressWhileReading(true);
		await settled(3);
		expect(rows()[2]).toMatchObject({ name: 'c.txt', state: '1 flag' });
	});

	it('keeps an answer about one file off another', WAIT, async () => {
		let release: (() => void) | undefined;
		await through((request, send) => {
			if (request.kind === 'plane' && !release) release = () => send(request);
			else send(request);
		});
		drop(file('a.png', demo()), file('z.txt', 'nothing here'));
		await settled(2);
		await page.getByRole('button', { name: /^a\.png/ }).click();
		await pressPlane();
		await page.getByRole('button', { name: /^z\.txt/ }).click();
		await expect.poll(() => rows()[1].current).toBe(true);
		release!();
		await new Promise((done) => realTimeout(done, 300));
		expect(document.querySelector('.canvas-scroll')).toBeNull();
		await page.getByRole('button', { name: /^a\.png/ }).click();
		await openPlane();
	});

	it('reads a hidden payload out of a file that was not read last', WAIT, async () => {
		drop(file('a.png', demo()), file('z.txt', 'nothing here'));
		await settled(2);
		await page.getByRole('button', { name: /^a\.png/ }).click();
		await page.getByRole('button', { name: /^LSB sweep/ }).click();
		await page.getByRole('button', { name: 'Extract everything' }).first().click();
		await expect
			.poll(() => document.querySelector('.extracted pre')?.textContent ?? '', WAIT)
			.not.toBe('');
	});

	it('keeps the files behind a text decoded among them', WAIT, async () => {
		drop(file('a.txt', FLAG), file('b.txt', 'flag{the_other_one}'));
		await settled(2);
		await page.getByRole('button', { name: /^b\.txt/ }).click();
		await page.getByRole('button', { name: 'Peel' }).first().click();
		await page.getByRole('button', { name: 'Back to the files' }).click();
		await expect
			.poll(() => rows().map(({ state, current }) => [state, current]))
			.toEqual([
				['1 flag', false],
				['1 flag', true]
			]);
	});

	it('goes on reading behind a decoded text', WAIT, async () => {
		let release: (() => void) | undefined;
		await through((request, send) => {
			if (request.kind === 'analyse' && request.name === 'b.txt' && !release) {
				release = () => send(request);
				return;
			}
			if (request.kind === 'peel') release?.();
			send(request);
		});
		drop(file('a.txt', FLAG), file('b.txt', 'flag{the_other_one}'));
		await expect.poll(() => release !== undefined, WAIT).toBe(true);
		await page.getByRole('button', { name: 'Peel' }).first().click();
		await page.getByRole('button', { name: 'Back to the files' }).click();
		await settled(2);
		expect(rows().map(({ state }) => state)).toEqual(['1 flag', '1 flag']);
	});

	it.each([
		['is cut short and finds less', '1 flag', /could not finish reading a\.txt again/],
		['fails', '1 flag', /could not finish reading a\.txt again/],
		['gets to the end and finds less', 'no flag', /^\s*$/]
	])('when the second reading %s, shows %s', WAIT, async (how, state, note) => {
		let again = 0;
		await through(
			(request, send, fail) => {
				if (request.kind !== 'analyse' || !request.known || request.name !== 'a.txt') {
					return send(request);
				}
				again = request.id;
				if (how === 'fails') setTimeout(fail);
				else send({ ...request, bytes: utf8('nothing').buffer });
			},
			(answer) => {
				if (!how.startsWith('is cut') || answer.id !== again) return;
				if (answer.status === 'ok' && answer.nested) answer.nested.capped = true;
			}
		);
		drop(file('a.txt', `${FLAG}\n${sealed('elsewhere')}`), file('b.txt', 'password: hunter2'));
		await settled(2);
		expect(again).toBeGreaterThan(0);
		expect(rows()[0].state).toBe(state);
		await expect
			.poll(() => document.querySelector('.files div[role=status]')!.textContent)
			.toMatch(note);
	});

	it('shows a carved file it already has instead of listing it twice', WAIT, async () => {
		const png = demo();
		const cover = new Uint8Array(png.length + 64);
		cover.set(png, 64);
		drop(file('a.bin', cover), file('b.txt', 'x'));
		await settled(2);
		for (let press = 0; press < 2; press += 1) {
			await page.getByRole('button', { name: /^a\.bin/ }).click();
			await page.getByRole('button', { name: /^Embedded files/ }).click();
			await page.getByRole('button', { name: 'Analyse here' }).first().click();
			await settled(3);
			await expect.poll(() => rows()[2].current, WAIT).toBe(true);
		}
	});

	it('keeps the keyboard on the row it opened, read or not', WAIT, async () => {
		drop(file('a.txt', 'one'), file('b.txt', ''), file('c.txt', 'three'));
		await settled(3);
		const second = document.querySelectorAll<HTMLButtonElement>('.files button')[1];
		second.focus();
		await userEvent.keyboard('{Enter}');
		await expect.element(page.getByRole('heading', { name: 'Analysis failed' })).toBeVisible();
		expect(document.activeElement).toBe(second);
		await userEvent.keyboard('{Tab}{Enter}');
		await expect.poll(() => rows()[2].current).toBe(true);
		await expect
			.element(page.getByRole('heading', { name: 'Analysis failed' }))
			.not.toBeInTheDocument();
	});

	it('drops the old set when a new one arrives', WAIT, async () => {
		drop(...Array.from({ length: 12 }, (_, i) => file(`old${i}.txt`, `${FLAG} ${i}`)));
		await expect.poll(() => rows().length, WAIT).toBe(12);
		// The start screen's input is gone by now, so this is a drop on the page.
		const transfer = new DataTransfer();
		transfer.items.add(file('new1.txt', 'x'));
		transfer.items.add(file('new2.txt', 'y'));
		window.dispatchEvent(new DragEvent('drop', { dataTransfer: transfer, bubbles: true }));
		await settled(2);
		expect(rows().map(({ name }) => name)).toEqual(['new1.txt', 'new2.txt']);
		expect(recovered()).not.toContain(FLAG);
	});
});
