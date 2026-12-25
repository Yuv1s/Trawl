import { page } from 'vitest/browser';
import { afterEach, describe, expect, it } from 'vitest';
import { render } from 'vitest-browser-svelte';
import type { NestedArtifact } from '$lib/worker/protocol';
import FollowedList from './FollowedList.svelte';

function node(overrides: Partial<NestedArtifact>): NestedArtifact {
	return {
		id: overrides.name ?? 'n',
		name: 'n',
		source: 'lsb',
		offset: 0,
		format: 'text',
		size: 40,
		depth: 1,
		status: 'analysed',
		findings: [],
		children: [],
		...overrides
	};
}

const finding = { text: 'flag{x}', detector: 'flag shape', origin: 'x', reason: '' };

describe('Followed from this file', () => {
	let unmount: (() => PromiseLike<void>) | undefined;

	afterEach(async () => {
		await unmount?.();
		unmount = undefined;
	});

	it('shows a tEXt keyword holding markup as text, creating no element', async () => {
		const hostile = 'tEXt <img src=x onerror=alert(1)>: base64';
		const view = await render(FollowedList, {
			roots: [
				node({ name: hostile, source: 'mantis', says: '<u>read me</u>' }),
				node({ name: 'skipped one', status: 'skipped', reason: '<b>why</b>', damage: '<i>cut</i>' })
			]
		});
		unmount = view.unmount;

		await expect.element(page.getByText(hostile, { exact: true })).toBeVisible();
		await expect.element(page.getByText('skipped: <b>why</b>')).toBeVisible();
		await expect.element(page.getByText('<i>cut</i>')).toBeVisible();
		await expect.element(page.getByText('<u>read me</u>')).toBeVisible();
		expect(document.querySelector('img, b, i, u, [onerror]')).toBeNull();
	});

	it('leaves out ZIP entries and carved files, which have their own tools', async () => {
		const view = await render(FollowedList, {
			roots: [
				node({ name: 'inner.txt', source: 'zip' }),
				node({ name: 'carved-0x40.png', source: 'carved' }),
				node({ name: 'PDF object 7', source: 'pdf' })
			]
		});
		unmount = view.unmount;

		await expect.element(page.getByText('PDF object 7')).toBeVisible();
		expect(document.querySelectorAll('.followed li').length).toBe(1);
	});

	it('renders nothing when the walk followed only ZIP entries', async () => {
		const view = await render(FollowedList, { roots: [node({ source: 'zip' })] });
		unmount = view.unmount;

		expect(document.querySelector('.followed')).toBeNull();
	});

	it('shows the status, the reason and the findings beneath', async () => {
		const view = await render(FollowedList, {
			roots: [
				node({
					name: 'TCP a to b',
					source: 'tcp',
					children: [node({ name: 'child', findings: [finding, finding] })]
				}),
				node({ name: 'SQLite blob', source: 'sqlite', status: 'skipped', reason: 'duplicate' })
			]
		});
		unmount = view.unmount;

		await expect.element(page.getByText('2 findings beneath')).toBeVisible();
		await expect.element(page.getByText('skipped: duplicate')).toBeVisible();
	});

	it('draws the nodes with findings first when it cannot draw them all', async () => {
		const quiet = Array.from({ length: 30 }, (_, i) => node({ name: `quiet ${i}` }));
		const loud = node({ name: 'loud', findings: [finding] });
		const view = await render(FollowedList, { roots: [...quiet, loud] });
		unmount = view.unmount;

		await expect.element(page.getByText('loud', { exact: true })).toBeVisible();
		expect(document.querySelectorAll('.followed li').length).toBe(20);
		await expect.element(page.getByText(/Showing 20 of 31/)).toBeVisible();
	});
});
