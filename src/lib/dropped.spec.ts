import { describe, expect, it } from 'vitest';
import { ENTRIES_READ, filesIn, FOLDER_DEPTH } from './dropped';

type Tree = { [name: string]: Tree | string | null };

/** What a browser hands over for a dropped folder. `null` stands for something it can't read. */
function entry(name: string, inside: Tree | string | null): FileSystemEntry {
	if (inside === null || typeof inside === 'string') {
		return {
			name,
			isDirectory: false,
			file: (done: (file: File) => void, failed: () => void) =>
				inside === null ? failed() : done(new File([inside], name))
		} as unknown as FileSystemEntry;
	}
	const left = Object.entries(inside).map(([child, tree]) => entry(child, tree));
	return {
		name,
		isDirectory: true,
		createReader: () => ({
			readEntries: (done: (batch: FileSystemEntry[]) => void) => done(left.splice(0, 100))
		})
	} as unknown as FileSystemEntry;
}

function dropping(tree: Tree) {
	const items = Object.entries(tree).map(([name, inside]) => ({
		kind: 'file',
		webkitGetAsEntry: () => entry(name, inside),
		getAsFile: () => new File([typeof inside === 'string' ? inside : ''], name)
	}));
	const files = items.map((item) => item.getAsFile());
	return filesIn({ items, files } as unknown as DataTransfer);
}

const names = async (tree: Tree) => (await dropping(tree)).files.map(({ name }) => name);

describe('what was dropped', () => {
	it('keeps the path of a file inside a folder', async () => {
		expect(await names({ 'a.txt': 'x', web: { 'b.txt': 'y', js: { 'c.js': 'z' } } })).toEqual([
			'a.txt',
			'web/b.txt',
			'web/js/c.js'
		]);
	});

	it('skips what the system leaves in a folder, but not one handed over by itself', async () => {
		expect(await names({ web: { '.DS_Store': 'x', 'a.txt': 'y' } })).toEqual(['web/a.txt']);
		expect(await names({ '.DS_Store': 'x' })).toEqual(['.DS_Store']);
		expect(await names({ '.DS_Store': 'x', web: { 'a.txt': 'y' } })).toEqual([
			'.DS_Store',
			'web/a.txt'
		]);
	});

	it('reads past the first hundred things a browser lists', async () => {
		const many = Object.fromEntries(Array.from({ length: 250 }, (_, i) => [`${i}`, 'x']));
		const { files, notes } = await dropping({ many });
		expect(files).toHaveLength(250);
		expect(notes).toEqual([]);
	});

	it('stops at its limit and says so', async () => {
		const over = Array.from({ length: ENTRIES_READ + 1 }, (_, i) => [`${i}`, 'x']);
		const { files, notes } = await dropping({ many: Object.fromEntries(over) });
		expect(files).toHaveLength(ENTRIES_READ);
		expect(notes.join()).toMatch(/stops after 1,000/);
	});

	it('says nothing at exactly its limit, and does not count what it skips', async () => {
		const full = Array.from({ length: ENTRIES_READ }, (_, i) => [`${i}`, 'x']);
		const many = { ...Object.fromEntries(full), '.DS_Store': 'x', 'Thumbs.db': 'x' };
		const { files, notes } = await dropping({ many, last: { '.DS_Store': 'x' } });
		expect(files).toHaveLength(ENTRIES_READ);
		expect(notes).toEqual([]);

		const over = await dropping({ many, last: { 'a.txt': 'x' } });
		expect(over.files).toHaveLength(ENTRIES_READ);
		expect(over.notes).toHaveLength(1);
	});

	it('stops at its depth and says so', async () => {
		let tree: Tree = { 'deep.txt': 'x' };
		for (let i = 0; i < FOLDER_DEPTH; i += 1) tree = { in: tree };
		const { files, notes } = await dropping({ top: tree });
		expect(files).toEqual([]);
		expect(notes.join()).toMatch(/8 levels deep/);
	});

	it('lists a file the browser would not read, with the reason', async () => {
		const { files } = await dropping({ web: { 'a.txt': null, 'b.txt': 'x' } });
		expect(files.map(({ why }) => why !== undefined)).toEqual([true, false]);
	});
});
