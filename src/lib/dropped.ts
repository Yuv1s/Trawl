/** A file somebody handed over, or the reason it could not be had. */
export type Dropped = { name: string; file: File | null; why?: string };
export type Drop = { files: Dropped[]; notes: string[] };

export const ENTRIES_READ = 1000;
export const FOLDER_DEPTH = 8;

/** What an operating system leaves in a folder. Handed over by itself, one is read like any file. */
const LITTER = new Set(['.DS_Store', 'Thumbs.db', 'desktop.ini', '__MACOSX']);

const UNREADABLE = 'The browser could not read this file.';

export const named = (files: Iterable<File>): Drop => ({
	files: Array.from(files, (file) => ({ name: file.name, file })),
	notes: []
});

function listing(folder: FileSystemDirectoryEntry, room: number): Promise<FileSystemEntry[]> {
	const reader = folder.createReader();
	const all: FileSystemEntry[] = [];
	return new Promise((resolve, reject) => {
		// A reader hands over a batch at a time, and an empty one at the end.
		const next = () =>
			reader.readEntries((batch) => {
				all.push(...batch.filter(({ name }) => !LITTER.has(name)));
				if (batch.length === 0 || all.length > room) resolve(all);
				else next();
			}, reject);
		next();
	});
}

/**
 * Every file in a drop or a paste, with folders read to the end. Call it inside the event: the
 * browser empties the transfer as soon as the handler returns.
 */
export function filesIn(transfer: DataTransfer | null): Promise<Drop> {
	const given = Array.from(transfer?.items ?? [])
		.filter((item) => item.kind === 'file')
		.map((item) => ({ entry: item.webkitGetAsEntry?.() ?? null, file: item.getAsFile() }));
	if (!given.some(({ entry }) => entry?.isDirectory)) {
		return Promise.resolve(named(transfer?.files ?? []));
	}
	return readFolders(given);
}

async function readFolders(
	given: { entry: FileSystemEntry | null; file: File | null }[]
): Promise<Drop> {
	const files: Dropped[] = [];
	const notes: string[] = [];
	let folders: { entry: FileSystemDirectoryEntry; path: string }[] = [];
	for (const { entry, file } of given) {
		if (entry?.isDirectory) {
			folders.push({ entry: entry as FileSystemDirectoryEntry, path: entry.name });
		} else if (file) files.push({ name: file.name, file });
	}

	let room = ENTRIES_READ;
	let cut = false;
	for (let depth = 0; folders.length > 0; depth += 1) {
		if (depth === FOLDER_DEPTH) {
			notes.push(
				`Trawl reads folders ${FOLDER_DEPTH} levels deep, so anything deeper was not read.`
			);
			break;
		}
		const deeper: typeof folders = [];
		for (const { entry: folder, path } of folders) {
			if (cut) break;
			const entries = await listing(folder, room).catch(() => null);
			if (!entries) {
				files.push({ name: path, file: null, why: 'The browser could not read this folder.' });
				continue;
			}
			cut = entries.length > room;
			const kept = entries.slice(0, room);
			for (const entry of kept) {
				const name = `${path}/${entry.name}`;
				if (entry.isDirectory) {
					deeper.push({ entry: entry as FileSystemDirectoryEntry, path: name });
					continue;
				}
				const file = await new Promise<File | null>((resolve) =>
					(entry as FileSystemFileEntry).file(resolve, () => resolve(null))
				);
				files.push(file ? { name, file } : { name, file, why: UNREADABLE });
			}
			room -= kept.length;
		}
		folders = cut ? [] : deeper;
	}
	if (cut) {
		notes.push(
			`Trawl stops after ${ENTRIES_READ.toLocaleString()} files and folders in one drop, so some were not read.`
		);
	}
	return { files, notes };
}
