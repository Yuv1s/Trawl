import type { RegistryHive } from '$lib/worker/protocol';

export const ROWS_KEPT = 2000;

export type HiveRead = { name: string; report: RegistryHive };

export type Timeline = {
	text: string;
	/** The hives it was made from, by their place in what was given. */
	used: number[];
	/** Rows past the limit. */
	left: number;
};

/** Windows makes a serial up for a stick that has none, and it names a port on one machine. */
const madeUp = (serial: string) => serial[1] === '&';
/** A real serial under `USBSTOR` has an ending that the same device under `USB` does not. */
const keyOf = (serial: string) =>
	madeUp(serial) ? serial.toUpperCase() : serial.toUpperCase().replace(/&\d$/, '');
const clean = (text: string) => text.replace(/[\p{Cc}\p{Zl}\p{Zp}]+/gu, ' ');
const some = (count: number, one: string) =>
	`${count.toLocaleString('en-US')} ${count === 1 ? one : `${one}s`}`;

/** One timeline of the USB sticks two or more of these hives remember, or null when none is shared. */
export function usbTimeline(hives: HiveRead[]): Timeline | null {
	const reports = new Set<string>();
	const read = hives.flatMap((hive, at) => {
		const report = JSON.stringify(hive.report);
		if (reports.has(report)) return [];
		reports.add(report);
		return [{ ...hive, at }];
	});

	const machines = new Map<string, Set<number>>();
	for (const { report, at } of read) {
		const listed = [
			...report.devices.filter(({ source }) => source !== 'MountPoints2'),
			...report.volumes.filter(({ source }) => source === 'MountedDevices')
		];
		for (const { serial } of listed) {
			if (!madeUp(serial)) continue;
			const key = keyOf(serial);
			machines.set(key, (machines.get(key) ?? new Set()).add(at));
		}
	}
	const deviceOf = (serial: string, at: number): string => {
		const key = keyOf(serial);
		if (!madeUp(serial)) return key;
		const on = machines.get(key) ?? new Set();
		return JSON.stringify([key, on.size === 1 ? [...on][0] : at]);
	};

	const volumeOn = new Map<string, Set<string>>();
	for (const { report, at } of read) {
		for (const { source, id, serial } of report.volumes) {
			if (source !== 'MountedDevices' || !id.startsWith('{')) continue;
			volumeOn.set(id, (volumeOn.get(id) ?? new Set()).add(deviceOf(serial, at)));
		}
	}

	type Row = {
		time: string;
		source: string;
		device: string;
		model: string;
		serial: string;
		volume: string;
		at: number;
	};
	const rows: Row[] = [];
	let unmatched = 0;
	for (const { report, at } of read) {
		for (const { source, vendor, product, serial, friendlyName, lastWritten } of report.devices) {
			if (serial === '') continue;
			const model = friendlyName || [vendor, product].filter(Boolean).join(' ');
			const device = deviceOf(serial, at);
			rows.push({ time: lastWritten, source, device, model, serial, volume: '', at });
		}
		for (const { source, id, serial, name, written } of report.volumes) {
			const on = volumeOn.get(id);
			const device = serial ? deviceOf(serial, at) : on?.size === 1 ? [...on][0] : null;
			if (device === null) {
				unmatched += 1;
				continue;
			}
			rows.push({ time: written, source, device, model: '', serial, volume: name || id, at });
		}
	}

	const stored = new Map<string, { hives: Set<number>; model: string; serial: string }>();
	for (const { source, device, model, serial, at } of rows) {
		if (source === 'USB') continue;
		const known = stored.get(device) ?? { hives: new Set(), model: '', serial: '' };
		known.hives.add(at);
		known.model ||= model;
		known.serial ||= serial;
		stored.set(device, known);
	}
	const shown = rows.filter(({ device }) => stored.has(device));
	for (const { device, at } of shown) stored.get(device)!.hives.add(at);
	if (![...stored.values()].some(({ hives }) => hives.size > 1)) return null;

	const others = new Set(rows.flatMap(({ device }) => (stored.has(device) ? [] : [device]))).size;
	shown.sort((a, b) => {
		if (a.time === '' || b.time === '') return Number(a.time === '') - Number(b.time === '');
		return a.time < b.time ? -1 : Number(a.time > b.time);
	});
	const used = [...new Set(shown.map(({ at }) => at))].sort((a, b) => a - b);
	const lines = shown
		.slice(0, ROWS_KEPT)
		.map(({ time, source, device, model, serial, volume, at }) =>
			[
				time || '-',
				`${source} ${source === 'MountedDevices' ? 'value' : 'key'}`,
				model || stored.get(device)!.model || '-',
				serial || stored.get(device)!.serial,
				volume || '-',
				hives[at].name
			]
				.map(clean)
				.join('\t')
		);

	const text = [
		`USB timeline from ${used.length} registry hives`,
		'',
		...used.map((at) => {
			const { kind, fileName } = hives[at].report;
			return clean(
				`${hives[at].name}: ${kind}${fileName ? `, which calls itself ${fileName}` : ''}`
			);
		}),
		'',
		'Each time is in UTC and says when Windows last wrote that key. That is often when the stick was plugged in, but other things write these keys too.',
		'MountPoints2 is kept for each user, so the hive in that row says whose account had the stick.',
		...(others > 0
			? [`Left out: ${some(others, 'USB device')} that no key lists as storage.`]
			: []),
		...(unmatched > 0
			? [`Left out: ${some(unmatched, 'volume')} that no hive here ties to one USB stick.`]
			: []),
		'',
		['Time', 'Written', 'Device', 'Serial', 'Volume', 'Hive'].join('\t'),
		...lines,
		''
	].join('\n');
	return { text, used, left: shown.length - lines.length };
}
