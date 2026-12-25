import { describe, expect, it } from 'vitest';
import type { RegistryDevice, RegistryHive, RegistryVolume } from '$lib/worker/protocol';
import { ROWS_KEPT, usbTimeline } from './usb-timeline';

const VOLUME = '{0a1b2c3d-1111-2222-3333-444455556666}';
const OTHER = '{0a1b2c3d-1111-2222-3333-444455557777}';

const device = (serial: string, more: Partial<RegistryDevice> = {}): RegistryDevice => ({
	source: 'USBSTOR',
	vendor: 'SanDisk',
	product: 'Cruzer',
	revision: '1.26',
	serial,
	friendlyName: '',
	lastWritten: '2024-06-01 12:00:00',
	generatedSerial: false,
	...more
});
const volume = (source: string, more: Partial<RegistryVolume>): RegistryVolume => ({
	source,
	id: '',
	serial: '',
	name: '',
	written: '',
	...more
});
const mounted = (id: string, serial: string) => volume('MountedDevices', { id, serial });
const opened = (id: string, written = '2024-06-02 08:00:00') =>
	volume('MountPoints2', { id, written });
const named = (serial: string, name: string) =>
	volume('Windows Portable Devices', { serial, name, written: '2024-06-01 12:00:05' });

const hive = (
	name: string,
	devices: RegistryDevice[],
	volumes: RegistryVolume[] = [],
	fileName = ''
): { name: string; report: RegistryHive } => ({
	name,
	report: {
		version: '1.5',
		kind: name,
		fileName,
		written: '',
		root: 'ROOT',
		top: [],
		devices,
		volumes,
		volumesLeft: 0,
		searched: []
	}
});
const rows = (text = '') =>
	text
		.trimEnd()
		.split('\n')
		.slice(text.split('\n').findIndex((line) => line.startsWith('Time\t')) + 1)
		.map((line) => line.split('\t'));

const system = hive('SYSTEM', [device('4C531001&0')], [mounted(VOLUME, '4C531001&0')]);
const software = hive('SOFTWARE', [], [named('4c531001&0', 'HOLIDAY')]);
const user = hive('NTUSER.DAT', [], [opened(VOLUME)], '\\??\\C:\\Users\\sam\\NTUSER.DAT');

describe('usbTimeline', () => {
	it('puts one stick from three hives in order of time, with no time last', () => {
		const made = usbTimeline([user, software, system])!;
		expect(made.used).toEqual([0, 1, 2]);
		expect(made.left).toBe(0);
		expect(made.text).toContain('NTUSER.DAT: NTUSER.DAT, which calls itself \\??\\C:\\Users\\sam');
		expect(rows(made.text)).toEqual([
			['2024-06-01 12:00:00', 'USBSTOR key', 'SanDisk Cruzer', '4C531001&0', '-', 'SYSTEM'],
			[
				'2024-06-01 12:00:05',
				'Windows Portable Devices key',
				'SanDisk Cruzer',
				'4c531001&0',
				'HOLIDAY',
				'SOFTWARE'
			],
			[
				'2024-06-02 08:00:00',
				'MountPoints2 key',
				'SanDisk Cruzer',
				'4c531001&0',
				VOLUME,
				'NTUSER.DAT'
			],
			['-', 'MountedDevices value', 'SanDisk Cruzer', '4C531001&0', VOLUME, 'SYSTEM']
		]);
	});

	it('says which of two users had the stick', () => {
		const second = hive('b/NTUSER.DAT', [], [opened(VOLUME, '2024-06-03 08:00:00')]);
		const made = usbTimeline([system, user, second])!;
		expect(rows(made.text).map((row) => row[5])).toEqual([
			'SYSTEM',
			'NTUSER.DAT',
			'b/NTUSER.DAT',
			'SYSTEM'
		]);
	});

	it.each([
		['one hive', [system]],
		['one hive given twice', [system, { ...system, name: 'copy' }]],
		['two hives with no stick in common', [system, hive('SOFTWARE', [], [named('OTHER&0', 'X')])]],
		['a SAM beside a SYSTEM', [system, hive('SAM', [])]],
		['two users who opened the same disk', [user, hive('b', [], [opened(VOLUME, '')])]],
		[
			'two machines with one made-up serial',
			[hive('A', [device('7&1ec5b3e5&0')]), hive('B', [device('7&1ec5b3e5&0', { product: 'B' })])]
		],
		[
			'a keyboard in two hives',
			[
				hive('A', [device('KB1', { source: 'USB' })]),
				hive('B', [device('KB1', { source: 'USB', product: 'B' })])
			]
		]
	])('makes nothing from %s', (_, hives) => {
		expect(usbTimeline(hives)).toBeNull();
	});

	it('matches a made-up serial when one machine alone lists it', () => {
		const made = 'a&1ec5b3e5&0';
		const one = hive('SYSTEM', [device(made)]);
		const names = hive('SOFTWARE', [], [named(made.toUpperCase(), 'HOLIDAY')]);
		expect(usbTimeline([one, names])?.used).toEqual([0, 1]);
		const two = hive('SYSTEM 2', [device(made, { product: 'Other' })]);
		expect(usbTimeline([one, two, names])).toBeNull();
	});

	it('ties a volume that two machines give to different sticks to neither', () => {
		const second = hive('SYSTEM 2', [device('OTHER&0')], [mounted(VOLUME, 'OTHER&0')]);
		expect(usbTimeline([system, second, user])).toBeNull();
	});

	it('finds the same stick under USB, and counts what is not storage', () => {
		const usb = (serial: string) => device(serial, { source: 'USB', vendor: 'VID_0781&PID_5567' });
		const one = hive(
			'SYSTEM',
			[device('4C531001&0'), usb('4C531001'), usb('5&2eab3c&0&1'), usb('5&2eab3c&0&2')],
			[mounted(VOLUME, '4C531001&0')]
		);
		const two = hive('NTUSER.DAT', [], [opened(VOLUME), opened(OTHER)]);
		const { text } = usbTimeline([one, two])!;
		expect(rows(text).filter(([, written]) => written === 'USB key')).toHaveLength(1);
		expect(text).toContain('Left out: 2 USB devices that no key lists as storage.');
		expect(text).toContain('Left out: 1 volume that no hive here ties to one USB stick.');
	});

	it('keeps a name with tabs and line breaks in its own cell', () => {
		const { text } = usbTimeline([system, hive('S\tW', [], [named('4C531001&0', 'a\tb\r\nc')])])!;
		expect(rows(text).map((row) => row.length)).toEqual([6, 6, 6]);
		expect(rows(text)[1].slice(4)).toEqual(['a b c', 'S W']);
	});

	it('counts the rows past the limit', () => {
		const many = Array.from({ length: ROWS_KEPT }, (_, at) => device(`S${at}`));
		const made = usbTimeline([hive('SYSTEM', many), hive('SOFTWARE', [], [named('S1', 'X')])])!;
		expect(rows(made.text)).toHaveLength(ROWS_KEPT);
		expect(made.left).toBe(1);
	});
});
