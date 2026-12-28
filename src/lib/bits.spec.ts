import { expect, it } from 'vitest';
import { shiftBack } from './bits';

it('undoes any number of bits put in front', () => {
	const file = [0x89, 0x50, 0x4e, 0x47, 0xff, 0x00];
	const binary = file.map((byte) => byte.toString(2).padStart(8, '0')).join('');
	for (let bits = 1; bits < 8; bits++) {
		const late = `${'1'.repeat(bits)}${binary}`.padEnd(56, '1').match(/.{8}/g)!;
		const bytes = Uint8Array.from(late, (byte) => parseInt(byte, 2));
		expect([...shiftBack(bytes, bits)]).toEqual(file);
	}
});

it('makes nothing of a file too short to hold a byte', () => {
	expect(shiftBack(new Uint8Array(), 1).length).toBe(0);
	expect(shiftBack(new Uint8Array(1), 1).length).toBe(0);
});
