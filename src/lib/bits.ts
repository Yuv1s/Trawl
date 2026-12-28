/** The bytes `bits` places further along, for a file with that many bits put in front of it.
 *  One byte shorter, since the last holds only the start of one. */
export function shiftBack(bytes: Uint8Array, bits: number): Uint8Array {
	const out = new Uint8Array(Math.max(0, bytes.length - 1));
	for (let i = 0; i < out.length; i++) out[i] = (bytes[i] << bits) | (bytes[i + 1] >> (8 - bits));
	return out;
}
