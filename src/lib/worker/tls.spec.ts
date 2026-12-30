import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { duplexPair, type Duplex } from 'node:stream';
import { connect, createServer, type SecureVersion } from 'node:tls';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { initSync, pcap_capture, tls_open } from '$lib/wasm/trawl_core';

beforeAll(() => {
	initSync({ module: readFileSync('src/lib/wasm/trawl_core_bg.wasm') });
});

type Sent = { up: boolean; bytes: Buffer };

const psk = Buffer.alloc(32, 7);

/** A real session between Node's own client and server, as the bytes each side put on the wire. */
async function session(version: SecureVersion, ciphers: string, asks: string, answers: string) {
	const sent: Sent[] = [];
	const [near, far] = duplexPair();
	const watch = (side: Duplex, up: boolean) => {
		const write = side.write.bind(side) as (...all: unknown[]) => boolean;
		side.write = ((bytes: Uint8Array, ...rest: unknown[]) => {
			sent.push({ up, bytes: Buffer.from(bytes) });
			return write(bytes, ...rest);
		}) as Duplex['write'];
	};
	watch(near, true);
	watch(far, false);
	const only = { minVersion: version, maxVersion: version, ciphers };
	const server = createServer({ ...only, pskCallback: () => psk }, (socket) => {
		socket.on('data', () => socket.write(answers));
	});
	server.emit('connection', far);
	const client = connect({
		socket: near,
		...only,
		pskCallback: () => ({ psk, identity: 'test' }),
		checkServerIdentity: () => undefined
	});
	const log: Buffer[] = [];
	client.on('keylog', (line) => log.push(line));
	let answer = '';
	client.on('data', (bytes) => (answer += bytes));
	await once(client, 'secureConnect');
	client.write(asks);
	await vi.waitFor(() => expect(answer).toBe(answers));
	const { name } = client.getCipher();
	client.destroy();
	return { sent, log: Buffer.concat(log), name };
}

function pcap(sent: Sent[]): Uint8Array {
	const head = Buffer.alloc(24);
	head.writeUInt32LE(0xa1b2c3d4, 0);
	head.writeUInt16LE(2, 4);
	head.writeUInt16LE(4, 6);
	head.writeUInt32LE(0x40000, 16);
	head.writeUInt32LE(101, 20);
	const next = { up: 1000, down: 5000 };
	const packets = sent.map(({ up, bytes }, at) => {
		const frame = Buffer.alloc(16 + 40);
		frame.writeUInt32LE(at, 0);
		frame.writeUInt32LE(40 + bytes.length, 8);
		frame.writeUInt32LE(40 + bytes.length, 12);
		frame[16] = 0x45;
		frame.writeUInt16BE(40 + bytes.length, 18);
		frame.set([64, 6], 24);
		frame.set(up ? [10, 0, 0, 1, 10, 0, 0, 2] : [10, 0, 0, 2, 10, 0, 0, 1], 28);
		frame.writeUInt16BE(up ? 40000 : 443, 36);
		frame.writeUInt16BE(up ? 443 : 40000, 38);
		const side = up ? 'up' : 'down';
		frame.writeUInt32BE(next[side], 40);
		next[side] += bytes.length;
		frame.set([0x50, 0x18], 48);
		return Buffer.concat([frame, bytes]);
	});
	return new Uint8Array(Buffer.concat([head, ...packets]));
}

describe('sessions made by a real TLS library', () => {
	it.each([
		['TLSv1.3', 'TLS_AES_128_GCM_SHA256'],
		['TLSv1.3', 'TLS_CHACHA20_POLY1305_SHA256'],
		['TLSv1.2', 'PSK-AES128-GCM-SHA256'],
		['TLSv1.2', 'PSK-AES256-GCM-SHA384'],
		['TLSv1.2', 'ECDHE-PSK-CHACHA20-POLY1305']
	] as const)('opens %s with %s', async (version, cipher) => {
		// Longer than one record holds, so more than one has to open.
		const answers = `HTTP/1.1 200 OK\r\n\r\n${'a page '.repeat(3000)}flag{made_by_node}`;
		const asks = 'GET /made HTTP/1.1\r\nHost: test\r\n\r\n';
		const { sent, log, name } = await session(version, cipher, asks, answers);
		expect(name).toBe(cipher);
		const capture = pcap(sent);
		expect(Buffer.from(capture).includes('GET /made')).toBe(false);

		const found = tls_open(capture, log);
		expect([
			found.keyed(),
			found.opened(),
			found.partial(),
			found.unread(),
			found.capped()
		]).toEqual([1, 1, 0, 0, false]);
		const opened = Buffer.from(found.capture());
		expect(opened.includes(asks)).toBe(true);
		expect(opened.includes('HTTP/1.1 200 OK')).toBe(true);
		const read = JSON.parse(pcap_capture(opened, 'flag') as string);
		expect(read.streams).toHaveLength(2);
		expect(JSON.stringify(read)).toContain('flag{made_by_node}');

		const other = Buffer.from(String(log).replace(/ [\da-f]{64} /g, ` ${'0'.repeat(64)} `));
		expect(tls_open(capture, other).keyed()).toBe(0);
	});
});
