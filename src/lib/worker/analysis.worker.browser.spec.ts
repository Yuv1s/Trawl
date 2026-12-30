import { afterEach, describe, expect, it } from 'vitest';
import { writeupMarkdown } from '$lib/analysis/writeup';
import { encodePng, pngChunk } from '$lib/pixels/png-encode';
import AnalysisWorker from './analysis.worker?worker';
import { readSet } from './batch';
import {
	ascii,
	concat,
	deflated,
	littleEndian,
	locked,
	noise,
	packed,
	type Put,
	zipFile
} from './fixtures';
import type { AnalysisRequest, AnalysisResponse, NestedArtifact } from './protocol';

const COVER_FOLDER = '../../../trawl-core/src/steghide/';
const COVERS = import.meta.glob<string>('../../../trawl-core/src/steghide/*.{jpg,bmp,wav,au}', {
	query: '?url',
	import: 'default',
	eager: true
});

const WIDTH = 8;
const HEIGHT = 16;
const HEIGHT_OFFSET = 20;

function pngWithFalseHeight(): Uint8Array {
	const png = encodePng(WIDTH, HEIGHT, 2, new Uint8Array(WIDTH * HEIGHT * 3).fill(120));
	new DataView(png.buffer, png.byteOffset).setUint32(HEIGHT_OFFSET, HEIGHT / 2);
	return png;
}

/** A TLS 1.2 connection Node made with a made-up key, then its key log sent to port 9000. */
const SEALED =
	'1MOyoQIABAAAAAAAAAAAAAAABABlAAAAAAAAAAAAAACbAAAAmwAAAEUAAJsAAAAAQAYAAAoAAAEKAAACnEABuwAAA+gAAAAAUBgAAAAAAAAWAwEAbgEAAGoDAz9YBDI5uRYVJsMDp5jQ7VgfsWD9PH/8+Hd0CDn1CGSWAAACAKgBAAA//wEAAQAAIwAAABYAAAAXAAAADQAqACgEAwUDBgMIBwgICAkICggLCAQIBQgGBAEFAQYBAwMDAQMCBAIFAgYCAQAAAAAAAABvAAAAbwAAAEUAAG8AAAAAQAYAAAoAAAIKAAABAbucQAAAA+gAAAAAUBgAAAAAAAAWAwMAOQIAADUDA5ihNqCFLdineTS2zAOw122Xl5iwsjF+Rr+0X313+2WeAACoAAAN/wEAAQAAIwAAABcAABYDAwAEDgAAAAIAAAAAAAAAZwAAAGcAAABFAABnAAAAAEAGAAAKAAABCgAAApxAAbsAAARbAAAAAFAYAAAAAAAAFgMDAAcQAAADAAF0FAMDAAEBFgMDACg8pgp9/TiagWddpeQDX6JgaNOKVm+rfOLrt0DtmegjUJTvq3OAAPFgAwAAAAAAAAA6AQAAOgEAAEUAAToAAAAAQAYAAAoAAAIKAAABAbucQAAABC8AAAAAUBgAAAAAAAAWAwMA2gQAANYAABwgANCmc5lN/kPTzSbQBqLv938d4KQ13KQAKTqV0iFr8qZwyUJkp8C/sHzREFOt/2Zji44OQi4xasplGellW/1uSwe04lm3QxPvnjPfBQnbndmrTJ7psdx8HALB06Egnek+v20O5nlTSpixNDfnQk+7k9JpUabX1742/+F/Lkhq75nouSSXPAlp+bReZVIwmZuwXK4FlIwAytH/m1iNaB/gzV+aEGOeDuaxAO1Xkf1Vl2JQt37K+Fvq0R33d3O7hGa+gxB+1sVsdoQXrfe0CJnZBa35FAMDAAEBFgMDACjsXuqD5YSW4YvD42aFzZTHMx5BGvUwRI1LlcVPUZb2roP7Ldd1ZMXOBAAAAAAAAABnAAAAZwAAAEUAAGcAAAAAQAYAAAoAAAEKAAACnEABuwAABJoAAAAAUBgAAAAAAAAXAwMAOjymCn39OJqCy7jBqZ9PxKtd5YEOLfxj/PY3wd1P+HJbA0xEca+Hn+I8Svaqc4vjFxuo+hsx3JHCoAgFAAAAAAAAAH4AAAB+AAAARQAAfgAAAABABgAACgAAAgoAAAEBu5xAAAAFQQAAAABQGAAAAAAAABcDAwBR7F7qg+WEluJD4dH3LizxUeR6odfEPHgi+6SbwqC9ODdeypS43ZvpYcvBSb5UNomKriRmbgY6BFy+Jioje7Ry4672y6ZJ9/n17AkglzMlw8I/BgAAAAAAAADYAAAA2AAAAEUAANgAAAAAQAYAAAoAAAEKAAACnEAjKAAAA+gAAAAAUBgAAAAAAABDTElFTlRfUkFORE9NIDNmNTgwNDMyMzliOTE2MTUyNmMzMDNhNzk4ZDBlZDU4MWZiMTYwZmQzYzdmZmNmODc3NzQwODM5ZjUwODY0OTYgMDk1YWE5NDQ5OWIzNmI4NmY0YjNkMzk3MWEwZDNjYWVkNzhmNjE2Y2YyZjI0OTZjYWNlOWY0ZDI1N2YyZjQwYmM5ODI5NDM1YWFmNWE5OWQ3Yjc5ODM4NzBlZjZhNDY2Cg==';

describe('the analysis worker', () => {
	let worker: Worker;

	function send(request: AnalysisRequest): Promise<AnalysisResponse> {
		return new Promise((resolve, reject) => {
			worker.onerror = (event) => reject(new Error(event.message));
			worker.onmessage = (event: MessageEvent<AnalysisResponse>) => resolve(event.data);
			worker.postMessage(request);
		});
	}

	/** Sends every request at once and waits for an answer to each. */
	function answers(...requests: AnalysisRequest[]): Promise<AnalysisResponse[]> {
		return new Promise((resolve, reject) => {
			const got: AnalysisResponse[] = [];
			worker.onerror = (event) => reject(new Error(event.message));
			worker.onmessage = (event: MessageEvent<AnalysisResponse>) => {
				got.push(event.data);
				if (got.length === requests.length) resolve(got);
			};
			for (const request of requests) worker.postMessage(request);
		});
	}

	const png = () =>
		encodePng(WIDTH, HEIGHT, 2, new Uint8Array(WIDTH * HEIGHT * 3).fill(120)).slice().buffer;

	afterEach(() => worker.terminate());

	it('answers a plane request sent mid-analysis after the analysis', async () => {
		worker = new AnalysisWorker();

		const [first, second] = await answers(
			{ kind: 'analyse', id: 1, name: 'a.png', bytes: png(), flagTags: '' },
			{ kind: 'plane', id: 1, channel: 0, bit: 0 }
		);

		expect(first.status).toBe('ok');
		expect(second.status).toBe('plane');
	});

	it('answers the request after one that throws', async () => {
		worker = new AnalysisWorker();
		const text = new TextEncoder().encode('no pixels here').buffer;

		const [analysed, plane, peeled] = await answers(
			{ kind: 'analyse', id: 1, name: 'a.txt', bytes: text, flagTags: '' },
			{ kind: 'plane', id: 1, channel: 0, bit: 0 },
			{ kind: 'peel', id: 2, text: 'aGVsbG8=', flagTags: '' }
		);

		expect(analysed.status).toBe('ok');
		expect(plane).toMatchObject({ id: 1, status: 'error', detail: 'No decoded image is loaded.' });
		expect(peeled).toMatchObject({ id: 2, status: 'peel' });
	});

	it('will not read the file it holds for a request from an earlier analysis', async () => {
		worker = new AnalysisWorker();

		const replies = await answers(
			{ kind: 'analyse', id: 1, name: 'a.png', bytes: png(), flagTags: '' },
			{ kind: 'analyse', id: 2, name: 'b.png', bytes: png(), flagTags: '' },
			{ kind: 'plane', id: 1, channel: 0, bit: 0 },
			{ kind: 'patchIhdr', id: 1, name: 'a.png', width: 1, height: 1 },
			{ kind: 'plane', id: 2, channel: 0, bit: 0 }
		);

		expect(replies.map((r) => `${r.id} ${r.status}`)).toEqual([
			'1 ok',
			'2 ok',
			'1 stale',
			'1 stale',
			'2 plane'
		]);
	});

	it('repairs a PNG whose header lies about its height, then reads it cleanly', async () => {
		worker = new AnalysisWorker();
		const broken = pngWithFalseHeight();

		const first = await send({
			kind: 'analyse',
			id: 1,
			name: 'cut.png',
			bytes: broken.slice().buffer,
			flagTags: ''
		});
		if (first.status !== 'ok') throw new Error(`analysis failed: ${JSON.stringify(first)}`);
		const repair = first.structure?.ihdrRepair;
		expect(repair?.recoveredHeight).toBe(HEIGHT);

		const patched = await send({
			kind: 'patchIhdr',
			id: 1,
			name: 'cut.png',
			width: repair!.recoveredWidth,
			height: repair!.recoveredHeight
		});
		if (patched.status !== 'patched') throw new Error(`patch failed: ${JSON.stringify(patched)}`);
		expect(new DataView(patched.bytes.buffer).getUint32(HEIGHT_OFFSET)).toBe(HEIGHT);

		const second = await send({
			kind: 'analyse',
			id: 3,
			name: 'cut.png',
			bytes: patched.bytes.slice().buffer,
			flagTags: ''
		});
		if (second.status !== 'ok') throw new Error(`reanalysis failed: ${JSON.stringify(second)}`);
		expect(second.structure?.chunks.every((chunk) => chunk.crcOk)).toBe(true);
		expect(second.structure?.ihdrRepair).toBeNull();
	});

	it('brings back the rows a BMP header leaves out', async () => {
		worker = new AnalysisWorker();
		const width = 40;
		const bmp = new Uint8Array(54 + 120 * 5).fill(90);
		bmp.fill(0, 0, 54);
		bmp.set([0x42, 0x4d]);
		const header = new DataView(bmp.buffer);
		header.setUint32(2, bmp.length, true);
		header.setUint32(10, 54, true);
		header.setUint32(14, 40, true);
		header.setInt32(18, width, true);
		header.setInt32(22, 3, true);
		header.setUint16(26, 1, true);
		header.setUint16(28, 24, true);
		const analyse = (id: number, bytes: Uint8Array) =>
			send({ kind: 'analyse', id, name: 'a.bmp', bytes: bytes.slice().buffer, flagTags: '' });

		const first = await analyse(1, bmp);
		if (first.status !== 'ok') throw new Error(`analysis failed: ${JSON.stringify(first)}`);
		expect(first.wall?.height).toBe(3);
		expect(first.hiddenRows).toEqual({ declared: 3, held: 5 });

		const patched = await send({ kind: 'patchIhdr', id: 1, name: 'a.bmp', width, height: 5 });
		if (patched.status !== 'patched') throw new Error(`patch failed: ${JSON.stringify(patched)}`);

		const second = await analyse(3, patched.bytes);
		if (second.status !== 'ok') throw new Error(`reanalysis failed: ${JSON.stringify(second)}`);
		expect(second.wall?.height).toBe(5);
		expect(second.hiddenRows).toBeNull();
	});

	it('reads the pixels of a PNG too big for the budget a nested file gets', async () => {
		worker = new AnalysisWorker();
		const side = 1000;
		const png = encodePng(side, side, 2, new Uint8Array(side * side * 3).fill(90));

		const response = await send({
			kind: 'analyse',
			id: 1,
			name: 'big.png',
			bytes: png.slice().buffer,
			flagTags: ''
		});
		if (response.status !== 'ok') throw new Error(`analysis failed: ${JSON.stringify(response)}`);

		expect(response.pixelError).toBeNull();
		expect(response.sweep).not.toBeNull();
	});

	it('answers a patch with no file loaded as stale instead of analysing nothing', async () => {
		worker = new AnalysisWorker();

		const response = await send({ kind: 'patchIhdr', id: 1, name: 'x', width: 1, height: 1 });

		expect(response.status).toBe('stale');
	});

	it('reads a flag out of a deleted database row, cell by cell', async () => {
		worker = new AnalysisWorker();
		const bytes = await (await fetch('/samples/databases/app.sqlite')).arrayBuffer();

		const response = await send({
			kind: 'analyse',
			id: 1,
			name: 'app.sqlite',
			bytes,
			flagTags: 'flag'
		});
		if (response.status !== 'ok') throw new Error(`analysis failed: ${JSON.stringify(response)}`);

		expect(response.sqlite?.flags).toContainEqual({
			text: 'flag{deleted_rows_never_left}',
			table: 'members',
			deleted: true
		});
	});
});

const REAL = 'flag{the_real_one}';

const hex = (bytes: Uint8Array) =>
	Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');

const IEND_LENGTH = 12;

function withChunks(png: Uint8Array, ...chunks: Uint8Array[]): Uint8Array<ArrayBuffer> {
	const end = png.length - IEND_LENGTH;
	return concat(png.subarray(0, end), ...chunks, png.subarray(end));
}

const plainPng = () => encodePng(1, 1, 2, new Uint8Array(3).fill(0x40));

/** The first IDAT sits straight after the signature and the header. */
const IDAT_AT = 33;

function withIdat(png: Uint8Array, change: (idat: Uint8Array) => Uint8Array): Uint8Array {
	const length = new DataView(png.buffer, png.byteOffset).getUint32(IDAT_AT);
	const idat = png.subarray(IDAT_AT + 8, IDAT_AT + 8 + length);
	return concat(
		png.subarray(0, IDAT_AT),
		pngChunk('IDAT', change(idat)),
		png.subarray(IDAT_AT + 12 + length)
	);
}

/** A PNG whose red, green and blue low bits spell `text`, most significant bit first. */
function lsbPng(text: string | Uint8Array, width = 32, height = 32): Uint8Array<ArrayBuffer> {
	const bytes = typeof text === 'string' ? ascii(text) : text;
	const bits = Array.from(bytes).flatMap((byte) =>
		Array.from({ length: 8 }, (_, bit) => (byte >> (7 - bit)) & 1)
	);
	const pixels = new Uint8Array(width * height * 3).map((_, i) => 0x40 | (bits[i] ?? 0));
	return encodePng(width, height, 2, pixels);
}

/**
 * One row of pixels where every sweep combination reads a run of varied text: each gets a
 * stretch of its own, spelled in its channels, its bit and its order. One row reads the same
 * by column as by row.
 */
function everyCombination(): Uint8Array<ArrayBuffer> {
	const sets = [[0, 1, 2], [2, 1, 0], [0], [1], [2]];
	const combinations = sets.flatMap((set) =>
		[0, 1, 2].flatMap((bit) => [true, false].map((msbFirst) => ({ set, bit, msbFirst })))
	);
	const stretch = 192;
	const text = Array.from(ascii('abcdefghijklmnopqrstuvwx'));
	const pixels = new Uint8Array(combinations.length * stretch * 3).fill(0x40);
	combinations.forEach(({ set, bit, msbFirst }, k) => {
		const bits = text.flatMap((byte) =>
			Array.from({ length: 8 }, (_, i) => (byte >> (msbFirst ? 7 - i : i)) & 1)
		);
		bits.forEach((value, i) => {
			const sample = (k * stretch + Math.floor(i / set.length)) * 3 + set[i % set.length];
			pixels[sample] = (pixels[sample] & ~(1 << bit)) | (value << bit);
		});
	});
	return encodePng(combinations.length * stretch, 1, 2, pixels);
}

function pdfFile(...objects: Uint8Array[]): Uint8Array<ArrayBuffer> {
	return concat(ascii('%PDF-1.7\n'), ...objects, ascii('trailer<</Size 1>>\n%%EOF\n'));
}

function pdfStream(number: number, filter: string, stream: Uint8Array): Uint8Array<ArrayBuffer> {
	return concat(
		ascii(`${number} 0 obj\n<</Length ${stream.length}/Filter${filter}>>\nstream\n`),
		stream,
		ascii('\nendstream\nendobj\n')
	);
}

/** A GIF of this many one-pixel frames. */
function gifFile(frames: number): Uint8Array<ArrayBuffer> {
	const frame = Uint8Array.of(0x2c, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 0x01, 0);
	return concat(
		ascii('GIF89a'),
		Uint8Array.of(1, 0, 1, 0, 0x80, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff),
		...Array.from({ length: frames }, () => frame),
		Uint8Array.of(0x3b)
	);
}

/** A WAV of one 32-bit sample, in the format this tag names. */
function wavFile(tag: number): Uint8Array<ArrayBuffer> {
	const format = littleEndian([2, tag], [2, 1], [4, 8000], [4, 32000], [2, 4], [2, 32]);
	const body = concat(
		ascii('WAVEfmt '),
		littleEndian([4, format.length]),
		format,
		ascii('data'),
		littleEndian([4, 4], [4, 0])
	);
	return concat(ascii('RIFF'), littleEndian([4, body.length]), body);
}

const PCAP_HEADER = concat(
	Uint8Array.of(0xd4, 0xc3, 0xb2, 0xa1),
	littleEndian([2, 2], [2, 4], [4, 0], [4, 0], [4, 65535], [4, 1])
);

/** A capture of this many connections, one TCP segment each, every one carrying a flag. */
function captureOfFlags(connections: number): Uint8Array<ArrayBuffer> {
	const records = Array.from({ length: connections }, (_, i) => {
		const payload = ascii(`flag{stream_${i}}`);
		const ip = 40 + payload.length;
		return concat(
			littleEndian([4, i], [4, 0], [4, 14 + ip], [4, 14 + ip]),
			new Uint8Array(12),
			Uint8Array.of(0x08, 0x00, 0x45, 0, ip >> 8, ip & 0xff, 0, 0, 0, 0, 64, 6, 0, 0),
			Uint8Array.of(10, 0, 0, 1, 10, 0, 0, 2),
			Uint8Array.of(i >> 8, i & 0xff, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0, 0, 0, 0, 0, 0),
			payload
		);
	});
	return concat(PCAP_HEADER, ...records);
}

/** A Linux USB capture of what each device's first interrupt endpoint reported. */
function usbCapture(...reports: [device: number, report: number[]][]): Uint8Array<ArrayBuffer> {
	const header = PCAP_HEADER.slice();
	header[20] = 220;
	const records = reports.map(([device, report]) => {
		const usb = new Uint8Array(64);
		usb.set([0x43, 1, 0x81, device, 1, 0], 8);
		usb[36] = report.length;
		const length = usb.length + report.length;
		return concat(
			littleEndian([4, 0], [4, 0], [4, length], [4, length]),
			usb,
			Uint8Array.from(report)
		);
	});
	return concat(header, ...records);
}

/** The reports of a keyboard typing lowercase letters and braces, each key let go again. */
function typing(device: number, text: string): [number, number[]][] {
	return [...text].flatMap((c): [number, number[]][] => {
		const brace = '{}'.indexOf(c);
		const key = brace < 0 ? c.charCodeAt(0) - 97 + 4 : 0x2f + brace;
		return [
			[device, [brace < 0 ? 0 : 2, 0, key, 0, 0, 0, 0, 0]],
			[device, new Array(8).fill(0)]
		];
	});
}

/** A capture of one connection, where this many TCP segments each give the same bytes a new value. */
function captureArguing(segments: number): Uint8Array<ArrayBuffer> {
	const payloadLength = 8;
	const ip = 40 + payloadLength;
	const record = concat(
		littleEndian([4, 0], [4, 0], [4, 14 + ip], [4, 14 + ip]),
		new Uint8Array(12),
		Uint8Array.of(0x08, 0x00, 0x45, 0, ip >> 8, ip & 0xff, 0, 0, 0, 0, 64, 6, 0, 0),
		Uint8Array.of(10, 0, 0, 1, 10, 0, 0, 2),
		Uint8Array.of(0, 80, 0, 81, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0, 0, 0, 0, 0, 0),
		new Uint8Array(payloadLength)
	);
	const payload = new DataView(record.buffer, record.length - payloadLength);

	const out = new Uint8Array(PCAP_HEADER.length + record.length * segments);
	out.set(PCAP_HEADER);
	for (let i = 0; i < segments; i++) {
		payload.setUint32(0, i);
		out.set(record, PCAP_HEADER.length + i * record.length);
	}
	return out;
}

/** A capture of one TCP direction, these payloads its segments in turn, from `seq` onward. */
function captureOf(...segments: [seq: number, payload: Uint8Array][]): Uint8Array<ArrayBuffer> {
	const records = segments.map(([seq, payload]) => {
		const ip = 40 + payload.length;
		return concat(
			littleEndian([4, 0], [4, 0], [4, 14 + ip], [4, 14 + ip]),
			new Uint8Array(12),
			Uint8Array.of(0x08, 0x00, 0x45, 0, ip >> 8, ip & 0xff, 0, 0, 0, 0, 64, 6, 0, 0),
			Uint8Array.of(10, 0, 0, 1, 10, 0, 0, 2),
			Uint8Array.of(
				0x11,
				0x5c,
				0,
				80,
				seq >>> 24,
				(seq >> 16) & 0xff,
				(seq >> 8) & 0xff,
				seq & 0xff
			),
			Uint8Array.of(0, 0, 0, 0, 0x50, 0x18, 0, 0, 0, 0, 0, 0),
			payload
		);
	});
	return concat(PCAP_HEADER, ...records);
}

const DB_PAGE = 512;

/** A database of one table, t(a), whose only row is this cell, then these overflow pages. */
function database(cell: Uint8Array, ...overflow: Uint8Array[]): Uint8Array<ArrayBuffer> {
	const size = DB_PAGE;
	const leaf = (head: number, cell: Uint8Array) => {
		const page = new Uint8Array(size);
		const at = size - cell.length;
		page.set(cell, at);
		page[head] = 0x0d;
		page[head + 4] = 1;
		page.set([at >> 8, at & 0xff], head + 5);
		page.set([at >> 8, at & 0xff], head + 8);
		return page;
	};

	const schema = concat(
		Uint8Array.of(31, 1, 6, 23, 15, 15, 1, 47),
		ascii('tablett\x02CREATE TABLE t(a)')
	);

	const first = leaf(100, schema);
	first.set(ascii('SQLite format 3\0'));
	first.set([size >> 8, size & 0xff, 1, 1, 0, 64, 32, 32], 16);
	first.set([0, 0, 0, 2 + overflow.length], 28);
	first.set([0, 0, 0, 1], 56);
	return concat(first, leaf(0, cell), ...overflow);
}

/** A database of one table whose only row runs on to an overflow page that is not there. */
function databaseCutShort(): Uint8Array<ArrayBuffer> {
	// A record of 1000 bytes, 39 of them here, and then no page for the rest to be on.
	return database(concat(Uint8Array.of(0x87, 0x68, 1, 3, 0x8f, 0x57), new Uint8Array(40)));
}

/** A database whose only row is a blob of more than a page, run on across overflow pages. */
function databaseHolding(blob: Uint8Array): Uint8Array<ArrayBuffer> {
	const varint = (value: number) =>
		value < 128 ? Uint8Array.of(value) : Uint8Array.of(0x80 | (value >> 7), value & 0x7f);
	const type = varint(blob.length * 2 + 12);
	const payload = concat(Uint8Array.of(1 + type.length), type, blob);
	// How SQLite splits a record on a 512-byte page: 39 bytes kept, or more when the rest
	// then fills its overflow pages exactly.
	const room = DB_PAGE - 4;
	const fitted = 39 + ((payload.length - 39) % room);
	const kept = fitted <= DB_PAGE - 35 ? fitted : 39;
	const rest = payload.subarray(kept);
	const pages: Uint8Array[] = [];
	for (let at = 0; at < rest.length; at += room) {
		const page = new Uint8Array(DB_PAGE);
		new DataView(page.buffer).setUint32(0, at + room < rest.length ? 4 + pages.length : 0);
		page.set(rest.subarray(at, at + room), 4);
		pages.push(page);
	}
	const cell = concat(
		varint(payload.length),
		Uint8Array.of(1),
		payload.subarray(0, kept),
		Uint8Array.of(0, 0, 0, 3)
	);
	return database(cell, ...pages);
}

/** One run of bytes, over and over. */
function repeated(run: Uint8Array, times: number): Uint8Array<ArrayBuffer> {
	return new Uint8Array(run.length * times).map((_, i) => run[i % run.length]);
}

const base64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));

function everyNode(artifacts: NestedArtifact[]): NestedArtifact[] {
	return artifacts.flatMap((artifact) => [artifact, ...everyNode(artifact.children)]);
}

/** Characters the nested result sends, across every string in it. */
function sentCharacters(artifacts: NestedArtifact[]): number {
	return everyNode(artifacts).reduce(
		(total, node) =>
			total +
			node.name.length +
			(node.reason?.length ?? 0) +
			(node.damage?.length ?? 0) +
			(node.format?.length ?? 0) +
			node.findings.reduce(
				(sum, f) => sum + f.text.length + f.detector.length + f.origin.length + f.reason.length,
				0
			),
		0
	);
}

function allFindings(artifacts: NestedArtifact[]): string[] {
	return artifacts.flatMap((artifact) => [
		...artifact.findings.map((finding) => finding.text),
		...allFindings(artifact.children)
	]);
}

const MEBIBYTE = 1 << 20;
const FILLED = new Uint8Array(MEBIBYTE - 1).fill(0xff);

describe('a file built to get in the way', () => {
	let worker: Worker | undefined;

	function send(request: AnalysisRequest): Promise<AnalysisResponse> {
		const running = (worker ??= new AnalysisWorker());
		return new Promise((resolve, reject) => {
			running.onerror = (event) => reject(new Error(event.message));
			running.onmessage = (event: MessageEvent<AnalysisResponse>) => resolve(event.data);
			running.postMessage(request);
		});
	}

	async function analyse(bytes: Uint8Array, flagTags = 'flag') {
		const response = await send({
			kind: 'analyse',
			id: 1,
			name: 'file',
			bytes: bytes.slice().buffer,
			flagTags
		});
		if (response.status !== 'ok') throw new Error(`analysis failed: ${JSON.stringify(response)}`);
		return response;
	}

	afterEach(() => {
		worker?.terminate();
		worker = undefined;
	});

	it(
		'keeps its flags when compressed chunks ask for more than a tab holds, and says what it left',
		{ timeout: 60_000 },
		async () => {
			const bomb = pngChunk('zTXt', concat(ascii('k\0\0'), await deflated(FILLED)));
			const early = await deflated(ascii('flag{inside_a_chunk}'));
			const file = withChunks(
				plainPng(),
				pngChunk('tEXt', ascii(`c\0${REAL}`)),
				pngChunk('zTXt', concat(ascii('k\0\0'), early)),
				...Array.from({ length: 530 }, () => bomb)
			);
			expect(file.length).toBeLessThan(MEBIBYTE);

			const response = await analyse(file);

			const flags = response.structure?.flags.map((flag) => flag.text);
			expect(flags).toContain(REAL);
			expect(flags).toContain('flag{inside_a_chunk}');

			expect(response.notes?.join(' ')).toMatch(/\d+ compressed streams were not opened/);
			expect(response.structure?.text.some((chunk) => chunk.error?.includes('budget'))).toBe(true);

			// What reached the page is the start of each, and no more than the budget.
			const kept = response.structure?.text.reduce((total, chunk) => total + chunk.text.length, 0);
			expect(kept).toBeLessThanOrEqual(17 * MEBIBYTE);
		}
	);

	it(
		'keeps the flags of a PDF whose streams ask for more than a tab holds',
		{ timeout: 60_000 },
		async () => {
			const bomb = await deflated(FILLED);
			const file = pdfFile(
				pdfStream(1, '/FlateDecode', await deflated(ascii(`BT ${REAL} ET`))),
				...Array.from({ length: 900 }, (_, i) => pdfStream(i + 2, '/FlateDecode', bomb))
			);
			expect(file.length).toBeLessThan(MEBIBYTE);

			const response = await analyse(file);

			expect(response.pdf?.objects[0].flags).toContain(REAL);
			expect(response.notes?.join(' ')).toMatch(/\d+ compressed streams were not opened/);
			expect(response.pdf?.objects.at(-1)?.stream?.error).toContain('budget');
		}
	);

	it('says what it left unopened inside a nested file as well', { timeout: 60_000 }, async () => {
		const bomb = pngChunk('zTXt', concat(ascii('k\0\0'), await deflated(FILLED)));
		const nested = withChunks(plainPng(), ...Array.from({ length: 530 }, () => bomb));

		const response = await analyse(zipFile([{ name: 'bombs.png', data: nested }]));

		expect(response.nested?.roots[0].status).toBe('analysed');
		expect(response.notes?.join(' ')).toMatch(/\d+ compressed streams were not opened/);
	});

	describe('with a file behind an entry that claims to cover it', () => {
		const hidden = lsbPng(REAL);

		it.each([
			['a stream that cannot be read', async () => noise(16, 3)],
			['a stream that ends straight away', async () => deflated(ascii('x'), 'deflate-raw')]
		])('still carves it past %s', async (_, stream) => {
			const packed = await stream();
			const response = await analyse(
				zipFile([{ name: 'cover.bin', data: concat(packed, hidden), method: 8, size: 1 }])
			);

			expect(allFindings(response.nested?.roots ?? [])).toContain(REAL);
		});

		it('reads it through the entry when the entry really holds it', async () => {
			const response = await analyse(zipFile([{ name: 'plain.bin', data: hidden }]));

			const entry = response.nested?.roots.find((child) => child.name === 'plain.bin');
			expect(entry?.status).toBe('analysed');
			expect(response.nested?.roots.filter((child) => child.source === 'carved')).toEqual([]);
			expect(allFindings(entry ? [entry] : [])).toContain(REAL);
		});
	});

	it(
		'does not take a real file for a duplicate of a decoy with the same head, tail and length',
		{ timeout: 30_000 },
		async () => {
			const inner = (flag: string) =>
				zipFile([{ name: 'a.txt', data: concat(new Uint8Array(80).fill(0x20), ascii(flag)) }]);
			const decoy = inner('flag{only_the_decoy}');
			const real = inner('flag{the_real__one}!');
			expect(decoy.length).toBe(real.length);
			expect(decoy.subarray(0, 64)).toEqual(real.subarray(0, 64));
			expect(decoy.subarray(-64)).toEqual(real.subarray(-64));

			const response = await analyse(
				zipFile([await packed('one.zip', decoy), await packed('two.zip', real)])
			);

			const two = response.nested?.roots.find((child) => child.name === 'two.zip');
			expect(two?.status).toBe('analysed');
			expect(allFindings(two ? [two] : [])).toContain('flag{the_real__one}');
		}
	);

	describe('with damaged pixel data', () => {
		const good = lsbPng(REAL);

		it.each([
			['a byte after the zlib stream', (idat: Uint8Array) => concat(idat, ascii('x'))],
			[
				'a wrong Adler-32',
				(idat: Uint8Array) => {
					const wrong = idat.slice();
					wrong[wrong.length - 1] ^= 1;
					return wrong;
				}
			],
			['the end cut off', (idat: Uint8Array) => idat.subarray(0, idat.length - 8)]
		])('still reads the pixels with %s, and says so', async (_, damage) => {
			const response = await analyse(withIdat(good, damage));

			expect(response.pixelError).toBeNull();
			expect(response.sweep?.candidates.flatMap((candidate) => candidate.flags)).toContain(REAL);
			expect(response.notes?.join(' ')).toMatch(/image data/);
		});

		it('says nothing about pixel data that is whole', async () => {
			const response = await analyse(good);

			expect(response.sweep?.candidates.flatMap((candidate) => candidate.flags)).toContain(REAL);
			expect(response.notes).toEqual([]);
		});

		it('reports the rows it reached when the stream stops early', async () => {
			const half = withIdat(good, (idat) => idat.subarray(0, Math.floor(idat.length / 2)));

			const response = await analyse(half);

			expect(response.pixelError).toBeNull();
			expect(response.sweep?.candidates.flatMap((candidate) => candidate.flags)).toContain(REAL);
			expect(response.notes?.join(' ')).toMatch(/read \d+ of 32 rows/);
		});
	});

	it('keeps what a damaged compressed chunk gave, with what went wrong', async () => {
		const stream = await deflated(ascii(`the flag is ${REAL} ok`));
		const wrong = stream.slice();
		wrong[wrong.length - 1] ^= 1;

		for (const [damaged, says] of [
			[concat(stream, ascii('x')), '1 byte follows the end of the stream'],
			[wrong, 'Adler-32'],
			[stream.subarray(0, stream.length - 4), 'ends before its Adler-32']
		] as const) {
			const response = await analyse(
				withChunks(plainPng(), pngChunk('zTXt', concat(ascii('a\0\0'), damaged)))
			);

			expect(response.structure?.flags.map((flag) => flag.text)).toContain(REAL);
			expect(response.structure?.text[0].error).toContain(says);
			expect(response.structure?.text[0].text).toContain(REAL);
		}
	});

	describe('with a ZIP that lies', () => {
		const text = ascii(`aaaa ${REAL} bbbb `.repeat(3));

		it.each([
			['zero', 0, 0],
			['0xffffffff', 0xffffffff, 0xffffffff],
			['two mebibytes once opened', null, 2 << 20]
		])('opens an entry whose local header says its sizes are %s', async (_, stored, opened) => {
			const data = await deflated(text, 'deflate-raw');
			const response = await analyse(
				zipFile([
					{
						name: 'x.txt',
						data,
						method: 8,
						size: text.length,
						local: [stored ?? data.length, opened]
					}
				])
			);

			const entry = response.zip?.entries[0];
			expect(entry?.flags).toContain(REAL);
			expect(entry?.compressed).toBe(data.length);
			expect(entry?.uncompressed).toBe(text.length);
		});

		it('opens an entry both descriptions call zero bytes stored', async () => {
			const data = await deflated(text, 'deflate-raw');
			const response = await analyse(
				zipFile([{ name: 'x.txt', data, method: 8, size: text.length, stored: 0 }])
			);

			expect(response.zip?.entries[0].flags).toContain(REAL);
		});

		it(
			'charges entries for what they hold rather than what they declare',
			{ timeout: 30_000 },
			async () => {
				const response = await analyse(
					zipFile([
						...Array.from({ length: 8 }, (_, i) => ({
							name: `tiny${i}`,
							data: ascii(`entry ${i}`),
							size: MEBIBYTE
						})),
						{ name: 'real.txt', data: ascii(`entry ${REAL}`) }
					])
				);

				const real = response.nested?.roots.find((child) => child.name === 'real.txt');
				expect(real?.status).toBe('analysed');
				expect(allFindings(real ? [real] : [])).toContain(REAL);
				expect(response.nested?.expandedBytes).toBeLessThan(1024);
				expect(response.nested?.capped).toBe(false);
			}
		);

		it('does not charge for a file it has already read', { timeout: 60_000 }, async () => {
			const bomb = await deflated(FILLED, 'deflate-raw');
			const response = await analyse(
				zipFile([
					...Array.from({ length: 96 }, (_, i) => ({
						name: `copy${i}`,
						data: bomb,
						method: 8 as const,
						size: FILLED.length
					})),
					{ name: 'real.txt', data: ascii(`entry ${REAL}`) }
				])
			);

			const roots = response.nested?.roots ?? [];
			expect(roots.filter((child) => child.reason?.startsWith('duplicate of')).length).toBe(95);
			expect(response.nested?.expandedBytes).toBeLessThan(2 * MEBIBYTE);

			const real = roots.find((child) => child.name === 'real.txt');
			expect(real?.status).toBe('analysed');
			expect(allFindings(real ? [real] : [])).toContain(REAL);
		});

		it('opens entries well past the fortieth', { timeout: 30_000 }, async () => {
			const response = await analyse(
				zipFile(
					Array.from({ length: 64 }, (_, i) => ({
						name: `f${i}`,
						data: ascii(i === 63 ? REAL : `entry number ${i}`)
					}))
				)
			);

			expect(response.nested?.analysed).toBe(64);
			expect(allFindings(response.nested?.roots ?? [])).toContain(REAL);
		});

		it('says on an entry why it was not opened', { timeout: 60_000 }, async () => {
			const bomb = await deflated(FILLED, 'deflate-raw');
			const response = await analyse(
				zipFile(
					Array.from({ length: 140 }, (_, i) => ({
						name: `b${i}`,
						data: bomb,
						method: 8 as const,
						size: FILLED.length
					}))
				)
			);

			const unopened = response.zip?.entries.filter((entry) => entry.notOpened) ?? [];
			expect(unopened.length).toBeGreaterThan(0);
			expect(unopened[0].notOpened).toContain('budget');
			expect(response.notes?.join(' ')).toMatch(/\d+ compressed streams? (was|were) not opened/);
		});
	});

	describe('with decoys', () => {
		const DECOYS = 'abc{aaaa}\n'.repeat(10_000);

		it('finds a flag behind ten thousand other shapes in a compressed entry', async () => {
			const held = ascii(`${DECOYS}${REAL}`);
			const response = await analyse(
				zipFile([
					{
						name: 'a.txt',
						data: await deflated(held, 'deflate-raw'),
						method: 8,
						size: held.length
					}
				])
			);

			expect(response.zip?.entries[0].flags).toContain(REAL);
		});

		it('finds a flag behind ten thousand other shapes in a compressed chunk', async () => {
			const response = await analyse(
				withChunks(
					plainPng(),
					pngChunk('zTXt', concat(ascii('k\0\0'), await deflated(ascii(`${DECOYS}${REAL}`))))
				)
			);

			expect(response.structure?.flags.map((flag) => flag.text)).toContain(REAL);
		});

		it('finds a flag behind thousands of distinct shapes, and says the list stopped', async () => {
			const distinct = Array.from({ length: 12_000 }, (_, i) => `abc{aaaa${i}}`).join('\n');

			const response = await analyse(ascii(`${distinct}\n${REAL}`));

			expect(response.survey.flags.map((flag) => flag.text)).toContain(REAL);
			expect(response.notes?.join(' ')).toMatch(/more distinct flags than Trawl lists/);
		});

		it('still carves a PNG behind thousands of another signature', async () => {
			const decoys = new Uint8Array(4096 * 6).map(
				(_, i) => [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c][i % 6]
			);
			const response = await analyse(concat(decoys, lsbPng(REAL)));

			expect(response.survey.magic.some((hit) => hit.label === 'PNG image' && hit.embedded)).toBe(
				true
			);
			expect(allFindings(response.nested?.roots ?? [])).toContain(REAL);
		});
	});

	describe('with a tag the person configured', () => {
		const TAGS = 'flag,HV,cyberapocalypse,CSAW';

		it.each(['HV{two_letter_tag}', 'cyberapocalypse{long_tag_here}', 'CSAW{tHiS_iS_MiXeD_cAsE}'])(
			'reports %s in the raw bytes as a flag',
			async (flag) => {
				const response = await analyse(ascii(`xx ${flag} yy`), TAGS);

				const found = response.survey.flags.find((hit) => hit.text === flag);
				expect(found?.credible).toBe(true);
			}
		);

		it('reports one in a PNG text chunk', async () => {
			const response = await analyse(
				withChunks(plainPng(), pngChunk('tEXt', ascii('c\0HV{two_letter_tag}'))),
				TAGS
			);

			expect(response.structure?.flags.map((flag) => flag.text)).toContain('HV{two_letter_tag}');
		});

		it('takes a body a person would call a password', async () => {
			const response = await analyse(ascii('flag{p@$$w0rd_1s_$3cr3t}'));

			expect(response.survey.flags.map((flag) => flag.text)).toContain('flag{p@$$w0rd_1s_$3cr3t}');
		});

		it('keeps a flag credible whatever bytes surround it', async () => {
			const response = await analyse(concat(noise(600), ascii(REAL), noise(600, 7)));

			const found = response.survey.flags.find((flag) => flag.text === REAL);
			expect(found?.credible).toBe(true);
		});
	});

	describe('with a PDF only a thorough reader would read', () => {
		const held = `BT ${REAL} ET`;

		it('says when a PDF inside an archive could not be read in full', async () => {
			const filters = `[${'/ASCIIHexDecode '.repeat(9)}]`;
			let layered = ascii('flag');
			for (let layer = 0; layer < 9; layer += 1) layered = ascii(hex(layered));
			const pdf = pdfFile(pdfStream(1, filters, layered));

			const response = await analyse(zipFile([{ name: 'inner.pdf', data: pdf }]));

			const child = response.nested?.roots.find((root) => root.name === 'inner.pdf');
			expect(child?.status).toBe('analysed');
			expect(child?.damage).toContain('9 filters');
			expect(response.notes?.join(' ')).toContain('could not be read in full');
		});

		it.each([
			['a hex-escaped filter name', '/Fl#61teDecode', async () => deflated(ascii(held))],
			[
				'a hex filter ahead of a Flate one',
				'[/ASCIIHexDecode/FlateDecode]',
				async () => ascii(`${hex(await deflated(ascii(held)))}>`)
			],
			['short filter names', '[/AHx/Fl]', async () => ascii(`${hex(await deflated(ascii(held)))}>`)]
		])('reads a stream behind %s', async (_, filter, stream) => {
			const response = await analyse(pdfFile(pdfStream(1, filter, await stream())));

			expect(response.pdf?.objects[0].flags).toContain(REAL);
		});

		it(
			'says when a PDF holds more streams than it was told about',
			{ timeout: 120_000 },
			async () => {
				const objects = Array.from(
					{ length: (1 << 16) + 2 },
					(_, i) => `${i + 1} 0 obj\n<</Length 1>>\nstream\nx\nendstream\nendobj\n`
				);
				const pdf = pdfFile(ascii(objects.join('')));

				const response = await analyse(pdf);
				expect(response.notes?.join(' ')).toContain('2 PDF streams were never opened');

				const nested = await analyse(zipFile([{ name: 'many.pdf', data: pdf }]));
				const child = nested.nested?.roots.find((root) => root.name === 'many.pdf');
				expect(child?.damage).toContain('2 PDF streams were never opened');
			}
		);

		it('reads a stream whose filter array points at its name', async () => {
			const response = await analyse(
				pdfFile(
					pdfStream(1, '[9 0 R]', await deflated(ascii(held))),
					ascii('9 0 obj\n/FlateDecode\nendobj\n')
				)
			);

			expect(response.pdf?.objects[0].flags).toContain(REAL);
		});

		it('reads a stream behind a PNG predictor', async () => {
			const columns = 8;
			const text = ascii(held);
			const predicted: number[] = [];
			for (let at = 0; at < text.length; at += columns) {
				predicted.push(1);
				let left = 0;
				for (const byte of text.subarray(at, at + columns)) {
					predicted.push((byte - left) & 0xff);
					left = byte;
				}
			}

			const filter = `/FlateDecode/DecodeParms<</Predictor 11/Columns ${columns}>>`;
			const stream = await deflated(Uint8Array.from(predicted));
			const response = await analyse(pdfFile(pdfStream(1, filter, stream)));

			expect(response.pdf?.objects[0].flags).toContain(REAL);
		});

		it.each([
			['a newline', '1 0\nobj'],
			['tabs', '1\t0\tobj']
		])('finds an object whose header is split by %s', async (_, header) => {
			const stream = await deflated(ascii(held));
			const response = await analyse(
				pdfFile(
					concat(
						ascii(`${header}\n<</Filter/FlateDecode>>\nstream\n`),
						stream,
						ascii('\nendstream\nendobj\n')
					)
				)
			);

			expect(response.pdf?.objects[0].flags).toContain(REAL);
		});

		it('is not fooled by a closing mark inside a string', async () => {
			const stream = await deflated(ascii(held));
			const response = await analyse(
				pdfFile(
					concat(
						ascii('1 0 obj\n<</Title(>>)/Filter/FlateDecode>>\nstream\n'),
						stream,
						ascii('\nendstream\nendobj\n')
					)
				)
			);

			expect(response.pdf?.objects[0].stream?.filter).toBe('FlateDecode');
			expect(response.pdf?.objects[0].flags).toContain(REAL);
		});

		it('reads the flags of a PDF inside an archive', async () => {
			const pdf = pdfFile(pdfStream(1, '/FlateDecode', await deflated(ascii(held))));

			const response = await analyse(
				zipFile([
					{ name: 'a.pdf', data: await deflated(pdf, 'deflate-raw'), method: 8, size: pdf.length }
				])
			);

			expect(allFindings(response.nested?.roots ?? [])).toContain(REAL);
		});
	});

	describe('with a nested file it could not read in full', () => {
		const DISTINCT = Array.from({ length: 12_000 }, (_, i) => `abc{aaaa${i}}`).join('\n');
		const SIGNATURES = repeated(Uint8Array.of(0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c), 4100);
		const LOCAL_HEADER = concat(
			ascii('PK\x03\x04'),
			littleEndian([2, 20], [2, 0], [2, 0], [2, 0], [2, 0], [4, 0], [4, 0], [4, 0], [2, 1], [2, 0]),
			ascii('x')
		);

		async function nested(inner: Uint8Array) {
			const response = await analyse(zipFile([await packed('inner', inner)]));
			const child = response.nested?.roots.find((root) => root.name === 'inner');
			if (!child) throw new Error('the walk did not reach it');
			return { response, child };
		}

		it.each<[string, () => Uint8Array | Promise<Uint8Array>, string]>([
			['more flags than are listed', () => ascii(DISTINCT), 'the list of flags stops partway'],
			['more signatures than are listed', () => SIGNATURES, 'more file signatures were left out'],
			[
				'more flagged connections than are listed',
				() => captureOfFlags(1025),
				'the list of flags stops partway'
			],
			[
				'more packets than are read',
				() => concat(PCAP_HEADER, new Uint8Array(16 * 500_001)),
				'packets and stopped'
			],
			[
				'more disagreeing segments than are tried',
				() => captureArguing(65_538),
				'not every disagreeing TCP segment was tried'
			],
			[
				'a database cell that stops short',
				databaseCutShort,
				'a long database cell was not read to its end'
			],
			[
				'more local headers than are read',
				() => repeated(LOCAL_HEADER, 65_537),
				'stopped reading local headers at'
			],
			['more GIF frames than are read', () => gifFile(129), 'of 129 GIF frames'],
			['a GIF cut off part way', () => gifFile(2).subarray(0, -4), 'GIF frames stop short'],
			[
				'pixel data cut off part way',
				() => withIdat(lsbPng(REAL), (idat) => idat.subarray(0, idat.length >> 1)),
				'of 32 image rows'
			],
			[
				'pixel data with something after it',
				() => withIdat(lsbPng(REAL), (idat) => concat(idat, ascii('x'))),
				'the image data is damaged (1 byte follows'
			],
			[
				'pixel data that cannot be read',
				() => withIdat(plainPng(), () => noise(16, 3)),
				'the image data could not be read'
			],
			[
				'a row the pixel tools refuse',
				async () => {
					const stream = await deflated(Uint8Array.of(9, 1, 2, 3));
					return withIdat(plainPng(), () => stream);
				},
				'the pixel tools failed'
			],
			['samples the audio sweep refuses', () => wavFile(3), 'the audio sweep failed'],
			['a WAV that does not walk', () => wavFile(2), 'the WAV could not be read'],
			[
				'a JPEG that does not decode',
				() => Uint8Array.of(0xff, 0xd8, 0xff, 0xe0, 0, 2, 0xff, 0xd9),
				'JPEG coefficients could not be read'
			],
			['a GIF with no frames', () => gifFile(0), 'GIF frames could not be read']
		])('says so about %s', { timeout: 60_000 }, async (_, inner, says) => {
			const { response, child } = await nested(await inner());

			expect(child.status).toBe('analysed');
			expect(child.damage).toContain(says);
			expect(response.notes?.join(' ')).toContain('1 nested file could not be read in full');
		});

		it(
			'says how far it read an image too big for what a nested file gets',
			{ timeout: 60_000 },
			async () => {
				const stream = await deflated(new Uint8Array(3001 * 12_000));
				const pixels = new Uint8Array(3000 * 12_000);
				const { child } = await nested(withIdat(encodePng(1000, 12_000, 2, pixels), () => stream));

				expect(child.damage).toContain(`of ${(12_000).toLocaleString()} image rows`);
				expect(child.damage).toContain('only the first');
			}
		);

		it('gives the reason on the page and in the writeup at any depth', async () => {
			const { response, child } = await nested(zipFile([await packed('deep.gif', gifFile(129))]));
			const deep = child.children.find((artifact) => artifact.name === 'deep.gif');

			expect(child.damage).toBeUndefined();
			expect(deep?.damage).toContain('of 129 GIF frames');
			expect(response.notes?.join(' ')).toContain('1 nested file could not be read in full');
			expect(writeupMarkdown(response, [], [])).toContain(deep?.damage);
		});

		it('counts a nested file that could not be opened at all', async () => {
			const reservedBlockType = Uint8Array.of(0x07);
			const response = await analyse(
				zipFile([{ name: 'broken', data: reservedBlockType, method: 8, size: 1 }])
			);

			expect(response.nested?.roots[0].status).toBe('error');
			expect(response.notes?.join(' ')).toContain('1 nested file could not be read in full');
		});

		it.each<[string, () => Uint8Array]>([
			['plain text', () => ascii('nothing to see in here')],
			['text that opens like a bitmap', () => ascii('BMW built this, and it is no picture')],
			['a whole PNG', () => lsbPng(REAL)],
			['a whole GIF', () => gifFile(2)],
			['a whole WAV', () => wavFile(1)]
		])('says nothing about %s', async (_, inner) => {
			const { response, child } = await nested(inner());

			expect(child.status).toBe('analysed');
			expect(child.damage).toBeUndefined();
			expect(response.notes).toEqual([]);
		});

		it('says nothing about a JPEG signature that turned up by chance', async () => {
			const chance = Uint8Array.of(0xff, 0xd8, 0xff, 0xe0, 0, 2, 0xff, 0xd9);

			const response = await analyse(concat(noise(64), chance, noise(64, 5)));

			const carved = response.nested?.roots.find((root) => root.format === 'JPEG image');
			expect(carved?.status).toBe('analysed');
			expect(carved?.damage).toBeUndefined();
			expect(response.notes).toEqual([]);
		});

		it.each([
			'/samples/spectrogram-and-lsb.wav',
			'/samples/archives/recursive-files.zip',
			'/samples/archives/doctored-directory.zip',
			'/samples/survey/carved-zlib-text-png.bin',
			'/samples/survey/png-post-iend.png'
		])('says nothing about the nested files of %s', async (sample) => {
			const bytes = await (await fetch(sample)).arrayBuffer();

			const response = await analyse(new Uint8Array(bytes));

			expect(response.nested?.analysed).toBeGreaterThan(0);
			expect(response.notes).toEqual([]);
		});

		it('keeps a reason that quotes the file to a short line', async () => {
			const { child } = await nested(pdfFile(pdfStream(1, `/${'A'.repeat(100_000)}`, ascii('x'))));

			expect(child.damage).toContain('Trawl does not read AAAA');
			expect(child.damage?.length).toBeLessThan(200);
		});

		it('counts the reasons past the first few rather than listing them', async () => {
			const { child } = await nested(
				withChunks(
					withIdat(plainPng(), () => noise(16, 3)),
					pngChunk('zTXt', concat(ascii('a\0\0'), noise(16, 3))),
					pngChunk('tEXt', ascii(`c\0${DISTINCT}`)),
					pngChunk('tEXt', concat(ascii('d\0'), SIGNATURES))
				)
			);

			expect(child.damage).toContain('the image data could not be read');
			expect(child.damage).toMatch(/; and 1 more$/);
		});
	});

	describe('following what it finds', () => {
		const hidden = 'flag{peeled_from_a_chunk}';
		const textChunk = (keyword: string, text: string) =>
			pngChunk('tEXt', ascii(`${keyword}\0${text}`));
		/** Distinct bytes that never read as text, so no string is handed to Mantis. */
		const binary = (i: number, length = 32) =>
			concat(Uint8Array.of(0), ascii(`entry ${i}`), new Uint8Array(length));

		it('peels a text chunk of base64 over gzip into a node of its own', async () => {
			const wrapped = base64(await deflated(ascii(hidden), 'gzip'));
			const response = await analyse(withChunks(plainPng(), textChunk('Comment', wrapped)));

			const node = response.nested?.roots.find((root) => root.source === 'mantis');
			expect(node?.name).toBe('tEXt Comment: base64 → gzip');
			expect(node?.findings).toContainEqual(
				expect.objectContaining({ text: hidden, detector: 'Mantis: base64 → gzip' })
			);
			expect(response.nested?.probes).toBe(1);
			expect(response.notes).toEqual([]);
		});

		it('decrypts a Group Policy password in a file inside an archive', async () => {
			const xml =
				'<Groups><User><Properties cpassword="2K4H8Pw4Ha7/jPhfeFaXMtCyYI5DUW8T/XTX36Mrfcr+ys8E+wmr2Gs5+9EVtJ3L"/></User></Groups>';
			const response = await analyse(zipFile([await packed('Groups.xml', ascii(xml))]));
			expect(allFindings(response.nested?.roots ?? [])).toContain('CTF{policy_pass}');
		});

		it('reads a flag whose halves were multiplied into one number', async () => {
			const number = '67457757024123401045098892780787474642619967236081376370736879153219498791';
			const response = await analyse(ascii(`${number}\n`));
			expect(allFindings(response.nested?.roots ?? [])).toContain(
				'flag{two_halves_multiply_again}'
			);
		});

		it('reads a flag a program builds in its code, as hex under a XOR', async () => {
			const stores = [...ascii('66 6c 61 67 7b 69 6e 5f 63 6f 64 65 7d')].flatMap((byte, at) => [
				...[0xc7, 0x84, 0x24, at * 4, 0, 0, 0],
				...[byte ^ 0x11, 0, 0, 0]
			]);
			const response = await analyse(
				concat(ascii('\x7fELF'), new Uint8Array(60), Uint8Array.from(stores))
			);
			expect(allFindings(response.nested?.roots ?? [])).toContain('flag{in_code}');
		});

		it('reads the macros of a workbook, and what is encoded in them', async () => {
			const code = `Attribute VB_Name = "Module1"\r\n' ${btoa('flag{in_a_macro}')}\r\n`;
			// Eight letters after each zero, which says none of them is a copy.
			const chunk = concat(...(code.match(/[^]{1,8}/g) ?? []).map((eight) => ascii(`\0${eight}`)));
			const module = concat(ascii('\x01'), littleEndian([2, 0xb000 | (chunk.length - 1)]), chunk);
			const sector = (...parts: [at: number, value: Uint8Array][]) => {
				const out = new Uint8Array(512);
				for (const [at, value] of parts) out.set(value, at);
				return out;
			};
			const END = 0xfffffffe;
			// The table of next sectors comes first, then the directory, then the module.
			const project = concat(
				sector(
					[0, littleEndian([4, 0xe011cfd0], [4, 0xe11ab1a1])],
					[30, littleEndian([2, 9], [2, 6])],
					[48, littleEndian([4, 1])],
					[60, littleEndian([4, END], [4, 0], [4, END])],
					[80, new Uint8Array(432).fill(0xff)]
				),
				sector([0, littleEndian([4, 0xfffffffd], [4, END], [4, END])]),
				sector([66, ascii('\x02')], [116, littleEndian([4, 2], [4, module.length])]),
				sector([0, module])
			);
			const response = await analyse(zipFile([{ name: 'xl/vbaProject.bin', data: project }]));
			expect(allFindings(response.nested?.roots ?? [])).toContain('flag{in_a_macro}');
		});

		describe('with a cipher that needs no key', () => {
			const LETTER =
				'the harbour office keeps its spare keys behind the old map on the north wall. ask the ' +
				'night guard to let you in after ten, and bring back whatever you borrow before the ' +
				'morning boats arrive. the word for the gate this week is flag{lanterns_over_the_quay} ' +
				'and it changes again on friday, so do not write it down anywhere.';
			/** Every letter swapped for the one `step` times as far along `alphabet`. */
			const swapped = (alphabet: string, step: number, letter = LETTER) =>
				letter.replace(
					/[a-z]/g,
					(char) => alphabet[((char.charCodeAt(0) - 97) * step + 5) % alphabet.length]
				);

			it.each([
				['Latin', 'qwertyuiopasdfghjklzxcvbnm'],
				['Cyrillic', 'абвгдежзийклмнопрстуфхцчшщ']
			])(
				'reads a dropped substitution cipher in %s letters',
				{ timeout: 40_000 },
				async (...[, alphabet]) => {
					const { nested } = await analyse(new TextEncoder().encode(swapped(alphabet, 7)));

					const [read] = nested!.roots;
					expect(read).toMatchObject({ source: 'mantis', name: 'text: substitution' });
					expect(read.findings.map((finding) => finding.text)).toEqual([
						'flag{lanterns_over_the_quay}'
					]);
					expect(read.findings[0].reason).toContain('a rare letter can still be wrong');
				}
			);

			it(
				'reads a tag with digits, past LaTeX that only looks like one',
				{ timeout: 40_000 },
				async () => {
					const latex = (name: string) => ascii(`\\emph{lanterns} on the quay, ${name}`);
					const letter = swapped('qwertyuiopasdfghjklzxcvbnm', 7, LETTER.replace('flag', 'n00bz'));
					const { nested } = await analyse(
						zipFile([
							...['a.tex', 'b.tex', 'c.tex'].map((name) => ({ name, data: latex(name) })),
							{ name: 'letter.txt', data: ascii(letter) }
						]),
						'flag,n00bz'
					);
					expect(allFindings(nested!.roots)).toContain('n00bz{lanterns_over_the_quay}');
				}
			);

			/** Shifted by the key, then by the letters of `text` itself. */
			const autokeyed = (text: string, key: string) => {
				let shifts = key;
				return text.replace(/[a-z]/g, (char) => {
					shifts += char;
					const shift = shifts.charCodeAt(0) - 97;
					shifts = shifts.slice(1);
					return String.fromCharCode(97 + ((char.charCodeAt(0) - 97 + shift) % 26));
				});
			};

			it.each([
				['is scrambled too', LETTER],
				['still reads', LETTER.replace(' flag{', ' aaaa flag{')]
			])('reads an autokey cipher whose tag %s', { timeout: 40_000 }, async (...[, letter]) => {
				const text = autokeyed(letter, 'pier');
				expect(text.includes('flag{')).toBe(letter !== LETTER);
				const { nested } = await analyse(ascii(text));

				const [read] = nested!.roots;
				expect(read).toMatchObject({ source: 'mantis', name: 'text: autokey' });
				expect(read.findings.map((finding) => finding.text)).toEqual([
					'flag{lanterns_over_the_quay}'
				]);
			});

			it('reads the JSFuck in a page', { timeout: 40_000 }, async () => {
				const digit = (n: number) => (n ? Array(n).fill('+!+[]').join('') : '+[]');
				const letter = (char: string, words: [string, string][]) => {
					const [value, word] = words.find(([, word]) => word.includes(char))!;
					const [tens, ones] = [Math.floor(word.indexOf(char) / 10), word.indexOf(char) % 10];
					return `(${value}+[])[+([${digit(tens)}]+[${digit(ones)}])]`;
				};
				const spell = (text: string, words: [string, string][]) =>
					[...text].map((char) => letter(char, words)).join('+');
				const words: [string, string][] = [
					['![]', 'false'],
					['!![]', 'true'],
					['[][[]]', 'undefined']
				];
				words.push([`[][${spell('flat', words)}]`, 'function flat() { [native code] }']);
				const program = spell('ductf{unfolded}', words);
				const rules = `${'+'.repeat(200)}\n`.repeat(16);
				const page = `${rules}<button onclick="${program}">Open</button> ${btoa(REAL)}`;
				const { nested } = await analyse(ascii(page), 'flag,ductf');
				expect(nested!.roots.map((root) => root.name)).toEqual([
					'encoded text: JSFuck',
					'encoded text: base64'
				]);
				expect(nested!.roots[0].findings.map((finding) => finding.text)).toEqual([
					'ductf{unfolded}'
				]);

				const alone = await analyse(ascii(`${program};\n`));
				expect(alone.nested!.roots.map((root) => root.name)).toEqual(['text: JSFuck']);

				const ended = await analyse(ascii(`${btoa(REAL)};\n`));
				expect(ended.nested!.roots.map((root) => root.name)).toEqual(['encoded text: base64']);
			});

			it('says nothing about one with no flag in it', { timeout: 40_000 }, async () => {
				const text = swapped('qwertyuiopasdfghjklzxcvbnm', 7);
				const { nested } = await analyse(ascii(text), 'nope');
				expect(nested?.roots ?? []).toEqual([]);
			});
		});

		describe('with every bit moved along', () => {
			/** The file with `bits` ones put in front of it. */
			const late = (file: Uint8Array, bits: number) =>
				Uint8Array.from(
					{ length: file.length + 1 },
					(_, i) => ((file[i - 1] ?? 0xff) << (8 - bits)) | ((file[i] ?? 0) >> bits)
				);
			const zip = () => zipFile([{ name: 'a.txt', data: ascii(hidden) }]);

			it.each([1, 4, 7])('opens a file whose bits sit %i late', async (bits) => {
				const response = await analyse(late(zip(), bits));
				expect(response.survey.format).toBeNull();
				expect(response.survey.shifted).toEqual({ bits, label: 'ZIP archive' });
				const node = response.nested?.roots.find((child) => child.source === 'shifted');
				expect(node).toMatchObject({ format: 'ZIP', status: 'analysed' });
				expect(allFindings(node ? [node] : [])).toContain(hidden);
			});

			it('opens one inside an archive', async () => {
				const response = await analyse(zipFile([{ name: 'odd.bin', data: late(zip(), 3) }]));
				expect(response.survey.shifted).toBeUndefined();
				expect(allFindings(response.nested?.roots ?? [])).toContain(hidden);
			});

			it('keeps what was added after the end of the file inside', async () => {
				const image = encodePng(WIDTH, HEIGHT, 2, new Uint8Array(WIDTH * HEIGHT * 3).fill(120));
				const response = await analyse(late(concat(image, ascii(hidden)), 1));
				expect(allFindings(response.nested?.roots ?? [])).toContain(hidden);
			});

			it('leaves noise and plain text alone', async () => {
				for (const file of [noise(5000), ascii('Meet me by the harbour wall at seven. ')]) {
					expect((await analyse(file)).survey.shifted).toBeUndefined();
				}
			});
		});

		it('breaks RSA with a small exponent in a dropped text file', async () => {
			const message = BigInt(`0x${hex(ascii(hidden))}`);
			const text = `n = ${(1n << 2048n) + 1n}\ne = 3\nc = ${message ** 3n}\n`;

			const response = await analyse(ascii(text));

			const node = response.nested?.roots.find((root) => root.source === 'mantis');
			expect(node?.findings).toContainEqual(
				expect.objectContaining({ text: hidden, detector: 'RSA: Small exponent, no padding' })
			);
		});

		it('works out an RSA message from the text its script puts around a flag', async () => {
			const before = 'Good evening. The boats are in, the nets are dry, and tonight the word is ';
			const n = 10n ** 308n + 7n;
			const m = BigInt(`0x${hex(ascii(`${before}boat{quay}`))}`);
			const text = `m = bytes_to_long(b"${before}" + flag)\n# n = ${n}\n# e = 3\n# c = ${m ** 3n % n}`;

			const { nested } = await analyse(ascii(text), 'boat');

			expect(nested?.roots.flatMap(({ findings }) => findings)).toContainEqual(
				expect.objectContaining({
					text: 'boat{quay}',
					detector: 'RSA: Part of the message is known'
				})
			);
		});

		it('leaves a flag as written with its chunk, and makes a node only of what decodes', async () => {
			const response = await analyse(
				withChunks(
					plainPng(),
					textChunk('Comment', REAL),
					textChunk('Other', base64(ascii(hidden)))
				)
			);

			expect(response.structure?.flags.map((flag) => flag.text)).toContain(REAL);
			const made = response.nested?.roots.filter((root) => root.source === 'mantis') ?? [];
			expect(made.map((node) => node.name)).toEqual(['tEXt Other: base64']);
			expect(allFindings(made)).toEqual([hidden]);
		});

		it('names a node by a keyword that is markup, as text', async () => {
			const keyword = '<img src=x onerror=alert(1)>';
			const response = await analyse(
				withChunks(plainPng(), textChunk(keyword, base64(ascii(hidden))))
			);

			expect(response.nested?.roots.map((root) => root.name)).toContain(`tEXt ${keyword}: base64`);
		});

		it('peels a string once however many places hold it', async () => {
			const chunk = textChunk('Comment', base64(ascii(hidden)));
			const response = await analyse(
				withChunks(plainPng(), ...Array.from({ length: 500 }, () => chunk))
			);

			expect(response.nested?.probes).toBe(1);
			expect(response.nested?.probesSkipped).toBe(499);
			expect(response.nested?.roots.filter((root) => root.source === 'mantis')).toHaveLength(1);
		});

		it('charges a string for its UTF-8 bytes', async () => {
			const response = await analyse(
				withChunks(
					plainPng(),
					textChunk('Comment', `${'é'.repeat(50)}${'plain words '.repeat(80)}`)
				)
			);

			const text = response.structure?.text[0].text ?? '';
			const length = new TextEncoder().encode(text).length;
			expect(length).toBeGreaterThan(text.length);
			expect(response.nested?.probes).toBe(1);
			expect(response.nested?.expandedBytes).toBe(length);
		});

		it('does not charge a text file again for reading it as a string', async () => {
			const response = await analyse(
				zipFile([{ name: 'note.txt', data: ascii('plain words '.repeat(80)) }])
			);

			expect(response.nested?.probes).toBe(1);
			expect(response.nested?.expandedBytes).toBe('plain words '.repeat(80).length);
		});

		it('leaves RSA alone when a number in it runs past any real key', async () => {
			const digits = (seed: string) => seed.repeat(50_000).slice(0, 50_000);
			const text = `p = ${digits('7')}\nq = ${digits('3')}\ne = 65537\nc = ${digits('9')}\n`;
			const started = performance.now();

			const response = await analyse(ascii(text));

			expect(performance.now() - started).toBeLessThan(15_000);
			const made = everyNode(response.nested?.roots ?? []).filter((node) =>
				node.name.includes('RSA')
			);
			expect(made).toEqual([]);
		});

		it('says when a string runs past what Mantis reads', async () => {
			const response = await analyse(ascii('plain words '.repeat(25_000)));

			expect(response.nested).toMatchObject({ probes: 0, probesSkipped: 1 });
			expect(response.notes?.join(' ')).toContain('Mantis reads strings up to 256 KiB');
		});

		it('hands Mantis 1,024 strings and counts the rest', { timeout: 120_000 }, async () => {
			const chunks = Array.from({ length: 1025 }, (_, i) =>
				textChunk('Comment', `note number ${i} of many`)
			);
			const response = await analyse(withChunks(plainPng(), ...chunks));

			expect(response.nested).toMatchObject({ probes: 1024, probesCapped: 1 });
			expect(response.notes?.join(' ')).toContain('so 1 was not tried');
		});

		it.each([
			[7, 'analysed'],
			[8, 'skipped']
		])(
			'counts what Mantis made as a hop, %i deep: %s',
			{ timeout: 60_000 },
			async (depth, status) => {
				let file: Uint8Array = ascii(base64(ascii(hidden)));
				for (let level = depth; level > 1; level -= 1) {
					file = zipFile([await packed(`level${level}`, file)]);
				}
				const response = await analyse(zipFile([await packed('level1', file)]));

				const made = everyNode(response.nested?.roots ?? []).find(
					(node) => node.source === 'mantis'
				);
				expect(made?.status).toBe(status);
				expect(made?.findings.map((finding) => finding.text)).toEqual([hidden]);
				expect(response.nested?.capped).toBe(status === 'skipped');
			}
		);

		it('lists what Mantis made as a duplicate of a file read already', async () => {
			const png = lsbPng(REAL);
			const response = await analyse(
				zipFile([
					{ name: 'a.png', data: png },
					{ name: 'b.txt', data: ascii(base64(png)) }
				])
			);

			const made = everyNode(response.nested?.roots ?? []).find((node) => node.source === 'mantis');
			expect(made).toMatchObject({ status: 'skipped', reason: 'duplicate of a.png' });
		});

		it(
			'keeps a flag Mantis found when its node comes past the cap',
			{ timeout: 60_000 },
			async () => {
				const response = await analyse(
					zipFile([
						...Array.from({ length: 255 }, (_, i) => ({ name: `e${i}`, data: binary(i) })),
						{ name: 'note.txt', data: ascii(base64(ascii(hidden))) }
					])
				);

				const made = everyNode(response.nested?.roots ?? []).find(
					(node) => node.source === 'mantis'
				);
				expect(made).toMatchObject({ status: 'skipped', reason: 'recursion budget exhausted' });
				expect(made?.findings.map((finding) => finding.text)).toEqual([hidden]);
			}
		);

		it('gives every node an id of its own', async () => {
			const inner = zipFile([{ name: 'a', data: binary(1) }]);
			const response = await analyse(
				zipFile([
					{ name: 'one.zip', data: inner },
					{ name: 'two.zip', data: zipFile([{ name: 'a', data: binary(2) }]) }
				])
			);

			const ids = everyNode(response.nested?.roots ?? []).map((node) => node.id);
			expect(ids.length).toBeGreaterThanOrEqual(4);
			expect(new Set(ids).size).toBe(ids.length);
		});

		it('opens the ZIP a PNG hides in the low bits of its pixels', async () => {
			const archive = zipFile([await packed('flag.txt', ascii(hidden))]);
			const response = await analyse(lsbPng(archive));

			const stream = response.nested?.roots.find((root) => root.source === 'lsb');
			expect(stream).toMatchObject({
				name: 'pixels RGB bit 0 msb first',
				format: 'ZIP',
				size: archive.length
			});
			expect(stream?.children.map((child) => child.name)).toEqual(['flag.txt']);
			expect(allFindings(stream ? [stream] : [])).toContain(hidden);
			// Cut to the archive, nothing past its end is reported.
			expect(stream?.damage).toBeUndefined();
		});

		/** Where an archive holding the flag was followed from, and what came of it there. */
		function followedArchive(
			nodes: NestedArtifact[] | undefined,
			source: NestedArtifact['source']
		) {
			const node = nodes?.find((root) => root.source === source);
			return {
				node: { name: node?.name, format: node?.format, status: node?.status },
				entries: node?.children.map((child) => child.name),
				found: allFindings(node ? [node] : []).includes(hidden)
			};
		}

		it('opens the ZIP a PDF stream inflates to', async () => {
			const archive = zipFile([await packed('flag.txt', ascii(hidden))]);
			const response = await analyse(
				pdfFile(pdfStream(1, '/FlateDecode', await deflated(archive)))
			);

			expect(response.pdf?.objects[0].stream?.file).toBe('ZIP archive');
			expect(followedArchive(response.nested?.roots, 'pdf')).toEqual({
				node: { name: 'PDF object 1', format: 'ZIP', status: 'analysed' },
				entries: ['flag.txt'],
				found: true
			});
		});

		it('says on the file a PDF stream held what went wrong undoing the stream', async () => {
			const archive = zipFile([await packed('flag.txt', ascii(hidden))]);
			const stream = await deflated(archive);
			const response = await analyse(
				pdfFile(pdfStream(1, '/FlateDecode', stream.subarray(0, stream.length - 30)))
			);

			const said = response.pdf?.objects[0].stream?.error;
			expect(said).toBeTruthy();
			const node = response.nested?.roots.find((root) => root.source === 'pdf');
			expect(node?.damage).toContain(said);
		});

		it('keeps what went wrong undoing a stream on the whole file it held', async () => {
			const archive = zipFile([await packed('flag.txt', ascii(hidden))]);
			const stream = await deflated(concat(archive, noise(4096)));
			const response = await analyse(
				pdfFile(pdfStream(1, '/FlateDecode', stream.subarray(0, stream.length - 30)))
			);

			const said = response.pdf?.objects[0].stream?.error;
			expect(said).toBeTruthy();
			const node = response.nested?.roots.find((root) => root.source === 'pdf');
			expect(node).toMatchObject({ format: 'ZIP', size: archive.length });
			expect(node?.damage).toContain(said);
		});

		it(
			'lets copies of a stream go before a different one asks for room',
			{ timeout: 120_000 },
			async () => {
				// Each copy fills a stream's whole room, so four would take the whole budget.
				const empty = zipFile([{ name: 'big', data: new Uint8Array(0) }]).length;
				const copy = await deflated(
					zipFile([{ name: 'big', data: new Uint8Array((16 << 20) - empty) }])
				);
				const archive = zipFile([await packed('flag.txt', ascii(hidden))]);
				const response = await analyse(
					pdfFile(
						...[1, 2, 3, 4].map((number) => pdfStream(number, '/FlateDecode', copy)),
						pdfStream(5, '/FlateDecode', await deflated(archive))
					)
				);

				const roots = response.nested?.roots ?? [];
				expect(roots.filter((root) => root.reason === 'duplicate of PDF object 1')).toHaveLength(3);
				const last = roots.find((root) => root.name === 'PDF object 5');
				expect(last?.status).toBe('analysed');
				expect(allFindings(last ? [last] : [])).toContain(hidden);
			}
		);

		it('follows what TCP carried before bigger UDP flows', async () => {
			const udp = Array.from({ length: 17 }, (_, flow) => {
				const payload = noise(900, flow + 2);
				const ip = 28 + payload.length;
				return concat(
					littleEndian([4, 0], [4, 0], [4, 14 + ip], [4, 14 + ip]),
					new Uint8Array(12),
					Uint8Array.of(0x08, 0x00, 0x45, 0, ip >> 8, ip & 0xff, 0, 0, 0, 0, 64, 17, 0, 0),
					Uint8Array.of(10, 0, 0, 1, 10, 0, 0, 2),
					Uint8Array.of(0x20, flow, 0x30, 0, (ip - 20) >> 8, (ip - 20) & 0xff, 0, 0),
					payload
				);
			});
			const { nested } = await analyse(concat(captureOf([1, noise(200)]), ...udp));
			const refused = nested?.roots.filter((root) => root.reason?.startsWith('past the 16'));
			expect(refused).toHaveLength(2);
			expect(refused?.every((root) => root.name.startsWith('UDP '))).toBe(true);
			expect(nested?.roots[0].name).toBe('TCP 10.0.0.1:4444 to 10.0.0.2:80');
		});

		it('reads what is encoded in a page a TCP connection carried', async () => {
			const page = ascii(`HTTP/1.1 200 OK\r\n\r\n<p title="${btoa(REAL)}">Hello</p>`);
			const flows = (payload: (port: number) => Uint8Array) =>
				Array.from({ length: 17 }, (_, port) => {
					const flow = captureOf([1, payload(port)]).slice(PCAP_HEADER.length);
					flow[16 + 14 + 20 + 3] = port;
					return flow;
				});
			const noisy = flows((port) => noise(900, port + 2));
			for (const sent of [page, ascii(`${btoa(REAL)}\n`)]) {
				const { nested } = await analyse(concat(captureOf([1, sent]), ...noisy));
				const [stream] = nested!.roots;
				expect(stream.name).toBe('TCP 10.0.0.1:4444 to 10.0.0.2:80');
				expect(stream.children[0].findings.map((finding) => finding.text)).toEqual([REAL]);
			}

			const archive = zipFile([await packed('flag.txt', ascii(REAL))]);
			const pages = flows((port) => ascii(`${btoa(`page number ${port}`)} `.repeat(40)));
			const behind = await analyse(concat(captureOf([1, archive]), ...pages));
			expect(behind.nested?.roots.find((root) => root.source === 'tcp')).toMatchObject({
				name: 'TCP 10.0.0.1:4444 to 10.0.0.2:80',
				format: 'ZIP'
			});

			const plain = await analyse(captureOf([1, ascii('GET /index.html HTTP/1.1\r\n\r\n')]));
			expect(plain.nested?.roots ?? []).toEqual([]);
		});

		it('opens the ZIP a TCP connection carried, its segments out of order', async () => {
			const archive = zipFile([await packed('flag.txt', ascii(hidden))]);
			// Inside the entry's data, so the capture as it sits holds no entry whole.
			const split = 45;
			const response = await analyse(
				captureOf([1 + split, archive.subarray(split)], [1, archive.subarray(0, split)])
			);

			expect(followedArchive(response.nested?.roots, 'tcp')).toEqual({
				node: { name: 'TCP 10.0.0.1:4444 to 10.0.0.2:80', format: 'ZIP', status: 'analysed' },
				entries: ['flag.txt'],
				found: true
			});
		});

		it('opens the ZIP a TCP connection carried in a capture inside an archive', async () => {
			const archive = zipFile([await packed('flag.txt', ascii(hidden))]);
			const split = 45;
			const capture = captureOf(
				[1 + split, archive.subarray(split)],
				[1, archive.subarray(0, split)]
			);
			const response = await analyse(zipFile([await packed('capture.pcap', capture)]));

			const held = response.nested?.roots.find((root) => root.name === 'capture.pcap');
			expect(followedArchive(held?.children, 'tcp')).toEqual({
				node: { name: 'TCP 10.0.0.1:4444 to 10.0.0.2:80', format: 'ZIP', status: 'analysed' },
				entries: ['flag.txt'],
				found: true
			});
		});

		it('decrypts TLS with a key log that the capture also carries', async () => {
			const capture = Uint8Array.from(atob(SEALED), (letter) => letter.charCodeAt(0));
			const { nested } = await analyse(capture);
			const held = nested?.roots.find((root) => root.name.startsWith('TLS traffic, decrypted'));
			expect(held).toMatchObject({ format: 'packet capture', status: 'analysed' });
			expect(JSON.stringify(held)).toContain('flag{sealed_in_it}');
		});

		it('types out a USB keyboard in a capture, in an archive too', async () => {
			const capture = usbCapture(...typing(2, 'flag{typed}'));
			const direct = await analyse(capture);
			expect(direct.pcap?.typed).toEqual([{ device: 'USB 1.2.1', text: 'flag{typed}' }]);
			const typed = direct.nested?.roots.find((root) => root.source === 'usb');
			expect(typed).toMatchObject({ name: 'typed on USB 1.2.1', says: 'flag{typed}' });
			expect(typed?.findings.map((found) => found.text)).toContain('flag{typed}');

			const packedUp = await analyse(zipFile([await packed('keys.pcap', capture)]));
			const inside = packedUp.nested?.roots.find((root) => root.name === 'keys.pcap');
			expect(inside?.children.find((child) => child.source === 'usb')?.says).toBe('flag{typed}');
		});

		it('finds a flag typed and erased, and not one with a correction in it', async () => {
			const erase = (times: number) =>
				Array.from({ length: times }, (): [number, number[]][] => [
					[2, [0, 0, 0x2a, 0, 0, 0, 0, 0]],
					[2, new Array(8).fill(0)]
				]).flat();
			const { nested } = await analyse(
				usbCapture(
					...typing(2, 'flag{gone}'),
					...erase(10),
					...typing(2, 'flag{kepp'),
					...erase(1),
					...typing(2, 't}')
				)
			);
			const found = nested?.roots.flatMap((root) => root.findings.map(({ text }) => text));
			expect(new Set(found)).toEqual(new Set(['flag{gone}', 'flag{kept}']));
		});

		it('draws what a USB mouse in a capture drew', async () => {
			const moves = Array.from({ length: 40 }, (_, i): [number, number[]] => [
				3,
				[1, i < 20 ? 5 : 0, i < 20 ? 0 : 5, 0]
			]);
			const { pcap } = await analyse(usbCapture(...moves));

			expect(pcap?.mice).toEqual(['USB 1.3.1']);
			const [{ device, picture }] = pcap?.drawings ?? [];
			expect(device).toBe('USB 1.3.1');
			const drawn = await createImageBitmap(new Blob([picture as Uint8Array<ArrayBuffer>]));
			expect([drawn.width, drawn.height]).toEqual([124, 124]);

			const packedUp = await analyse(zipFile([await packed('mouse.pcap', usbCapture(...moves))]));
			expect(packedUp.nested?.roots[0].damage).toContain('USB mouse movement');
		});

		it('opens a ZIP of more than a megabyte a TCP connection carried, to its end', async () => {
			// The flag's entry sits past the first megabyte, where a sweep's stream would stop.
			const archive = zipFile([
				{ name: 'pad', data: new Uint8Array(1_200_000) },
				await packed('flag.txt', ascii(hidden))
			]);
			// Past pad's header, name and data and flag.txt's header and name: a cut inside the
			// flag's entry, so the capture as it sits holds it in pieces.
			const inFlag = 30 + 3 + 1_200_000 + 30 + 8 + 4;
			const segments: [number, Uint8Array][] = [];
			for (let at = 0; at < archive.length;) {
				const next = at < inFlag ? Math.min(at + 60_000, inFlag) : archive.length;
				segments.push([1 + at, archive.subarray(at, next)]);
				at = next;
			}
			const response = await analyse(captureOf(...segments));

			expect(followedArchive(response.nested?.roots, 'tcp')).toEqual({
				node: { name: 'TCP 10.0.0.1:4444 to 10.0.0.2:80', format: 'ZIP', status: 'analysed' },
				entries: ['pad', 'flag.txt'],
				found: true
			});
			const node = response.nested?.roots.find((root) => root.source === 'tcp');
			expect([node?.size, node?.damage]).toEqual([archive.length, undefined]);
		});

		it('opens the ZIP a database row holds across its overflow pages', async () => {
			// Padded to keep 39 bytes in the cell, so overflow pointers split the entry with the flag.
			const archive = zipFile([
				await packed('flag.txt', ascii(hidden)),
				{ name: 'pad', data: new Uint8Array(300) }
			]);
			const response = await analyse(databaseHolding(archive));

			expect(response.sqlite?.tables[0].files).toEqual([
				expect.objectContaining({
					rowid: '1',
					column: 0,
					format: 'ZIP archive',
					size: archive.length
				})
			]);
			expect(followedArchive(response.nested?.roots, 'sqlite')).toEqual({
				node: { name: 'SQLite blob in t, row 1, column a', format: 'ZIP', status: 'analysed' },
				entries: ['flag.txt', 'pad'],
				found: true
			});
		});

		it('peels the base64 a PNG hides in the low bits of its pixels', async () => {
			const response = await analyse(lsbPng(base64(ascii(hidden))));

			const stream = response.nested?.roots.find(
				(root) => root.name === 'pixels RGB bit 0 msb first'
			);
			const made = stream?.children.find((child) => child.source === 'mantis');
			expect(made?.name).toBe('text it starts with: base64');
			expect(made?.findings.map((finding) => finding.text)).toEqual([hidden]);
		});

		it(
			'follows 16 streams of an image whose every combination reads, and lists the rest',
			{ timeout: 60_000 },
			async () => {
				const started = performance.now();
				const response = await analyse(everyCombination());

				const swept = response.sweep?.candidates.length ?? 0;
				expect(swept).toBe(response.sweep?.combinations);
				const streams = response.nested?.roots.filter((root) => root.source === 'lsb') ?? [];
				expect(streams).toHaveLength(swept);
				const listed = streams.filter(
					(root) => root.reason === 'past the 16 streams followed from one file'
				);
				expect(listed).toHaveLength(swept - 16);
				expect(streams.filter((root) => root.status === 'analysed').length).toBeGreaterThan(0);
				expect(response.notes?.join(' ')).not.toMatch(/time budget/);
				expect(performance.now() - started).toBeLessThan(30_000);
			}
		);

		it('extracts no more of a stream than the budget has left', { timeout: 120_000 }, async () => {
			const left = 100 << 10;
			const image = lsbPng(base64(ascii(hidden)), 600, 600);
			// Each fills the inflate limit for one stream, and each differs, so none is a duplicate.
			const fill = (i: number, size: number) =>
				packed(`fill${i}`, new Uint8Array(size).fill(0xff).fill(i, 0, 1));
			const spare = (64 << 20) - left - image.length;
			const response = await analyse(
				zipFile([
					await fill(0, 16 << 20),
					await fill(1, 16 << 20),
					await fill(2, 16 << 20),
					await fill(3, spare - (48 << 20)),
					await packed('image.png', image)
				])
			);

			const png = response.nested?.roots.find((root) => root.name === 'image.png');
			expect(png?.status).toBe('analysed');
			const stream = png?.children.find((child) => child.source === 'lsb');
			// The whole plane would be 600 x 600 x 3 bits, a good deal more.
			expect(stream).toMatchObject({ status: 'analysed', size: left });
			expect(response.nested?.expandedBytes).toBeLessThanOrEqual(64 << 20);
		});

		it('cuts a long name to a short line', async () => {
			const keyword = 'k'.repeat(10_000);
			const response = await analyse(
				withChunks(plainPng(), textChunk(keyword, base64(ascii(hidden))))
			);

			const node = response.nested?.roots.find((root) => root.source === 'mantis');
			expect(node?.name).toHaveLength(160);
			expect(node?.findings[0].detector).toBe('Mantis: base64');
		});

		it.each([
			[8, true],
			[9, false]
		])('follows a chain %i deep: %s', { timeout: 60_000 }, async (depth, followed) => {
			let file: Uint8Array = ascii(`the flag is ${hidden}`);
			for (let level = depth; level > 1; level -= 1) {
				file = zipFile([await packed(`level${level}`, file)]);
			}
			const response = await analyse(zipFile([await packed('level1', file)]));

			expect(allFindings(response.nested?.roots ?? []).includes(hidden)).toBe(followed);
			expect(response.nested?.capped).toBe(!followed);
		});

		it('analyses node 256 and skips node 257', { timeout: 60_000 }, async () => {
			const response = await analyse(
				zipFile(Array.from({ length: 257 }, (_, i) => ({ name: `e${i}`, data: binary(i) })))
			);

			const roots = response.nested?.roots ?? [];
			expect(roots.find((root) => root.name === 'e255')?.status).toBe('analysed');
			expect(roots.find((root) => root.name === 'e256')).toMatchObject({
				status: 'skipped',
				reason: 'recursion budget exhausted'
			});
			expect(response.nested).toMatchObject({ analysed: 256, skipped: 1 });
		});

		it('admits a carved file beside a root ZIP of 300 entries', { timeout: 60_000 }, async () => {
			const archive = zipFile(
				Array.from({ length: 300 }, (_, i) => ({ name: `e${i}`, data: binary(i) }))
			);
			const response = await analyse(concat(archive, lsbPng(REAL)));

			const carved = response.nested?.roots.find((root) => root.source === 'carved');
			expect(carved?.status).toBe('analysed');
			expect(allFindings(carved ? [carved] : [])).toContain(REAL);
		});

		it(
			'reads 300 streams that share a length, a head and a tail each once',
			{ timeout: 60_000 },
			async () => {
				const stream = (i: number) =>
					concat(new Uint8Array(64), noise(64, i + 1), new Uint8Array(64));
				const started = performance.now();
				const response = await analyse(
					zipFile(Array.from({ length: 300 }, (_, i) => ({ name: `s${i}`, data: stream(i) })))
				);

				expect(performance.now() - started).toBeLessThan(15_000);
				const roots = response.nested?.roots ?? [];
				expect(roots.filter((root) => root.reason?.startsWith('duplicate'))).toEqual([]);
				expect(response.nested).toMatchObject({ analysed: 256, skipped: 44 });
			}
		);

		it(
			'keeps 20,000 findings at their longest inside a mebi of characters',
			{ timeout: 120_000 },
			async () => {
				const entries = Array.from({ length: 200 }, (_, i) => ({
					name: `${i}`.padEnd(150, 'n'),
					data: concat(
						Uint8Array.of(0),
						...Array.from({ length: 100 }, (_, j) =>
							ascii(`flag{${`${i}_${j}_`.padEnd(250, 'x')}}\n`)
						)
					)
				}));

				const response = await analyse(zipFile(entries));

				expect(sentCharacters(response.nested?.roots ?? [])).toBeLessThanOrEqual(1 << 20);
				expect(response.nested?.findingsOmitted).toBeGreaterThan(0);
				expect(response.notes?.join(' ')).toContain('so the list stops partway');
			}
		);
	});

	it('answers plane and extract requests from the latest image it decoded', async () => {
		await analyse(encodePng(2, 1, 2, Uint8Array.of(1, 1, 1, 0, 0, 0)));

		const plane = await send({ kind: 'plane', id: 1, channel: 0, bit: 0 });
		if (plane.status !== 'plane') throw new Error(`plane failed: ${JSON.stringify(plane)}`);
		expect(Array.from(plane.pixels)).toEqual([255, 0]);

		await analyse(lsbPng(REAL));

		const extracted = await send({
			kind: 'extract',
			id: 1,
			columnMajor: false,
			channels: 'rgb',
			bit: 0,
			msbFirst: true
		});
		if (extracted.status !== 'extract') {
			throw new Error(`extract failed: ${JSON.stringify(extracted)}`);
		}
		expect(new TextDecoder().decode(extracted.bytes)).toContain(REAL);

		const next = await send({ kind: 'plane', id: 1, channel: 0, bit: 0 });
		if (next.status !== 'plane') throw new Error(`plane failed: ${JSON.stringify(next)}`);
		expect(next.pixels.length).toBe(32 * 32);
	});

	const unseen = (message: string) =>
		`The weather${[...message]
			.flatMap((c) => [...c.charCodeAt(0).toString(4).padStart(8, '0')])
			.map((digit) => '\u200c\u200d\u202c\ufeff'[Number(digit)])
			.join('')} is fine today.`;

	// One tar, which Python wrote and then packed two ways: a note, a flag and a PNG.
	const TAR_XZ =
		'/Td6WFoAAATm1rRGAgAhARYAAAB0L+Wj4Cf/ASFdADIbyI5009ugDJ3T14+2qRnsOLhZvTbCjPGvuND3x5rhNOLX22gesINdoB2ZPxekBcBUIpsT+ezoIMvyUhp5LyxDiTzoJxvBwpKu/38Q+Kx+Ke+QZd0UZ+ZJlPMSBywbWkgAcrDiYt+cQSm1KPmE9KzH5gSxhtpAqT2krnPJOzCYI2zOAkNYQlqV275GRHQfMqa1zrdNXdXX3Rj3HBxoPWHUsjw3xIh3RqSAfnGZfek5Zb8yQ3V1FEcuh2d81ay8cIwE28dV2GthphGmsgikCJ36QbvYyiP4A2vEV1WAJiNX7SMsd8q+6Wtb/pQiEL6/qXoj0Lw92fB7kVFwKNzjLwLOg8K5AnZNo/e+y+BW5rjF2NJrxeH/mVGePebb87wtOgAAAAAASGfMsGP5izwAAb0CgFAAAJ0fJJ6xxGf7AgAAAAAEWVo=';
	const TAR_BZ2 =
		'QlpoOTFBWSZTWceYnY8AAPL/9//WADBAgf+C9vV8AP/n3soQIEAFACFIAEABASAICDAA+JoaSZI0DIAAAaAAMgNNDQAA0GqnqMJjUDTEYmgADIDTQyAAANASSiIxpD1MT1NMmTIwE2kNGARkDQ0YTJLennfc9YFuBgZ9Mkj57ntkV5BxMAkcrFKmUnwYlMwDtNnYAfUYAVya46hQsD+jnx0aMaFtMDi4K/tHiPba/b/R+GyaAsqWAngYBGHC3ZEBEKIqtNcY3XzmBjp0yOuUpND4kkBMnHJOb3q1WEjGcyMqrtKY2tnlpRYxeG1+CANziBFHQctxDut8b+UAwB3hhjo66+ievVFDJ7UBXEl7IgVeJHPhbBzCS4VKREwApc4TRiAkqgAadCBeCYFJBk9IfQPx01h+2SHsddVR227NeNmIgB/F3JFOFCQx5idjwA==';
	const unbase64 = (text: string) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
	const IN_TAR = 'flag{inside_a_tarball}';
	const tarFile = (name: string, data: Uint8Array) => {
		const head = new Uint8Array(512);
		head.set(ascii(name));
		head.set(ascii(data.length.toString(8).padStart(11, '0')), 124);
		head.fill(32, 148, 156);
		const sum = head.reduce((total, byte) => total + byte, 0);
		head.set(ascii(`${sum.toString(8).padStart(6, '0')}\0 `), 148);
		return concat(head, data, new Uint8Array(1024 + ((512 - (data.length % 512)) % 512)));
	};

	it.each([
		['handout.tar.xz', TAR_XZ],
		['handout.tbz2', TAR_BZ2]
	])('opens %s down to the files in it', async (name, packed) => {
		const bytes = unbase64(packed).buffer;
		const response = await send({ kind: 'analyse', id: 1, name, bytes, flagTags: 'flag' });
		if (response.status !== 'ok') throw new Error(`analysis failed: ${JSON.stringify(response)}`);

		const [tar, ...others] = response.nested?.roots ?? [];
		expect(others).toEqual([]);
		expect(tar).toMatchObject({ name: 'handout.tar', source: 'archive', status: 'analysed' });
		// The PNG's own signature in the tar is the same file, so it is not listed again.
		expect(tar.children.map((child) => `${child.name} ${child.status}`)).toEqual([
			'docs/readme.txt analysed',
			'docs/flag.txt analysed',
			'docs/café.png analysed'
		]);
		expect(tar.damage).toBeUndefined();
		expect(tar.children[1].findings).toContainEqual(
			expect.objectContaining({ text: IN_TAR, origin: 'handout.tar / docs/flag.txt' })
		);
	});

	it('opens ZIP entries packed with bzip2 and xz', async () => {
		const response = await analyse(
			zipFile([
				{ name: 'a.tar', data: unbase64(TAR_BZ2), method: 12, size: 10240 },
				{ name: 'b.tar', data: unbase64(TAR_XZ).subarray(0, -40), method: 95, size: 10240 }
			])
		);

		const [first, second] = response.zip?.entries ?? [];
		expect(first).toMatchObject({ method: 'bzip2', flags: [IN_TAR] });
		expect(first.readError).toBeUndefined();
		expect(second).toMatchObject({ method: 'XZ', readError: 'the stream is cut short' });
		expect(allFindings(response.nested?.roots ?? [])).toContain(IN_TAR);
	});

	/** An NTFS image of files small enough to sit in their records. */
	const diskImage = (
		files: { name: string; stream?: string; data?: Uint8Array; stored?: Uint8Array }[],
		after = new Uint8Array()
	) => {
		const utf16 = (text: string) => Uint8Array.from([...text].flatMap((c) => [c.charCodeAt(0), 0]));
		const attribute = (kind: number, name: string, value: Uint8Array) => {
			const start = 24 + 2 * name.length;
			const out = new Uint8Array(Math.ceil((start + value.length) / 8) * 8);
			out.set([kind, 0, 0, 0, out.length, out.length >> 8]);
			out.set([name.length, 24], 9);
			out.set([value.length, value.length >> 8, 0, 0, start], 16);
			out.set(concat(utf16(name), value), 24);
			return out;
		};
		const record = (...attributes: Uint8Array[]) => {
			const out = new Uint8Array(1024);
			out.set(ascii('FILE'));
			out.set([56, 0, 1], 20);
			out.set(concat(...attributes, new Uint8Array(4).fill(255)), 56);
			return out;
		};
		const table = new Uint8Array(72);
		table.set([0x80, 0, 0, 0, 72, 0, 0, 0, 1]);
		table[32] = 64;
		table.set([0x11, 2 * (16 + files.length), 2], 64);
		const boot = new Uint8Array(1024);
		boot.set([0xeb, 0x52, 0x90, ...ascii('NTFS    '), 0, 2, 1]);
		boot.set([2], 48);
		boot.set([0xf6], 64);
		return concat(
			boot,
			record(table),
			new Uint8Array(15 * 1024),
			...files.map(({ name, stream = '', data = new Uint8Array(), stored }) => {
				const named = new Uint8Array(66);
				named[0] = 5;
				named.set([name.length, 3], 64);
				return record(
					attribute(0x30, '', concat(named, utf16(name))),
					stored ?? attribute(0x80, stream, data)
				);
			}),
			after
		);
	};

	it('opens a disk image, and joins the numbered streams hidden in its files', async () => {
		const hex = [...ascii(REAL)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
		const response = await analyse(
			diskImage([
				{ name: 'b.txt', stream: 'part1', data: ascii(hex.slice(9)) },
				{ name: 'a.txt', stream: 'part0', data: ascii(hex.slice(0, 9)) },
				{ name: 'a.txt', data: ascii('nothing to see') }
			])
		);

		expect(response.survey.format).toBe('NTFS disk image');
		const [joined, ...others] = response.nested?.roots ?? [];
		expect(joined).toMatchObject({
			name: 'part0 to part1, joined',
			source: 'archive',
			status: 'analysed',
			size: hex.length
		});
		expect(others.map((child) => `${child.name} ${child.status}`)).toEqual([
			'b.txt:part1 analysed',
			'a.txt:part0 analysed',
			'a.txt analysed'
		]);
		expect(allFindings([joined])).toContain(REAL);
	});

	it('puts a file a disk image keeps in pieces back together, up to where the image ends', async () => {
		const stored = new Uint8Array(80);
		stored.set([0x80, 0, 0, 0, 80, 0, 0, 0, 1]);
		stored[32] = 64;
		// Five clusters of 512 bytes, the last one cut short.
		for (const at of [40, 48, 56]) stored.set([0, 10], at);
		// The second cluster after the records, the first, a hole, and two past the end.
		stored.set([0x11, 1, 37, 0x11, 1, 0xff, 0x01, 1, 0x11, 2, 64], 64);
		const cluster = (text: string, at: number) => {
			const out = new Uint8Array(512).fill(0x2e);
			out.set(ascii(text), at);
			return out;
		};
		const half = REAL.length >> 1;
		const response = await analyse(
			diskImage(
				[{ name: 'a.txt', stored }],
				concat(cluster(REAL.slice(half), 0), cluster(REAL.slice(0, half), 512 - half))
			)
		);

		const [file] = response.nested?.roots ?? [];
		expect(file).toMatchObject({ name: 'a.txt', status: 'analysed', size: 3 * 512 });
		expect(file.damage).toBe('the NTFS disk image holds only part of it');
		expect(allFindings([file])).toContain(REAL);
	});

	it('lists a ZIP held in a tar once, under the tar', async () => {
		const zip = zipFile([{ name: 'flag.txt', data: ascii(REAL) }]);
		const response = await analyse(tarFile('inner.zip', zip));

		const [inner, ...others] = response.nested?.roots ?? [];
		expect(others).toEqual([]);
		expect(inner).toMatchObject({ name: 'inner.zip', source: 'archive', status: 'analysed' });
		expect(inner.children.map((child) => child.name)).toEqual(['flag.txt']);
	});

	it('opens a gzip file, and says when something follows it', async () => {
		const response = await analyse(concat(await deflated(ascii(REAL), 'gzip'), ascii('more')));

		expect(response.nested?.roots).toMatchObject([
			{ source: 'archive', size: REAL.length, damage: '4 bytes follow the end of the stream' }
		]);
		expect(allFindings(response.nested?.roots ?? [])).toContain(REAL);
	});

	it('opens a gzip stream carved out of another file, whatever follows it', async () => {
		const packed = await deflated(ascii(REAL), 'gzip');
		const response = await analyse(concat(lsbPng('nothing'), packed, ascii('more')));

		const carved = response.nested?.roots.find((node) => node.format === 'gzip stream');
		expect(carved).toMatchObject({ source: 'carved', status: 'analysed' });
		expect(carved?.children).toMatchObject([{ name: 'gzip stream, unpacked', status: 'analysed' }]);
		expect(carved?.children[0].damage).toBeUndefined();
		expect(allFindings(carved ? [carved] : [])).toContain(REAL);
	});

	it('follows a message hidden in the unseen characters of a file', async () => {
		const response = await analyse(new TextEncoder().encode(unseen(btoa(REAL))));
		const hidden = response.nested?.roots.find((node) => node.source === 'hidden');

		expect(hidden).toMatchObject({
			name: 'text hidden in zero-width characters',
			status: 'analysed',
			size: btoa(REAL).length
		});
		expect(allFindings(response.nested?.roots ?? [])).toContain(REAL);
	});

	describe('a QR code', () => {
		const SAYS = 'flag{square}';
		const ROWS =
			'1fd97f 104941 17555d 17525d 175c5d 104041 1fd57f 000c00 1e549d 1d2599 14fdeb 0d893b 1bc262 001678 1fc838 104f9c 17498e 175faa 175b48 1058f1 1fdacc'
				.split(' ')
				.map((row) => parseInt(row, 16));
		const SIDE = (ROWS.length + 8) * 4;

		/** The code four pixels to a square, in the colours a dark and a light square get. */
		function drawn(dark: number[], light: number[]): Uint8Array {
			return Uint8Array.from(
				Array.from({ length: SIDE * SIDE }, (_, i) => {
					const [x, y] = [((i % SIDE) >> 2) - 4, (Math.floor(i / SIDE) >> 2) - 4];
					return x >= 0 && (ROWS[y] >> (20 - x)) & 1 ? dark : light;
				}).flat()
			);
		}

		const codes = (response: Awaited<ReturnType<typeof analyse>>) =>
			(response.nested?.roots ?? []).filter((node) => node.source === 'code');

		it('is read as it looks, and in one bit of one colour', async () => {
			const plain = await analyse(encodePng(SIDE, SIDE, 2, drawn([20, 20, 20], [240, 240, 240])));
			expect(codes(plain)).toMatchObject([
				{ name: 'QR code in the picture', status: 'analysed', says: SAYS, size: SAYS.length }
			]);
			expect(allFindings(plain.nested?.roots ?? [])).toContain(SAYS);

			const hidden = await analyse(encodePng(SIDE, SIDE, 2, drawn([80, 91, 100], [80, 90, 100])));
			expect(codes(hidden).map(({ name, says }) => [name, says])).toEqual([
				['QR code in green bit 0', SAYS]
			]);
		});

		it.each(['image/jpeg', 'image/webp'])('is read from %s, inside a ZIP too', async (type) => {
			const canvas = new OffscreenCanvas(SIDE, SIDE);
			const pixels = drawn([20, 20, 20, 255], [240, 240, 240, 255]);
			canvas
				.getContext('2d')!
				.putImageData(new ImageData(new Uint8ClampedArray(pixels), SIDE, SIDE), 0, 0);
			const file = new Uint8Array(await (await canvas.convertToBlob({ type })).arrayBuffer());

			expect(codes(await analyse(file)).map((node) => node.says)).toEqual([SAYS]);
			const zipped = await analyse(zipFile([{ name: 'photo', data: file }]));
			const entry = zipped.nested?.roots.find((node) => node.name === 'photo');
			expect(entry?.children.map(({ source, says }) => [source, says])).toContainEqual([
				'code',
				SAYS
			]);
		});
	});

	it('reads what a paste hides, down to the spaces it ends with', async () => {
		const hiddenOf = async (text: string) => {
			const response = await send({ kind: 'peel', id: 1, text, flagTags: 'flag' });
			if (response.status !== 'peel') throw new Error(`peel failed: ${JSON.stringify(response)}`);
			return response;
		};

		const encoded = await hiddenOf(unseen(btoa(REAL)));
		expect(encoded.hidden).toMatchObject([
			{
				how: 'zero-width characters',
				text: btoa(REAL),
				found: REAL,
				then: { through: ['base64'], result: REAL }
			}
		]);

		const bits = [...REAL].map((c) => c.charCodeAt(0).toString(2).padStart(8, '0')).join('');
		const spaces = bits.replaceAll('0', ' ').replaceAll('1', '\t');
		const spaced = await hiddenOf(`Nothing to see here.${spaces}`);
		expect(spaced.hidden).toMatchObject([{ how: 'trailing whitespace', found: REAL, then: null }]);
		expect(spaced.input).toBe('Nothing to see here.');

		const both = await hiddenOf(unseen('the first message') + spaces);
		expect(both.hidden.map(({ how, text }) => [how, text])).toEqual([
			['zero-width characters', 'the first message'],
			['trailing whitespace', REAL]
		]);

		expect((await hiddenOf('The weather is fine today.')).hidden).toEqual([]);
	});

	it('says when a paste has more readings than it follows', { timeout: 120_000 }, async () => {
		const peelOf = async (text: string) => {
			const response = await send({ kind: 'peel', id: 1, text, flagTags: 'flag' });
			if (response.status !== 'peel') throw new Error(`peel failed: ${JSON.stringify(response)}`);
			return response.peel;
		};

		const token = `%${'25'.repeat(6)}41&${'#38;'.repeat(6)}#65;=${'3D'.repeat(6)}41 `;
		expect((await peelOf(token.repeat(Math.floor((256 << 10) / token.length)))).searchCut).toBe(
			true
		);
		expect((await peelOf(btoa('flag{nothing_unseen}'))).searchCut).toBe(false);
	});

	it('breaks RSA off the page, and only for a paste that names a key', async () => {
		const rsaOf = async (text: string) => {
			const response = await send({ kind: 'peel', id: 1, text, flagTags: 'flag' });
			if (response.status !== 'peel') throw new Error(`peel failed: ${JSON.stringify(response)}`);
			return response.rsa;
		};

		expect((await rsaOf('n = 3233, e = 17'))?.recovered.length).toBeGreaterThan(0);
		expect(await rsaOf('the quick brown fox')).toBeNull();
	});

	it('extracts a message written a column at a time the way the sweep found it', async () => {
		const [width, height] = [32, 32];
		const bits = Array.from(ascii(REAL)).flatMap((byte) =>
			Array.from({ length: 8 }, (_, bit) => (byte >> (7 - bit)) & 1)
		);
		const pixels = new Uint8Array(width * height * 3).fill(0x40);
		bits.forEach((bit, i) => {
			const step = Math.floor(i / 3);
			const pixel = (step % height) * width + Math.floor(step / height);
			pixels[pixel * 3 + (i % 3)] |= bit;
		});

		const response = await analyse(encodePng(width, height, 2, pixels));
		const hit = response.sweep?.candidates.find((candidate) => candidate.flags.includes(REAL));
		if (!hit) throw new Error('the sweep did not find it');
		expect(hit.columnMajor).toBe(true);

		const extracted = await send({
			kind: 'extract',
			id: 1,
			channels: hit.channels,
			bit: hit.bit,
			msbFirst: hit.msbFirst,
			columnMajor: true
		});
		if (extracted.status !== 'extract') throw new Error(JSON.stringify(extracted));
		expect(new TextDecoder().decode(extracted.bytes)).toContain(REAL);
		expect(extracted.label).toContain('by column');
	});

	it(
		'says when a capture has more disagreeing segments than it tries',
		{ timeout: 60_000 },
		async () => {
			const { notes } = await analyse(captureArguing(65_538));

			expect(notes?.join(' ')).toContain('more disagreeing TCP segments than Trawl tries');
		}
	);

	it('says when a capture saved fewer bytes of a packet than it carried', async () => {
		worker = new AnalysisWorker();
		const whole = new Uint8Array(
			await (await fetch('/samples/network/http-flag.pcap')).arrayBuffer()
		);
		const snapped = whole.slice();
		// The first record's original length, past what it says it saved.
		const view = new DataView(snapped.buffer);
		const little = view.getUint32(0, true) === 0xa1b2c3d4;
		view.setUint32(24 + 12, view.getUint32(24 + 8, little) + 100, little);

		expect((await analyse(whole)).notes).toEqual([]);
		expect((await analyse(snapped)).notes?.join(' ')).toContain('saved with fewer bytes');
	});

	it('fails a plane request plainly when there are no pixels to read', async () => {
		await analyse(ascii('not an image'));

		const response = await send({ kind: 'plane', id: 1, channel: 0, bit: 0 });

		expect(response.status).toBe('error');
	});

	it(
		'stops the walk when its clock runs out and keeps what the file itself gave',
		{ timeout: 180_000 },
		async () => {
			// AES tries every pairing of these, which is about as long as anything takes on a
			// file this size, and the entries together come to several times what the walk is
			// given. Each starts a byte further on, so none is a duplicate of another.
			const ciphertexts = Array.from({ length: 24 }, (_, i) =>
				btoa(String.fromCharCode(...noise(4096, i + 1)))
			);
			const keys = Array.from({ length: 64 }, (_, i) => hex(noise(32, i + 100)));
			const blob = ascii(`${[...ciphertexts, ...keys].join(' ')} ${REAL}`);

			const response = await analyse(
				zipFile(Array.from({ length: 96 }, (_, i) => ({ name: `c${i}`, data: blob.subarray(i) })))
			);

			expect(response.survey.flags.map((flag) => flag.text)).toContain(REAL);
			expect(response.zip?.entries.length).toBe(96);
			expect(response.nested?.capped).toBe(true);
			expect(
				response.nested?.roots.some(
					(child) =>
						child.status === 'skipped' &&
						child.reason === 'the time budget for nested files ran out'
				)
			).toBe(true);
			expect(response.notes?.join(' ')).toMatch(/time budget for nested files ran out/);
		}
	);

	describe('in a set with others', () => {
		/** Reads files the way the page does, and gives back the last result of each. */
		async function set(files: Record<string, Uint8Array>) {
			const names = Object.keys(files);
			const last: Extract<AnalysisResponse, { status: 'ok' }>[] = [];
			await readSet(
				names,
				async (at, known) => {
					const response = await send({
						kind: 'analyse',
						id: at + 1,
						name: names[at],
						bytes: files[names[at]].slice().buffer,
						flagTags: 'flag',
						known
					});
					if (response.status !== 'ok') throw new Error(JSON.stringify(response));
					last[at] = response;
					return response.shared;
				},
				() => false
			);
			return Object.fromEntries(names.map((name, at) => [name, last[at]]));
		}
		const found = (response: { nested?: { roots: NestedArtifact[] } | null }) =>
			allFindings(response.nested?.roots ?? []);
		const lockedZip = async (password: string, inside = REAL, aes = false) =>
			zipFile([await locked('flag.txt', ascii(inside), password, { aes })]);
		const note = ascii('The password is "hunter2".');

		it.each([
			['before', 'a.txt', 'z.zip'],
			['after', 'z.txt', 'a.zip']
		])('opens a ZIP with a password from a file read %s it', async (_, text, zip) => {
			const files = [text, zip].sort();
			const contents = { [text]: note, [zip]: await lockedZip('hunter2') };
			const results = await set(Object.fromEntries(files.map((name) => [name, contents[name]])));

			expect(found(results[zip])).toContain(REAL);
			expect(results[zip].zip!.entries[0].openedWith).toEqual({ key: 'hunter2', origin: text });
			expect(found(results[text])).not.toContain(REAL);
		});

		it('opens two ZIPs with one password', async () => {
			const results = await set({
				'a.zip': await lockedZip('hunter2', 'flag{the_first}'),
				'b.zip': await lockedZip('hunter2', 'flag{the_second}', true),
				'c.txt': note
			});
			expect(found(results['a.zip'])).toContain('flag{the_first}');
			expect(found(results['b.zip'])).toContain('flag{the_second}');
		});

		it('opens one ZIP with the password inside another', async () => {
			const results = await set({
				'a.zip': await lockedZip('opening'),
				'b.zip': await lockedZip('hunter2', 'password: opening'),
				'c.txt': note
			});
			expect(found(results['a.zip'])).toContain(REAL);
		});

		const enciphered = (word: string) => {
			let at = 0;
			return REAL.replace(/[a-z]/g, (letter) => {
				const shift = word.charCodeAt(at++ % word.length) - 97;
				return String.fromCharCode(((letter.charCodeAt(0) - 97 + shift) % 26) + 97);
			});
		};

		it('reads a cipher with a word its own file holds, once another file labels it', async () => {
			const results = await set({
				'a.zip': zipFile([
					{ name: 'cipher.txt', data: ascii(enciphered('orchard')) },
					{ name: 'words.txt', data: ascii('orchard') }
				]),
				// Opened in the second round, so the first file is read a third time.
				'b.zip': await lockedZip('hunter2', 'password: later'),
				'c.txt': ascii('key: orchard'),
				'd.txt': note
			});
			expect(found(results['a.zip'])).toContain(REAL);
			const passedOn = results['a.zip'].shared.keys.find(({ text }) => text === 'orchard');
			expect(passedOn?.sure).toBe(false);
		});

		it("tries a file's own keys, however deep, before any from another file", async () => {
			const results = await set({
				'a.zip': zipFile([
					await locked('inner.txt', ascii('password: second'), 'first'),
					await locked('next.txt', ascii('nothing'), 'second'),
					await locked('last.txt', ascii(REAL), 'third'),
					{ name: 'readme.txt', data: ascii('password: first') }
				]),
				'b.txt': ascii('password: second'),
				'c.txt': ascii('password: third')
			});
			const origins = results['a.zip'].zip!.entries.map((entry) => entry.openedWith?.origin);
			expect(origins.slice(0, 3)).toEqual(['readme.txt', expect.stringMatching(/inner/), 'c.txt']);
		});

		it('names the file a key came from, however long its path', async () => {
			const path = `${'a-long-folder-name/'.repeat(4)}notes.txt`;
			const results = await set({ [path]: note, 'z.zip': await lockedZip('hunter2') });
			const names = everyNode(results['z.zip'].nested!.roots).map(({ name }) => name);
			expect(names.join()).toMatch(/opened with.*…\S*notes\.txt/);
		});

		it('reads a cipher right when its own file holds a near miss', async () => {
			const vigenere = enciphered('orchard');
			const results = await set({
				'a.zip': zipFile([
					{ name: 'cipher.txt', data: ascii(vigenere) },
					{ name: 'hint.txt', data: ascii('key: orchids') }
				]),
				'b.txt': ascii('key: orchard')
			});
			const flags = found(results['a.zip']).filter((text) => text.includes('{'));
			expect(new Set(flags)).toEqual(new Set([vigenere, REAL]));
		});

		it('finds the password beside a file of 5,000 lines', { timeout: 60_000 }, async () => {
			const lines = Array.from({ length: 5000 }, (_, i) => `password: wrong${i}`).join('\n');
			const results = await set({
				'a.zip': await lockedZip('hunter2'),
				'b.txt': ascii(lines),
				'c.txt': ascii('hunter2')
			});
			expect(found(results['a.zip'])).toContain(REAL);
		});

		it('leaves a ZIP shut when no file has its password, and says where it looked', async () => {
			const results = await set({ 'a.zip': await lockedZip('nowhere'), 'b.txt': note });
			expect(results['a.zip'].zip!.entries[0].notOpened).toMatch(/in these files/);
		});

		describe('with a file steghide hid', () => {
			const cover = async (name: string) =>
				new Uint8Array(await (await fetch(COVERS[`${COVER_FOLDER}${name}`])).arrayBuffer());
			const hidden = (response: { nested?: { roots: NestedArtifact[] } | null }) =>
				everyNode(response.nested?.roots ?? []).filter(({ source }) => source === 'steghide');
			const FLAG = 'picoCTF{st3gh1de_reads_this_one}';

			it('opens it with no passphrase', async () => {
				const response = await analyse(await cover('plain-cgray.jpg'), 'picoCTF');
				expect(hidden(response).map(({ name }) => name)).toEqual([
					'secret.txt, hidden by steghide'
				]);
				expect(allFindings(response.nested!.roots)).toContain(FLAG);
			});

			it.each(['pass-c420.jpg', 'pass-c8.bmp', 'pass-w8m.wav', 'raw-mu.au'])(
				'opens %s with a password beside it, and one in another file',
				async (name) => {
					const data = await cover(name);
					const beside = await analyse(
						zipFile([
							{ name, data },
							{ name: 'n.txt', data: note }
						])
					);
					expect(hidden(beside).map((node) => node.name)).toEqual([
						'secret.txt, hidden by steghide with "hunter2" from n.txt'
					]);
					const apart = await set({ [name]: data, 'n.txt': note });
					expect(hidden(apart[name]).map((node) => node.name)).toEqual([
						'secret.txt, hidden by steghide with "hunter2" from n.txt'
					]);
				}
			);

			it('names a cipher it does not open', async () => {
				const results = await set({ 'a.bmp': await cover('blowfish.bmp'), 'n.txt': note });
				const [node, ...rest] = hidden(results['a.bmp']);
				expect(rest).toEqual([]);
				expect(node.status).toBe('skipped');
				expect(node.reason).toMatch(/encrypted with Blowfish in CBC mode/);
			});

			it('tries every picture with the password one of them was opened by', async () => {
				const data = await cover('pass-c8.bmp');
				const files = ['pass-c420.jpg', 'pass-w8m.wav', 'pass-c8.bmp'];
				const parts = await Promise.all(
					files.map(async (name) => ({ name, data: await cover(name) }))
				);
				const response = await analyse(
					zipFile([...parts, { name: 'copy.bmp', data }, { name: 'n.txt', data: note }])
				);
				expect(hidden(response).map(({ status }) => status)).toEqual([
					'analysed',
					'skipped',
					'skipped'
				]);
				expect(hidden(response)[1].reason).toMatch(/duplicate of/);
			});

			it('says nothing of a picture that holds none', async () => {
				const results = await set({ 'a.jpg': await cover('pass-c420.jpg'), 'n.txt': ascii('no') });
				expect(hidden(results['a.jpg'])).toEqual([]);
			});
		});

		it('answers about a file handed back to it, and not about the last one read', async () => {
			const first = plainPng();
			await analyse(first);
			const before = await send({ kind: 'plane', id: 1, channel: 0, bit: 0 });
			await send({
				kind: 'analyse',
				id: 2,
				name: 'other',
				bytes: note.slice().buffer,
				flagTags: ''
			});
			expect((await send({ kind: 'plane', id: 1, channel: 0, bit: 0 })).status).toBe('stale');

			const held = await send({ kind: 'hold', id: 1, bytes: first.slice().buffer });
			expect(held).toEqual({ id: 1, status: 'held' });
			expect(await send({ kind: 'plane', id: 1, channel: 0, bit: 0 })).toEqual(before);
			expect(before.status).toBe('plane');
		});
	});

	describe('with a password somewhere in it', () => {
		const text = (name: string, content: string): Put => ({ name, data: ascii(content) });
		const opened = (response: { nested?: { roots: NestedArtifact[] } | null }) =>
			everyNode(response.nested?.roots ?? []).filter((node) => node.name.includes('opened with'));

		it.each([
			{ aes: false, deflate: false },
			{ aes: false, deflate: true },
			{ aes: true, deflate: false },
			{ aes: true, deflate: true }
		])('opens a locked ZIP entry with one from the entry beside it: %o', async (how) => {
			const response = await analyse(
				zipFile([
					await locked('flag.txt', ascii(REAL), 'hunter2', how),
					text('readme.txt', 'The password is "hunter2".')
				])
			);

			expect(opened(response).map((node) => node.name)).toEqual([
				'flag.txt, opened with "hunter2" from readme.txt'
			]);
			expect(allFindings(response.nested!.roots)).toContain(REAL);
			const entry = response.zip!.entries[0];
			expect(entry.openedWith).toEqual({ key: 'hunter2', origin: 'readme.txt' });
			expect(entry.text).toBe(REAL);
			expect(entry.notOpened).toBeUndefined();
			expect(writeupMarkdown(response, [], [])).toContain(
				'opened with the password `hunter2` from `readme.txt`'
			);
		});

		it('reads one that is base64 in the middle of a sentence', async () => {
			const response = await analyse(
				zipFile([
					await locked('flag.txt', ascii(REAL), 'correct-horse'),
					text('note.txt', `Try ${btoa('correct-horse')} on the other file, then come back.`)
				])
			);

			expect(allFindings(response.nested!.roots)).toContain(REAL);
		});

		it('uses one found inside an entry that was itself locked', async () => {
			const response = await analyse(
				zipFile([
					await locked('last.txt', ascii(REAL), 'second'),
					await locked('first.txt', ascii('password: second'), 'opening'),
					text('readme.txt', 'password: opening')
				])
			);

			expect(opened(response)).toHaveLength(2);
			expect(allFindings(response.nested!.roots)).toContain(REAL);
		});

		it('opens a ZIP appended to a PNG with a text chunk', async () => {
			const png = withChunks(plainPng(), pngChunk('tEXt', ascii('Comment\0hunter2')));
			const archive = zipFile([await locked('flag.txt', ascii(REAL), 'hunter2', { aes: true })]);
			const response = await analyse(concat(png, archive));

			expect(allFindings(response.nested!.roots)).toContain(REAL);
			expect(opened(response)[0].name).toMatch(/opened with "hunter2" from .*Comment/);
		});

		it('deciphers AES in one entry with a key from another', async () => {
			const key = ascii('sixteen byte key');
			const iv = noise(16, 5);
			const aes = await crypto.subtle.importKey('raw', key, 'AES-CBC', false, ['encrypt']);
			const body = new Uint8Array(
				await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, aes, ascii(`Well done: ${REAL}`))
			);
			const response = await analyse(
				zipFile([text('cipher.txt', hex(concat(iv, body))), text('key.txt', 'sixteen byte key')])
			);

			expect(allFindings(response.nested!.roots)).toContain(REAL);
		});

		it('deciphers a Vigenère flag and a XORed PNG with keys from comments', async () => {
			const word = 'orchard';
			let at = 0;
			const vigenere = REAL.replace(/[a-z]/g, (letter) => {
				const shift = word.charCodeAt(at++ % word.length) - 97;
				return String.fromCharCode(((letter.charCodeAt(0) - 97 + shift) % 26) + 97);
			});
			const png = withChunks(plainPng(), pngChunk('tEXt', ascii('Comment\0flag{under_the_xor}')));
			const pad = ascii('longkey');
			const response = await analyse(
				zipFile([
					text('cipher.txt', vigenere),
					{ name: 'image.enc', data: png.map((byte, i) => byte ^ pad[i % pad.length]) },
					text('notes.txt', 'key: orchard\nxor key: longkey')
				])
			);

			const found = allFindings(response.nested!.roots);
			expect(found).toContain(REAL);
			expect(found).toContain('flag{under_the_xor}');
		});

		it('deciphers with the right key when a near one opened an entry or came first', async () => {
			const key = ascii('hunter2');
			const sealed = ascii(REAL).map((byte, at) => byte ^ key[at % key.length]);
			const response = await analyse(
				zipFile([
					await locked('other.txt', ascii('nothing much'), 'hunter3'),
					text('cipher.txt', hex(sealed)),
					text('early.txt', 'password: hunter3'),
					...Array.from({ length: 20 }, (_, i) => ({ name: `n${i}`, data: noise(64, i + 9) })),
					text('late.txt', 'password: hunter2')
				])
			);

			const flags = allFindings(response.nested!.roots).filter((found) => found.includes('{'));
			expect(new Set(flags)).toEqual(new Set([REAL]));
		});

		it('refuses a locked entry whose real length is past the limit', async () => {
			const entry = await locked('big.bin', ascii(REAL), 'hunter2');
			const data = new Uint8Array(65 * MEBIBYTE);
			data.set(entry.data);
			const lying: Put = { ...entry, data, stored: 0, local: [data.length, REAL.length] };
			const response = await analyse(zipFile([lying, text('readme.txt', 'password: hunter2')]));

			expect(response.zip!.entries[0].notOpened).toBe('encrypted, and larger than Trawl opens');
		});

		it('spends nothing on runs in a text that decode to noise', async () => {
			const runs = Array.from({ length: 2000 }, (_, i) => base64(noise(96, i + 1)));
			const started = performance.now();
			const response = await analyse(ascii(runs.map((run) => `one: ${run} and on`).join('\n')));

			expect(performance.now() - started).toBeLessThan(10_000);
			expect(response.nested?.roots).toEqual([]);
		});

		it('says how many it tried on an entry that stayed shut', async () => {
			const words = Array.from({ length: 500 }, (_, i) => `word${i}`).join('\n');
			const response = await analyse(
				zipFile([
					await locked('flag.txt', ascii(REAL), 'nowhere'),
					await locked('aes.txt', ascii(REAL), 'nowhere', { aes: true }),
					text('words.txt', words)
				])
			);

			expect(opened(response)).toEqual([]);
			for (const entry of response.zip!.entries.slice(0, 2)) {
				expect(entry.notOpened).toMatch(/none of 50\d possible passwords in this file opened it/);
			}
		});

		it('refuses an AES entry changed since it was locked', async () => {
			const entry = await locked('flag.txt', ascii(REAL), 'hunter2', { aes: true });
			entry.data[20] ^= 1;
			const response = await analyse(zipFile([entry, text('readme.txt', 'password: hunter2')]));

			expect(opened(response)).toEqual([]);
			expect(response.zip!.entries[0].notOpened).toContain('possible password');
		});

		it('says when a file holds more of them than it tries', async () => {
			const lines = Array.from({ length: 5000 }, (_, i) => `guess number ${i}`).join('\n');
			const response = await analyse(
				zipFile([await locked('flag.txt', ascii(REAL), 'nowhere'), text('lines.txt', lines)])
			);

			expect(response.notes?.join(' ')).toContain('more possible passwords than');
		});

		it('opens a locked entry listed before 250 ordinary ones', async () => {
			const response = await analyse(
				zipFile([
					await locked('flag.txt', ascii(REAL), 'hunter2'),
					text('readme.txt', 'password: hunter2'),
					...Array.from({ length: 270 }, (_, i) => ({ name: `n${i}`, data: noise(64, i + 9) }))
				])
			);

			expect(allFindings(response.nested!.roots)).toContain(REAL);
		});

		it.each([false, true])('opens a locked bomb only up to the limit, AES: %s', async (aes) => {
			const bomb = await locked('bomb', new Uint8Array(40 * MEBIBYTE), 'hunter2', {
				aes,
				deflate: true
			});
			const response = await analyse(
				zipFile([{ ...bomb, size: 10 }, text('readme.txt', 'password: hunter2')])
			);

			const [node] = opened(response);
			expect(node.size).toBe(16 * MEBIBYTE);
			expect(node.damage).toContain('only the first 16,777,216 bytes were read');
		});

		it('opens an entry whose directory claims less data than it has', async () => {
			const entry = await locked('flag.txt', ascii(REAL), 'hunter2', { aes: true });
			const lying: Put = { ...entry, stored: 20, local: [entry.data.length, REAL.length] };
			const response = await analyse(zipFile([lying, text('readme.txt', 'password: hunter2')]));

			expect(allFindings(response.nested!.roots)).toContain(REAL);
		});

		it(
			'gets through 300 AES entries and a full pool inside its clock',
			{ timeout: 180_000 },
			async () => {
				const entries = await Promise.all(
					Array.from({ length: 300 }, (_, i) =>
						locked(`e${i}`, ascii(`${i}`), 'nowhere', { aes: true, seed: i + 1 })
					)
				);
				const lines = Array.from({ length: 1200 }, (_, i) => `password${i}: a${i}`).join('\n');
				const started = performance.now();
				const key = ascii('a77');
				const sealed = hex(ascii(REAL).map((byte, at) => byte ^ key[at % key.length]));
				const response = await analyse(
					zipFile([...entries, text('lines.txt', lines), text('cipher.txt', sealed)])
				);

				expect(performance.now() - started).toBeLessThan(60_000);
				expect(allFindings(response.nested!.roots)).toContain(REAL);
				const reasons = response.zip!.entries.slice(0, 300).map((entry) => entry.notOpened ?? '');
				expect(reasons.filter((why) => why.includes('past the 256'))).toHaveLength(44);
				const tried =
					/none of 5\d\d possible passwords|time ran out after [\d,]+ of 5\d\d possible/;
				expect(reasons.filter((why) => tried.test(why))).toHaveLength(256);
			}
		);

		it('reports nothing from a Vigenère text under keys that are all wrong', async () => {
			const words = Array.from({ length: 1200 }, (_, i) =>
				String.fromCharCode(...noise(8, i + 1).map((byte) => 97 + (byte % 26)))
			);
			const response = await analyse(
				zipFile([
					text('cipher.txt', 'wcvn{lfg_iegc_ogl}'),
					text('words.txt', words.map((word) => `key: ${word}`).join('\n'))
				])
			);

			const names = everyNode(response.nested!.roots).map((node) => node.name);
			expect(names).toEqual(['cipher.txt', 'words.txt']);
		});
	});
});
