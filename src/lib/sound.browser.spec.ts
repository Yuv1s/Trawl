import { afterEach, describe, expect, it, vi } from 'vitest';
import { encodeWavPcm16 } from '$lib/tour/wav-encode';
import { soundOf } from './sound';
import type { AnalysisRequest, AnalysisResponse } from './worker/protocol';

const unbase64 = (text: string) =>
	Uint8Array.from(atob(text), (c) => c.charCodeAt(0)).buffer as ArrayBuffer;

/** `static/samples/cuttlefish/wav-dtmf.wav` through ffmpeg: libmp3lame at 8 kbit/s, libopus at 6. */
const MP3 =
	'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';
const OPUS =
	'T2dnUwACAAAAAAAAAAAAAAAAAAAAAGS5xGoBE09wdXNIZWFkAQE4AUAfAAAAAABPZ2dTAAAAAAAAAAAAAAAAAAABAAAASZW+VAEuT3B1c1RhZ3MGAAAAZmZtcGVnAQAAABQAAABlbmNvZGVyPUxhdmMgbGlib3B1c09nZ1MAAIC7AAAAAAAAAAAAAAIAAABOQZDdMgcGBgYGDx0YGhoZGx0dGg8MCgkIDRISDg8UDw8PDg8KCgoKEh8YGhoaGx0dFg0JCggICAvmOyOrYAgIrLMOxggIrLMOxggIrLMOxggIrLMOxgiFgmnDibvLf3OXqwxtqAi2flwdAlXYQs3nAouewYRieuu2nRXZkBBNZU7QCLBoa1o/p0wb/AjTzL8gbEHH5+9vddXNCLBNLC8HuKzkXur1zbFRqNZyfU30rk55GnAIsGhrWjV3xKpc5mrMn0CeLjMtbJtktrC6gAiwaGtaN71OGJCoi9/eDFMQeFQY8Eg9vQwIsGhrWjVJtve9aQd6xw3NULoWo4JwIhLywsAIsGhrWjV3xKpc6R6M8qL0tMdAnfSF5UzEphLLNQiwci6BoxJWMvrKHqITTfZagX0W2MaLCfmXOLrACLByLoGjGsnMrz+/AF0PCRY38emERLagHJ4IBnYd4E+G0FkIj7e479gIP2HgAASDfBeEF4AIN77gAIhrkWUCCBP6+tVSAV0wCAmG7bYEGiAIhXF0xtqN2eRk/kqaCLWX8ywJbrKdk+7qVvgUCldECK67Qg1GnCQyE0Qxk+gBB2sICK6gQmPY8n8lT7pBbI0IrrtCDUacJDITRDPWsjsIrr0VaFvVkqKmn8UTsxkEEjaIgAiuoEJj2O/037V6XeziQAiuu0INRpwkMhNELIOwTwiuu0INRpwkMRwqHyQt0giuoDkgOO95x7/boe8iCAZy4SAlEf5u1m99O2AZCD79QAA6X4nE9wg0NUABSsWRdmAIDMtbHXbY6RKACAig7bgdpoKMgAi8DZWk44qR6fMemKowgLFmgAi3ZRoehAf6jTRyaQnWwP5twxlu8FpsovBfNif/YUAIr9JSEsdMpunxWUEtg3NcQ4c4gt4f3uAIrpyTRexn+T/5ouzcrF1vkCqSEJopxjUyrgiup4xxmwJ3QWtQyJlMKdNlcEGKm+YPFybACK6clSr4sHyzAeDWwYubAdeLZA9fz/VSRMAIrrytAyWlcIAesoYkKlErSHeUxWTScVU7OHgIrpyTRexn+T/5ov4/N0ipgw8TpSbkOnSpvUobQAiu6WkcztLqRLXCRBBByPG0id/ZkgQN/nYiHWuACLAVHpl+vSraDmOBW6YVYrDxF8ts4AgGbtEgGuWC1IGVKyQIPU4AADpfhPsIKqmAAUK7R17ACAig7SMNqjwICKp+hdlIgE9nZ1MABPj0AAAAAAAAAAAAAAMAAAB0cCnSEBQfHSAiHxsZFyEQCgkICAcIvA2VoHBlfSfiunQGghyAtKsWgAi3ZMgw1uF0zICWrwIYWqlzVSmtU8lmKoOAtFzhdeAIrTmPdp0Xqt7XB+Kk9A3RXitAZTwSWhFyeEfGgAiuucap4KcgT+1MX7MIe2IqQ8FO8faGYd4vXWTKyWdwCK65xqngpyBP7UxlQDdFy6SY/eJPijmS+b/nZq60eihAoAiuucap4KcgT+1Man5wbPhNPgBrWKDujwFG9+KnI8AIromHm7e+q8AN9nIszAS3nTuxD4ap1N6OlkAIromHm7e+q1KrI0xHhmeR3CiDddRJ7cDNCK6a/HOo7vjgrxUC3fGeutLOsLpbqMAIrqsyREFqFBuL/cQ2K8a+1GvsU2W9yVtlkK1MONYai5YIBnYjkDpFsQFIySCknrEuCD9wQAAEg3wU8Ag5X8AAiO6glAgaRBedc8PWCAmG7RimM4AICZB+hd3G';
/** The first tenth of a second of `wav-lsb.wav` there, as FLAC. */
const FLAC =
	'ZkxhQwAAACIIAAgAAAC+AAPvBWIg8AAACJ3tkzsrW3LNlxfQnWBK5iBwhAAADgYAAABmZm1wZWcAAAAA//i2CAC1YAACAAP//wAAAAAAAwADAAYABgANAA8ADgARABEAFAAYABjmosAbDf9L1W/NzzGeD4BSf5L/Y//8DtAv8KdgkMAUeg4AYCQ2LxIE3iaiIwE1ocFkIE4iBmCJmCLRpiECMQ1ETsIaEoUSxowScCUKhoTIJlXQJRiXCEJDU4QkhBBxDaBEUx5BYpwyJNdpCMERsFrIaAloRPNEQEoaocCEIajQJMwWIckIF40VEEyc8CGFiKGLJKMkF6MWVCJkKGygsoiGyRlIvUypE2JErLZCEyBQMWEQrkREUk9SCZUW/ISNrUFMYjsQiMnrERRHCyYUxLYJiRZYYTIniCTaEMWiIYsJlwIwTjLBQ0iIQ0o8hEE8iGliEehEpxDF6hCjmxPCNCUwcFFicEkrYlIiCBeiCngTRBbFsEZYk3wmEaGQTGE8EchDCQaEhQhoSiJMoMQqIE5BqCIYWjEKZHAlhTIvBJ4hwEFNS9QQtihoF0mghcdgSMKOAncsoeEYhiGWYTiPhGJpKLpCASTIokJBBLgWLyRogTsRxkGgmmhlCxoWZCsSNCCZeiJwJNJyC0SFu5IUcFwRwRCYsciIsWjE8QRGhwkJlQo0TCYiBfBfoIhZ5KqS20TZIcZiMlhTadQkAhQ8EIUhYQUEoRSYiCJpxeUcdhoKMt8gmRx6IEmI6EFpOhQEyifiVEkdEUKWa2EQL4Sw0JCWaFQJY+AkMgr0RiiAnCSMSiKLSBNMHBaPLhmiORMei6IoCmUSEQQkQIgQjC0EiFMWJpMjjU+JMdjSIy1SFvoIixFHEEEJkxGkgvwQ8QmpE1EwWkNEiCjskQLvHBIRE3BOQmITYWECMjhCREMpEsaFiHoR7HuWm2ZDCcCU4isQIQISEWIiAiCEKQLYgjEhycEMngNyREPBplRhWIiOCE4ksE4gWhI0pRLSDUEJia9hMgkxJi2tCURJBp2IqETYmCpGIIScIoIVQwRkJEOiz0aGpjh9o/hRmCYKIsCIWQQQBEiQJECQUIkjFwJxDZQbjNbDC5z7HCJAkw8FpAJLT0JJEE2iTnEhXwLxKZBQYRNSCpgnirLIaBZGEjgTKBYuyARQhNgpxQKhiMyOYTMbNpmYjzK0GQTBEsEIEFIggRAIkAsQJZCJBI8gj2Gkhm9iZqYazaBYhPUNAiCoS2EEwsmRME2kUhHEj1hEUTUSaEmEUMLU5gS6J4lCjESwoSIFCR4sIhCaRmiJke28Y2lHhh4Rw4FQkiIQUBBQgSEBAIECExEKASFkwp+3ZskeBuGpseEy5AnmLAiXIhEWFITrJYQRmCQZgl7BYTEcCIYjIgnSBPKeInBAKKP/+GYIAZwHQP1e5z1tAch3S32CuVSjUL38e/m4N3b1tjV1drY2Nzj5OPo6e7w8e/x8fHu7eTi4tXRzMPHTlReYW91fiQSycWC6XTAZDIYjQYDEXS0VieTSQRnt7cXNtaGVlYF9iYWNjZWppbnVzent+IJCIpDIJBfnVyaWBXTkFO3+z9qNguklyvN89xPi/GuPMI0KEKkLcLkLcLsKsJkIceYxxWiDNEqXWtfvHgLT8XDyKg5BPDQCCCiDSJzV';

/** A file through the page's decoder and the worker, as the page sends it. */
async function read(name: string, bytes: ArrayBuffer, ...then: AnalysisRequest[]) {
	const sound = await soundOf(bytes);
	const worker = new Worker(new URL('./worker/analysis.worker.ts', import.meta.url), {
		type: 'module'
	});
	const send = (request: AnalysisRequest) =>
		new Promise<AnalysisResponse>((settle) => {
			worker.onmessage = (event) => settle(event.data);
			worker.postMessage(request);
		});
	try {
		const first = await send({ kind: 'analyse', id: 1, name, bytes, flagTags: 'flag', sound });
		if (first.status !== 'ok') throw new Error(`analysis failed: ${JSON.stringify(first)}`);
		const rest = [];
		for (const request of then) rest.push(await send(request));
		return { first, rest };
	} finally {
		worker.terminate();
	}
}

/** A FLAC of `count` silent frames, 12 or 13 bytes each and 65,535 samples long. */
function quietFlac(count: number) {
	const check = (data: number[], poly: number, top: number) =>
		data.reduce((crc, byte) => {
			crc ^= byte * (top / 128);
			for (let bit = 0; bit < 8; bit++) crc = crc & top ? (crc << 1) ^ poly : crc << 1;
			return crc & (top * 2 - 1);
		}, 0);
	const info = [255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0x0b, 0xb8, 0, 0xf0, 0, 0, 0, 0];
	const file = [0x66, 0x4c, 0x61, 0x43, 0x80, 0, 0, 34, ...info, ...new Array(16).fill(0)];
	const at: number[] = [];
	for (let n = 0; n < count; n++) {
		at.push(file.length);
		const number = n < 128 ? [n] : [0xc0 | (n >> 6), 0x80 | (n & 63)];
		const frame = [0xff, 0xf8, 0x70, 0x08, ...number, 0xff, 0xfe];
		frame.push(check(frame, 0x07, 0x80), 0, 0, 0);
		const crc = check(frame, 0x8005, 0x8000);
		file.push(...frame, crc >> 8, crc & 255);
	}
	return { bytes: new Uint8Array(file).buffer, at };
}

describe('what the browser is given to decode', () => {
	afterEach(() => vi.unstubAllGlobals());

	/** Stands in for the browser's decoder, and lists how much it was given. */
	const decoder = (channel = () => new Float32Array(9)) => {
		const given: number[] = [];
		vi.stubGlobal(
			'OfflineAudioContext',
			class {
				async decodeAudioData({ byteLength }: ArrayBuffer) {
					given.push(byteLength);
					return { length: 9, numberOfChannels: 1, getChannelData: channel };
				}
			}
		);
		return given;
	};
	const LIMIT = 57_600_000;

	it('stops where a small FLAC of silence reaches the limit', async () => {
		const real = await soundOf(quietFlac(3).bytes);
		expect(real).toMatchObject({ exact: true, cutAt: null });
		if (!real || !('wav' in real)) throw new Error('not decoded');
		expect(real.wav.byteLength).toBe(44 + 3 * 65_535 * 2);

		const { bytes, at } = quietFlac(2000);
		const given = decoder();
		expect(await soundOf(bytes)).toMatchObject({ cutAt: 9 / 48_000 });
		expect(given).toEqual([at[Math.floor(LIMIT / 65_535)]]);
	});

	it.each([
		['MP3', MP3],
		['Opus', OPUS]
	])('stops where a long %s reaches the limit', async (_, packed) => {
		const one = new Uint8Array(unbase64(packed));
		const context = new OfflineAudioContext(1, 1, 48_000);
		const { length } = await context.decodeAudioData(one.slice().buffer);
		const copies = Math.ceil((LIMIT * 1.3) / length);
		const file = new Uint8Array(one.length * copies);
		for (let i = 0; i < copies; i++) file.set(one, i * one.length);

		const given = decoder();
		await soundOf(file.buffer);
		const share = (given[0] / one.length) * (length / LIMIT);
		expect(share).toBeGreaterThan(0.9);
		expect(share).toBeLessThan(1.03);
	});

	it('counts what a false frame claims to hold', async () => {
		// 160 kbit/s at 8 kHz is 1440 bytes, with 72-byte frames of 8 kbit/s inside.
		const small = [0xff, 0xe3, 0x18, 0];
		const file = new Uint8Array(1440 * 1000);
		for (let at = 0; at < file.length; at += 72) file.set(small, at);
		for (let at = 0; at < file.length; at += 2880) {
			file.set([0xff, 0xe3, 0xe8, 0], at);
			file.fill(0, at + 1440, at + 1444);
		}
		const given = decoder();
		await soundOf(file.buffer);
		expect(given[0]).toBeLessThan(1440 * 500);
	});

	it.each([
		['2', [0xff, 0xf5, 0x18, 0], 72, 1152 * 3 * 2],
		['1', [0xff, 0xf7, 0x18, 0], 96, 384 * 3 * 2]
	])('counts the frames of layer %s an MP3 goes on in', async (_, frame, size, samples) => {
		const file = new Uint8Array(size * 60_000);
		for (let at = 0; at < file.length; at += size) file.set(frame, at);
		// One frame of layer 3 at 8 kbit/s and 16 kHz, 36 bytes long.
		const open = [0xff, 0xf3, 0x18, 0, ...new Array(32).fill(0)];
		const given = decoder();
		await soundOf(new Uint8Array([...open, ...file]).buffer);
		const fits = Math.floor((LIMIT - 576 * 3 * 2) / samples);
		expect(given).toEqual([10 + 36 + fits * size]);
	});

	it('counts the frames of layer 3 hidden inside one of layer 1', async () => {
		// 768 bytes of layer 1, holding 31 frames of layer 3 that are 24 bytes each.
		const small = [0xff, 0xf3, 0x14, 0, ...new Array(20).fill(0)];
		const file = new Uint8Array(24 + 768 * 2000);
		file.set(small);
		for (let at = 24; at < file.length; at += 768) {
			file.set([0xff, 0xf7, 0xe8, 0], at);
			for (let i = 0; i < 31; i++) file.set(small, at + 24 + i * 24);
		}
		const given = decoder();
		await soundOf(file.buffer);
		expect(given[0] / 768).toBeCloseTo(LIMIT / (31 * 576 * 2 * 2), 0);
	});

	it('is not led past frames by false ones between them', async () => {
		// Frames of 24 bytes, a gap, then more of them with a false frame of 1440 bytes in every
		// sixtieth, so a walk that starts on the first false one goes from each to the next.
		const small = [0xff, 0xf3, 0x14, 0, ...new Array(20).fill(0)];
		const file = new Uint8Array(24 * 60_000);
		for (let at = 0; at < file.length; at += 24) file.set(small, at);
		for (let at = 240 + 16; at < file.length; at += 1440) file.set([0xff, 0xfb, 0xe8, 0], at);
		file[240 + 24] = 0;
		const given = decoder();
		await soundOf(file.buffer);
		expect(given[0] / 24).toBeCloseTo(LIMIT / (576 * 2 * 2), -3);
	});

	const page = (flags: number, lengths: number[], body: number[]) => [
		...[0x4f, 0x67, 0x67, 0x53, 0, flags],
		...new Array(20).fill(0),
		...[lengths.length, ...lengths, ...body]
	];

	it('refuses an Ogg with a codec it does not count, wherever its stream starts', async () => {
		const given = decoder();
		const opus = new Uint8Array(unbase64(OPUS));
		const other = page(2, [9], [1, ...new TextEncoder().encode('audio'), 0, 0, 0]);
		const later = [...other];
		later[5] = 0;
		later[14] = 9;
		for (const file of [other.concat(...opus), [...opus, ...other], [...opus, ...later]])
			expect(await soundOf(new Uint8Array(file).buffer)).toHaveProperty('error');
		expect(given).toEqual([]);
	});

	it('counts a later stream with the channels of the first', async () => {
		const head = (channels: number) => [
			...new TextEncoder().encode('OpusHead'),
			...[1, channels, 0, 0, 0, 0, 0, 0, 0, 0, 0]
		];
		// A second of packets of 20 ms each, over and over.
		const packets = page(0, new Array(50).fill(3), new Array(50).fill([8, 0, 0]).flat());
		const second = page(2, [19], head(1));
		second[14] = packets[14] = 9;
		const open = [...page(2, [19], head(2)), ...second];
		const file = new Uint8Array(open.length + packets.length * 1000);
		file.set(open);
		for (let i = 0; i < 1000; i++) file.set(packets, open.length + i * packets.length);
		const given = decoder();
		await soundOf(file.buffer);
		expect(given).toEqual([open.length + 600 * packets.length]);
	});

	it('counts the packets of a Vorbis file, and one that runs over pages once', async () => {
		// Stereo at 24 kHz with blocks of 2048, so a packet is 1024 * 2 * 2 samples.
		const head = [1, 0x76, 0x6f, 0x72, 0x62, 0x69, 0x73, 0, 0, 0, 0, 2, 0xc0, 0x5d, 0, 0];
		const first = page(2, [30], [...head, ...new Array(12).fill(0), 0xb8, 1]);
		const over = [page(0, [255], new Array(255).fill(0)), page(1, [1, 1], [0, 0])].flat();
		const file = new Uint8Array(first.length + over.length * 10_000);
		file.set(first);
		for (let i = 0; i < 10_000; i++) file.set(over, first.length + i * over.length);
		const given = decoder();
		await soundOf(file.buffer);
		const fits = Math.floor(LIMIT / 4096);
		expect(given).toEqual([first.length + (fits / 2) * over.length]);
	});

	it('leaves out what stands before the sound, and never hands over what an MP4 can open with', async () => {
		const tag = [0x49, 0x44, 0x33, 4, 0, 0, 0, 0, 0, 0];
		const { bytes } = quietFlac(3);
		const tagged = new Uint8Array([...tag, 0, 0, 0, ...new Uint8Array(bytes)]);
		expect(await soundOf(tagged.buffer)).toMatchObject({ exact: true, cutAt: null });

		const taken: Uint8Array[] = [];
		vi.stubGlobal(
			'OfflineAudioContext',
			class {
				async decodeAudioData(data: ArrayBuffer) {
					taken.push(new Uint8Array(data));
					throw new Error();
				}
			}
		);
		const box = [0x6d, 0x6f, 0x6f, 0x76];
		const magics = [
			[0xff, 0xe3, 0x18, 0],
			[0x4f, 0x67, 0x67, 0x53],
			[0x66, 0x4c, 0x61, 0x43]
		];
		for (const magic of magics)
			await soundOf(new Uint8Array([...magic, ...box, ...new Array(200).fill(0)]).buffer);
		expect(taken.map((data) => [...data.subarray(0, 18)])).toEqual([
			[...tag, ...magics[0], ...box]
		]);
	});

	it('refuses an MP3 with AAC inside, which a browser would decode instead', async () => {
		const given = decoder();
		const aac = [0xff, 0xf1, 0x4c, 0x80, 0x01, 0x1f, 0xfc, 0];
		const file = new Uint8Array([0xff, 0xe3, 0x18, 0, 7, ...aac, ...aac, ...aac]);
		expect(await soundOf(file.buffer)).toHaveProperty('error');

		// An Ogg whose first page has flags no Ogg has is AAC to a browser too.
		const ogg = new Uint8Array(unbase64(OPUS));
		ogg[5] = 8;
		expect(await soundOf(new Uint8Array([...ogg, ...aac, ...aac, ...aac]).buffer)).toBeNull();
		expect(given).toEqual([]);
	});

	it.each([
		['packets', [0x4f, 0x67, 0x67, 0x53, 0, 2, 0, 0, 0xff]],
		['empty pages', [0x4f, 0x67, 0x67, 0x53, 0, 2, 0, 0, 0]]
	])('gives up soon on a file built to stall the count with %s', async (_, page) => {
		const given = decoder();
		const file = new Uint8Array(30_000_000);
		for (let at = 0; at < file.length; at += page.length)
			file.set(page.slice(0, file.length - at), at);
		const started = performance.now();
		expect(await soundOf(file.buffer)).toHaveProperty('error');
		expect(performance.now() - started).toBeLessThan(1500);
		expect(given).toEqual([]);
	});

	it('is nothing when a tag hides another format or no sound can be counted', async () => {
		const given = decoder();
		const error = { error: 'this browser could not decode the sound' };
		const tag = [0x49, 0x44, 0x33, 4, 0, 0, 0, 0, 0, 0];
		const video = new TextEncoder().encode('\0\0\0\x18ftypisom');
		expect(await soundOf(new Uint8Array([...tag, ...video]).buffer)).toEqual(error);
		expect(await soundOf(new TextEncoder().encode('OggS\0\x02').buffer as ArrayBuffer)).toEqual(
			error
		);
		expect(given).toEqual([]);
	});

	it('gives an error, not a throw, when memory runs out', async () => {
		decoder(() => {
			throw new RangeError('Array buffer allocation failed');
		});
		expect(await soundOf(quietFlac(1).bytes)).toEqual({
			error: 'this browser could not decode the sound'
		});
	});
});

describe('compressed sound', () => {
	it.each([
		['tones.mp3', MP3, 'MP3 audio'],
		['tones.opus', OPUS, 'Ogg stream']
	])('reads the tones in %s and leaves its low bits alone', async (name, packed, format) => {
		const { first } = await read(name, unbase64(packed));
		expect(first.survey.format).toBe(format);
		expect(first.audioError).toBeNull();
		expect(first.audio?.tones).toContainEqual(expect.objectContaining({ kind: 'DTMF' }));
		expect(first.audio).toMatchObject({ combinations: 0, candidates: [] });
		expect(first.spectrogram?.seconds).toBeGreaterThan(1);
	});

	it('reads a flag in the low bits of a FLAC, and again once the file is held', async () => {
		const bytes = unbase64(FLAC);
		const sound = await soundOf(bytes);
		const extract: AnalysisRequest = {
			kind: 'extractAudio',
			id: 1,
			label: 'mono',
			channelIndex: 0,
			bit: 0,
			msbFirst: true
		};
		const hold: AnalysisRequest = { kind: 'hold', id: 1, bytes, sound };
		const { first, rest } = await read('lsb.flac', bytes, extract, hold, extract);
		const flags = first.audio?.candidates.flatMap((candidate) => candidate.flags) ?? [];
		expect(flags.join()).toMatch(/flag\{.+\}/);
		for (const answer of [rest[0], rest[2]]) {
			if (answer.status !== 'extract') throw new Error(answer.status);
			expect(new TextDecoder().decode(answer.bytes)).toContain('flag{');
		}
	});

	it('says when the browser cannot decode one, and ignores other files', async () => {
		const broken = new Uint8Array(200);
		broken.set(new TextEncoder().encode('OggS\0\x02'));
		const { first } = await read('broken.ogg', broken.buffer);
		expect(first.audioError).toBe('this browser could not decode the sound');

		const wav = encodeWavPcm16(8000, 1, new Int16Array(10)).buffer as ArrayBuffer;
		expect(await soundOf(wav)).toBeNull();
		expect(await soundOf(new ArrayBuffer(0))).toBeNull();
	});

	it('decodes past a picture in the tags and what a tagger left after them', async () => {
		const frames = new Uint8Array(unbase64(MP3));
		const size = 100_000;
		const file = new Uint8Array(10 + size + 50 + frames.length);
		file.set([0x49, 0x44, 0x33, 4, 0, 0, 0, size >> 14, (size >> 7) & 127, size & 127]);
		file.fill(0x55, 10 + size);
		file.set(frames, 10 + size + 50);
		expect(await soundOf(file.buffer)).toMatchObject({ exact: false, cutAt: null });
	});
});
