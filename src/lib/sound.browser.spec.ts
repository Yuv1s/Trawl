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

describe('a decoder that', () => {
	afterEach(() => vi.unstubAllGlobals());

	/** Stands in for the browser's decoder, and lists how much it was given each time. */
	const decoder = (samplesIn: (size: number) => number, channel = () => new Float32Array(9)) => {
		const given: number[] = [];
		vi.stubGlobal(
			'OfflineAudioContext',
			class {
				async decodeAudioData({ byteLength }: ArrayBuffer) {
					given.push(byteLength);
					const length = samplesIn(byteLength);
					return { length, numberOfChannels: 1, getChannelData: channel };
				}
			}
		);
		return given;
	};
	const ogg = (size: number) => {
		const file = new Uint8Array(size);
		file.set(new TextEncoder().encode('OggS'));
		return file.buffer;
	};

	it('finds quiet first and dense sound after is not asked again and again', async () => {
		const given = decoder(
			(size) => 50_000_000 + size,
			() => new Float32Array(0)
		);
		await soundOf(ogg(1 << 20));
		expect(given.length).toBeLessThan(13);
	});

	it('lands just under the limit still gets a file that ends there', async () => {
		const given = decoder(
			(size) => Math.round(size * 3400),
			() => new Float32Array(0)
		);
		await soundOf(ogg(16_900));
		expect(given.at(-1)).toBe(16_900);
	});

	it('fails on the whole file leaves what it read, marked as cut', async () => {
		const file = ogg(20_000);
		decoder((size) => {
			if (size === file.byteLength) throw new Error('a damaged end');
			return 9;
		});
		expect(await soundOf(file)).toMatchObject({ cutAt: 9 / 48_000 });
	});

	it('runs out of memory gives an error, not a throw', async () => {
		decoder(
			() => 9,
			() => {
				throw new RangeError('Array buffer allocation failed');
			}
		);
		expect(await soundOf(ogg(20))).toEqual({ error: 'this browser could not decode the sound' });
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

	it('decodes past a picture in the tags that fills the first step', async () => {
		const frames = new Uint8Array(unbase64(MP3));
		const size = 100_000;
		const file = new Uint8Array(10 + size + frames.length);
		file.set([0x49, 0x44, 0x33, 4, 0, 0, 0, size >> 14, (size >> 7) & 127, size & 127]);
		file.set(frames, 10 + size);
		expect(await soundOf(file.buffer)).toMatchObject({ exact: false, cutAt: null });
	});
});
