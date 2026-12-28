import { describe, expect, it } from 'vitest';
import { factor, multiplied } from './product';

const HALVES = '67457757024123401045098892780787474642619967236081376370736879153219498791';
const FACTORS = '81557013703012951286196812268490404609382146931195629861605444361007817898';
const isFlag = (bytes: Uint8Array) => /flag\{.+\}/.test(new TextDecoder().decode(bytes));
const read = (text: string, budget = 10_000) => {
	const bytes = multiplied(text, isFlag, budget);
	return bytes && new TextDecoder().decode(bytes);
};

describe('a flag multiplied into one number', () => {
	it('is read from the number alone, in decimal, in hex or under a name', () => {
		expect(read(`${HALVES}\n`)).toBe('flag{two_halves_multiply_again}');
		expect(read(`0x${BigInt(HALVES).toString(16)}`)).toBe('flag{two_halves_multiply_again}');
		expect(read(`n = ${FACTORS}`)).toBe('flag{two_factors_multiply_here}');
	});

	it('is left when the text says more, or the number is too short or too long', () => {
		expect(read(`${HALVES} and more`)).toBeNull();
		expect(read(`${HALVES}\n${FACTORS}`)).toBeNull();
		expect(read('1234567890123456789')).toBeNull();
		expect(read('9'.repeat(121))).toBeNull();
		expect(read('')).toBeNull();
	});

	it('is not made up from a number that holds none', () => {
		expect(read(`${BigInt(HALVES) + 2n}`, 2_000)).toBeNull();
		expect(read(`${2n ** 200n}`)).toBeNull();
	});

	it('is read when its halves have many small factors', () => {
		// 2 and 3 four times each, and eight more.
		const number = '14285870776634331929517495359686188048780698909755824';
		expect(read(number)).toBe('flag{a_loop_of_factor}');
	});

	it('is left when the number splits in more ways than can be read', () => {
		// The first 30 primes multiplied together, which split in a billion ways.
		const started = performance.now();
		expect(read('31610054640417607788145206291543662493274686990')).toBeNull();
		expect(performance.now() - started).toBeLessThan(2_000);
	});

	it('stops at its time limit', () => {
		// Two primes of 160 bits, far past what a curve finds.
		const hard = (2n ** 160n - 47n) * (2n ** 160n - 57n);
		const started = performance.now();
		expect(read(`${hard}`, 300)).toBeNull();
		expect(performance.now() - started).toBeLessThan(2_000);
	});
});

describe('factor', () => {
	it('gives back every prime, repeated ones too', () => {
		const primes = [3n, 3n, 65_537n, 17_690_003n, 7_902_064_837n, 118_038_450_373n];
		const product = primes.reduce((all, prime) => all * prime, 1n);
		const found = factor(product, () => false);
		expect(found?.sort((a, b) => Number(a - b))).toEqual(primes);
	});
});
