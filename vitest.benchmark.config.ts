import { existsSync, statSync } from 'node:fs';
import { readFile, realpath, stat } from 'node:fs/promises';
import { isAbsolute, relative, resolve } from 'node:path';
import { playwright } from '@vitest/browser-playwright';
import { defineConfig } from 'vitest/config';
import type { BrowserCommand } from 'vitest/node';
import app from './vite.config.ts';

// Downloaded challenge files stay outside the repo and are only ever read as bytes.
const corpus = process.env.TRAWL_CORPUS;
if (!corpus || !existsSync(corpus) || !statSync(corpus).isDirectory()) {
	throw new Error('Set TRAWL_CORPUS to the folder that holds the benchmark corpus.');
}

const MAX_FILE_BYTES = 32 * 1024 * 1024;

const readCorpusFile: BrowserCommand<[path: string]> = async (_context, path) => {
	const root = await realpath(corpus);
	const target = await realpath(resolve(root, path));
	const inside = relative(root, target);
	if (!inside || inside.split(/[/\\]/)[0] === '..' || isAbsolute(inside)) {
		throw new Error(`${path} resolves outside the corpus folder`);
	}
	const { size } = await stat(target);
	if (size > MAX_FILE_BYTES) throw new Error(`${path} is ${size} bytes, over the read limit`);
	return (await readFile(target)).toString('base64');
};

// Browser console output from a passing run isn't forwarded, so the report prints from here.
const printReport: BrowserCommand<[text: string]> = async (_context, text) => {
	process.stdout.write(`\n${text}\n`);
};

export default defineConfig({
	plugins: app.plugins,
	server: app.server,
	// The runner imports no npm packages in the browser, and the dependency scan can take minutes.
	optimizeDeps: { noDiscovery: true },
	test: {
		name: 'benchmark',
		include: ['test/benchmark/**/*.benchmark.ts'],
		browser: {
			enabled: true,
			provider: playwright(),
			instances: [{ browser: 'chromium', headless: true }],
			connectTimeout: 180_000,
			commands: { readCorpusFile, printReport }
		}
	}
});
