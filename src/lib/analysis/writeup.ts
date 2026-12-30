import {
	isHeaderError,
	isJpegError,
	isWavError,
	type AnalysisResponse,
	type FlagHit,
	type GifSource,
	type NestedArtifact
} from '$lib/worker/protocol';

type Analysis = Extract<AnalysisResponse, { status: 'ok' }>;

/**
 * A value from the file, as inert inline code.
 *
 * The file controls these strings. Left as plain Markdown they could add headings and
 * links to the writeup, or images that phone home when it is viewed somewhere else.
 */
function clean(value: string): string {
	const flat = value
		.replace(/[\r\n]+/g, ' ')
		.replaceAll('`', "'")
		.trim();
	return flat ? `\`${flat}\`` : "''";
}

const list = (items: string[]) => items.map((item) => `- ${item}`).join('\n');

/** One line per embedded file, including the ones a budget stopped. */
function nestedArtifacts(roots: NestedArtifact[], path: string): string[] {
	const out: string[] = [];
	for (const artifact of roots) {
		const here = path ? `${path} / ${artifact.name}` : artifact.name;
		const status =
			artifact.status === 'analysed'
				? `analysed, ${artifact.findings.length} finding${artifact.findings.length === 1 ? '' : 's'} here${artifact.damage ? `, ${clean(artifact.damage)}` : ''}`
				: clean(artifact.reason ?? artifact.status);
		const says = artifact.says ? `: ${clean(artifact.says)}` : '';
		out.push(`${clean(here)} (${status})${says}`);
		out.push(...nestedArtifacts(artifact.children, here));
	}
	return out;
}

/** The detectors that can flag a frame or a difference. */
function gifSourceHits(source: GifSource): string[] {
	const out: string[] = [];
	for (const candidate of source.lsb.candidates)
		out.push(
			`${candidate.channels} ${candidate.bit} ${candidate.msbFirst ? 'MSB' : 'LSB'} first: ${clean(candidate.reason)}`
		);
	if (source.chi?.detected)
		out.push(`chi-square ~${(source.chi.embeddedFraction * 100).toFixed(1)}% embedded`);
	if (source.rs?.detected)
		out.push(`RS ~${(source.rs.rate * 100).toFixed(1)}% of low bits embedded`);
	return out;
}

/** What a reader could not read, which the page shows beside its tool and the writeup has to carry. */
function readerFailures(analysis: Analysis): string[] {
	const failures: string[] = [];
	const { structure, jpeg, wav, gif, pixelError, audioError } = analysis;
	if (structure && isHeaderError(structure.header))
		failures.push(`The PNG header could not be read: ${structure.header.error}`);
	if (pixelError) failures.push(`The pixel tools did not run: ${pixelError}`);
	if (audioError) failures.push(`The audio tools did not finish: ${audioError}`);
	if (jpeg && isJpegError(jpeg)) failures.push(`The JPEG could not be read: ${jpeg.error}`);
	if (wav && isWavError(wav)) failures.push(`The WAV could not be read: ${wav.error}`);
	if (gif?.error) failures.push(`The GIF frames could not be read: ${gif.error}`);
	return failures;
}

export function writeupMarkdown(
	analysis: Analysis,
	flags: FlagHit[],
	derivedFlags: { text: string; origin: string }[]
): string {
	const sections: string[] = [
		`# Trawl analysis: ${clean(analysis.name)}`,
		'',
		`- Size: ${analysis.size.toLocaleString()} bytes`,
		`- Format: ${analysis.survey.format ?? 'unidentified'}`
	];

	if (analysis.structure && !isHeaderError(analysis.structure.header)) {
		sections.push(
			`- Dimensions: ${analysis.structure.header.width} × ${analysis.structure.header.height}`
		);
	}

	const candidates = [
		...flags.map(
			(flag) => `${clean(flag.text)} (${clean(flag.region)}, offset 0x${flag.offset.toString(16)})`
		),
		...derivedFlags.map((flag) => `${clean(flag.text)} (${clean(flag.origin)})`)
	];
	sections.push('', '## Recovered candidates', candidates.length ? list(candidates) : 'None.');

	// A writeup gets read without the page, so what the page warns about has to travel with it.
	const failures = readerFailures(analysis);
	const limits = [
		...analysis.crashed.map(
			(reader) => `Trawl's ${reader} reader crashed on this file, so its results are missing.`
		),
		...(analysis.notes ?? []),
		...failures
	];
	if (limits.length) sections.push('', '## What this does not cover', list(limits.map(clean)));

	const findings: string[] = [];
	const structure = analysis.structure;
	if (structure?.trailing)
		findings.push(
			`${structure.trailing.length} bytes after IEND at 0x${structure.trailing.offset.toString(16)}`
		);
	for (const chunk of structure?.chunks ?? []) {
		if (!chunk.crcOk)
			findings.push(`CRC mismatch on ${clean(chunk.kind)} at 0x${chunk.offset.toString(16)}`);
	}
	if (structure?.ihdrRepair) {
		const repair = structure.ihdrRepair;
		findings.push(
			`IHDR ${repair.field} recovers to ${repair.recoveredWidth} × ${repair.recoveredHeight} from stored CRC ${repair.targetCrc}`
		);
	}
	if (analysis.hiddenRows) {
		const { declared, held } = analysis.hiddenRows;
		findings.push(`The BMP header declares ${declared} rows and the file holds ${held}`);
	}
	for (const chunk of structure?.text ?? []) {
		if (chunk.error) findings.push(`${clean(chunk.kind)} chunk: ${clean(chunk.error)}`);
	}
	for (const hit of analysis.survey.magic.filter((item) => item.embedded)) {
		findings.push(`Embedded ${hit.label}, ${hit.length} bytes at 0x${hit.offset.toString(16)}`);
	}
	const { shifted } = analysis.survey;
	if (shifted)
		findings.push(
			`${shifted.label} once every bit is moved back ${shifted.bits} place${shifted.bits === 1 ? '' : 's'}`
		);
	if (analysis.survey.jpegTrailing)
		findings.push(`${analysis.survey.jpegTrailing.length} bytes after JPEG EOI`);
	sections.push(
		'',
		'## Container findings',
		findings.length ? list(findings) : 'No structural anomalies.'
	);

	const metadata = (analysis.survey.exif ?? [])
		.filter((entry) => entry.value.trim())
		.map((entry) => `${clean(entry.name)}: ${clean(entry.value)}`);
	sections.push('', '## Metadata', metadata.length ? list(metadata) : 'No EXIF metadata.');

	const stego: string[] = [];
	for (const candidate of analysis.sweep?.candidates ?? [])
		stego.push(
			`Pixel LSB ${candidate.channels}, bit ${candidate.bit}, ${candidate.msbFirst ? 'MSB' : 'LSB'} first${candidate.columnMajor ? ', by column' : ''}: ${clean(candidate.reason)}`
		);
	if (analysis.chi?.detected)
		stego.push(
			`Chi-square estimates ${(analysis.chi.embeddedFraction * 100).toFixed(1)}% embedded`
		);
	if (analysis.rs?.detected)
		stego.push(`RS estimates ${(analysis.rs.rate * 100).toFixed(1)}% of low bits embedded`);
	for (const candidate of analysis.audio?.candidates ?? [])
		stego.push(`Audio LSB ${candidate.channels}, bit ${candidate.bit}: ${clean(candidate.reason)}`);
	for (const tone of analysis.audio?.tones ?? [])
		stego.push(
			`${tone.kind}: ${clean(tone.decoded)} (${Math.round(tone.confidence * 100)}% signal fit)`
		);
	const jpeg = analysis.jpeg && !isJpegError(analysis.jpeg) ? analysis.jpeg : null;
	for (const candidate of jpeg?.candidates ?? [])
		stego.push(`JPEG coefficient sweep: ${clean(candidate.reason)}`);
	for (const candidate of analysis.paletteStego?.candidates ?? [])
		stego.push(`Palette indices: ${clean(candidate.reason)}`);
	const nothingFound =
		failures.length > 0 || analysis.crashed.length > 0
			? 'No candidate from the detectors that ran. See what this does not cover.'
			: 'No detector produced a candidate.';
	sections.push('', '## Steganography', stego.length ? list(stego) : nothingFound);

	const archive: string[] = [];
	for (const entry of analysis.zip?.entries ?? []) {
		archive.push(
			`${clean(entry.name)}: ${entry.uncompressed.toLocaleString()} bytes, ${entry.method}${entry.undeclared ? ', not in directory' : ''}${entry.disagreement ? `, ${clean(entry.disagreement)}` : ''}${entry.openedWith ? `, opened with the password ${clean(entry.openedWith.key)} from ${clean(entry.openedWith.origin)}` : ''}${entry.readError ? `, ${clean(entry.readError)}` : ''}${entry.notOpened ? `, not opened: ${clean(entry.notOpened)}` : ''}`
		);
	}
	sections.push(
		'',
		'## Carved and archived artifacts',
		archive.length ? list(archive) : 'No ZIP entries.'
	);

	const pdf = analysis.pdf;
	if (pdf) {
		const lines = [
			`PDF ${clean(pdf.version)}, ${pdf.objects.length} objects, ${pdf.revisions} revision${pdf.revisions === 1 ? '' : 's'}`
		];
		for (const object of pdf.objects.filter((o) => o.orphaned))
			lines.push(
				`Object ${object.number} ${object.generation} is not in the cross-reference table`
			);
		for (const object of pdf.objects) {
			if (object.stream?.error)
				lines.push(
					`Object ${object.number} ${object.generation} stream: ${clean(object.stream.error)}`
				);
		}
		if (pdf.trailing > 0) lines.push(`${pdf.trailing} bytes after the last %%EOF`);
		if (pdf.encrypted) lines.push('Password protected');
		if (pdf.xrefUnread) lines.push('The cross-reference table could not be read');
		if (pdf.embeddedFiles.length > 0) lines.push(`${pdf.embeddedFiles.length} attached files`);
		sections.push('', '## PDF', list(lines));
	}

	const binary = analysis.binary;
	if (binary) {
		const guards = [
			`NX: ${binary.nx}`,
			`${binary.format === 'PE' ? 'ASLR' : 'PIE'}: ${binary.pie}`,
			...(binary.relro === null ? [] : [`RELRO: ${binary.relro}`]),
			`Stack canary: ${binary.canary ? 'on' : 'none found'}`
		];
		const lines = [`${binary.format}, ${binary.machine}, ${binary.kind}`, guards.join(', ')];
		if (binary.needed.length > 0) lines.push(`Needs ${binary.needed.map(clean).join(', ')}`);
		sections.push('', '## Binary', list(lines));
	}

	const hive = analysis.hive;
	if (hive) {
		const lines = hive.devices.map((device) => {
			const model = [device.vendor, device.product].filter(Boolean).join(' ');
			return clean(
				`${model || 'Unnamed device'}, serial ${device.serial}, last written ${device.lastWritten || 'at an unknown time'}, from ${device.source}`
			);
		});
		sections.push(
			'',
			'## Registry hive',
			`${hive.kind} hive. ${lines.length ? 'USB devices it remembers:' : 'It records no USB devices.'}`
		);
		if (lines.length) sections.push(list(lines));
		if (hive.volumes.length) {
			const volumes = hive.volumes.map(({ source, id, serial, name, written }) =>
				clean(
					`${name || id || 'Unnamed volume'}, ${serial ? `on ${serial}, ` : ''}last written ${written || 'at an unknown time'}, from ${source}`
				)
			);
			sections.push('', 'Volumes it remembers:', list(volumes));
		}
	}

	const sqlite = analysis.sqlite;
	if (sqlite) {
		const lines: string[] = [];
		for (const table of sqlite.tables) {
			lines.push(`${clean(table.name)}: ${table.rowCount} rows, ${table.deleted.length} deleted`);
			for (const row of table.deleted)
				lines.push(`Deleted row: ${clean(row.map((value) => value.text).join(', '))}`);
		}
		sections.push('', '## SQLite', lines.length ? list(lines) : 'No tables.');
	}

	const pcap = analysis.pcap;
	if (pcap) {
		const lines = [
			`${pcap.format}, ${pcap.packetCount} packets, ${pcap.protocols.map((p) => p.name).join(', ') || 'no known protocols'}`
		];
		if (pcap.dns.length > 0)
			lines.push(`DNS questions: ${pcap.dns.map((query) => clean(query.name)).join(', ')}`);
		for (const { device, text, keys } of pcap.typed ?? []) {
			lines.push(`Typed on ${device}: ${clean(text)}`);
			if (keys) lines.push(`Keys pressed on ${device}: ${clean(keys)}`);
		}
		for (const device of pcap.mice ?? []) lines.push(`Mouse movement on ${device}`);
		for (const stream of pcap.streams) {
			if (stream.embeddedFile)
				lines.push(`${clean(stream.src)} to ${clean(stream.dst)} carries a ${stream.embeddedFile}`);
		}
		sections.push('', '## Network capture', list(lines));
	}

	const childInventory = nestedArtifacts(analysis.nested?.roots ?? [], '');
	if (childInventory.length) {
		sections.push('', '## Nested artifacts');
		if (analysis.nested?.capped)
			sections.push('_The recursive walk stopped early against a depth, count, or byte budget._');
		sections.push(list(childInventory));
	}

	if (analysis.gif && !analysis.gif.error) {
		const frames = analysis.gif.sources.filter((s) => s.kind === 'frame').length;
		const diffs = analysis.gif.sources.filter((s) => s.kind === 'difference').length;
		const lead = `${analysis.gif.declaredFrames} frames declared, ${analysis.gif.analysedFrames} analysed (${frames} shown)${diffs ? `, ${diffs} consecutive differences` : ''}${analysis.gif.capped ? ', capped at work budget' : ''}`;
		const gifLines = [lead];
		for (const source of analysis.gif.sources) {
			const label =
				source.kind === 'frame'
					? `frame ${source.from}`
					: `frames ${source.from} to ${source.to} difference`;
			gifLines.push(...gifSourceHits(source).map((hit) => `${label}: ${hit}`));
		}
		sections.push('', '## GIF frames', list(gifLines));
	}

	const wav = analysis.wav && !isWavError(analysis.wav) ? analysis.wav : null;
	if (wav)
		sections.push(
			'',
			'## Audio',
			`- ${wav.channels} channel(s), ${wav.sampleRate.toLocaleString()} Hz, ${wav.bitsPerSample}-bit`,
			`- Duration: ${wav.seconds.toFixed(3)} seconds`
		);

	sections.push('', '_Generated locally by Trawl. Verify candidates before submitting._', '');
	return sections.join('\n');
}

/** One writeup for files read together: which there were, then each one's own. */
export function setMarkdown(
	read: { name: string; markdown: string; from?: string }[],
	unread: { name: string; why: string }[],
	notes: string[]
): string {
	const files = [
		...read.map(({ name, from }) => clean(from ? `${name}, ${from}` : name)),
		...unread.map(({ name, why }) => `${clean(name)}, not read: ${clean(why)}`),
		...notes.map(clean)
	];
	return [
		`# Trawl analysis of ${read.length + unread.length} files`,
		'',
		list(files),
		...read.map(({ markdown }) => `\n${markdown.replace(/^#/gm, '##')}`)
	].join('\n');
}
