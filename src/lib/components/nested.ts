import type { NestedArtifact } from '$lib/worker/protocol';

export function statusChip(status: NestedArtifact['status'], reason?: string): string {
	switch (status) {
		case 'analysed':
			return 'analysed';
		case 'skipped':
			return reason ? `skipped: ${reason}` : 'skipped';
		case 'error':
			return reason ? `error: ${reason}` : 'error';
	}
}

/** Findings on the artifact and everything below it. */
export function findingsCount(artifact: NestedArtifact): number {
	let count = artifact.findings.length;
	for (const child of artifact.children) count += findingsCount(child);
	return count;
}
