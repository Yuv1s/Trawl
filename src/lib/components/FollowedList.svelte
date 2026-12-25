<script lang="ts">
	import type { NestedArtifact } from '$lib/worker/protocol';
	import { findingsCount, statusChip } from './nested';

	let { roots }: { roots: NestedArtifact[] } = $props();

	const ROWS_SHOWN = 20;

	/** ZIP entries and carved files have their own rows in the archive and signature tools. */
	const followed = $derived(
		roots
			.filter((node) => node.source !== 'zip' && node.source !== 'carved')
			.map((node) => ({ node, beneath: findingsCount(node) }))
	);

	/** When they cannot all be drawn, the ones with findings beneath go first. */
	const rows = $derived(
		followed.length <= ROWS_SHOWN
			? followed
			: [
					...followed.filter((row) => row.beneath > 0),
					...followed.filter((row) => row.beneath === 0)
				].slice(0, ROWS_SHOWN)
	);

	const kb = (n: number) =>
		n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n.toLocaleString()} bytes`;
</script>

{#if followed.length > 0}
	<section class="followed" aria-labelledby="followed-heading">
		<h3 class="label" id="followed-heading">Followed from this file</h3>
		<ul>
			{#each rows as { node, beneath } (node.id)}
				<li>
					<span class="name">{node.name}</span>
					<span class="mono muted">
						{node.format ?? 'unknown format'}, {kb(node.size)}
					</span>
					<span class="status">
						<span class="chip">{statusChip(node.status, node.reason)}</span>
						{#if beneath > 0}
							<span class="chip flagged">{beneath} finding{beneath === 1 ? '' : 's'} beneath</span>
						{/if}
					</span>
					{#if node.says}
						<span class="says">{node.says}</span>
					{/if}
					{#if node.damage}
						<span class="damage">{node.damage}</span>
					{/if}
				</li>
			{/each}
		</ul>
		{#if followed.length > ROWS_SHOWN}
			<p class="capped">
				Showing {ROWS_SHOWN} of {followed.length.toLocaleString()}, those with findings first. The
				writeup lists them all.
			</p>
		{/if}
	</section>
{/if}

<style>
	.followed {
		margin-top: var(--s6);
	}

	h3 {
		margin: 0 0 var(--s3);
	}

	ul {
		list-style: none;
		margin: 0;
		padding: 0;
	}

	li {
		display: grid;
		grid-template-columns: minmax(0, 1fr) auto;
		gap: var(--s1) var(--s4);
		padding: var(--s2) 0;
		border-bottom: 1px solid var(--rule);
	}

	.name {
		font-weight: 600;
		overflow-wrap: anywhere;
	}

	.muted {
		grid-column: 1;
		color: var(--muted);
		font-size: var(--t-data);
		font-variant-numeric: tabular-nums;
	}

	.status {
		grid-column: 2;
		grid-row: 1 / span 2;
		align-self: center;
		display: flex;
		flex-wrap: wrap;
		justify-content: flex-end;
		gap: var(--s2);
	}

	.chip {
		font-size: var(--t-label);
		color: var(--muted);
		border: 1px solid var(--rule);
		border-radius: var(--radius);
		padding: 1px var(--s2);
		overflow-wrap: anywhere;
		font-variant-numeric: tabular-nums;
	}

	.chip.flagged {
		color: var(--signal);
		border-color: var(--signal);
		white-space: nowrap;
	}

	.says {
		grid-column: 1 / -1;
		font-family: var(--mono);
		font-size: var(--t-data);
		overflow-wrap: anywhere;
		white-space: pre-wrap;
	}

	.damage {
		grid-column: 1 / -1;
		font-size: var(--t-label);
		color: var(--muted);
		line-height: 1.6;
		text-wrap: pretty;
	}

	.capped {
		margin: var(--s3) 0 0;
		color: var(--muted);
		font-size: var(--t-label);
		text-wrap: pretty;
	}

	@media (max-width: 600px) {
		li {
			grid-template-columns: minmax(0, 1fr);
		}

		.status {
			grid-column: 1;
			grid-row: auto;
			justify-content: flex-start;
		}
	}
</style>
