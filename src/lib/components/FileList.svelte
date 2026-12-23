<script lang="ts">
	export type Row = {
		name: string;
		state: 'waiting' | 'reading' | 'retrying' | 'read' | 'failed';
		/** What the file is, or why it was not read. */
		detail: string;
		flags: number;
	};

	let {
		rows,
		comparing,
		notes,
		current,
		onselect
	}: {
		rows: Row[];
		/** The files are being compared with each other and joined. */
		comparing: boolean;
		notes: string[];
		current: number;
		onselect: (at: number) => void;
	} = $props();

	const STATE: Record<Row['state'], string> = {
		waiting: 'waiting',
		reading: 'reading',
		retrying: 'trying keys',
		read: 'no flag',
		failed: 'not read'
	};

	const left = $derived(rows.filter(({ state }) => state === 'waiting' || state === 'reading'));
	const progress = $derived.by(() => {
		if (left.length > 0) return `${rows.length - left.length} of ${rows.length} done`;
		if (rows.some(({ state }) => state === 'retrying')) return 'trying keys from other files';
		if (comparing) return 'comparing files';
		return `${rows.length} ${rows.length === 1 ? 'file' : 'files'}`;
	});
</script>

<section class="files" aria-labelledby="files-head">
	<div class="head">
		<h2 class="label" id="files-head">Files</h2>
		<p class="progress" role="status">{progress}</p>
	</div>
	<div role="status">
		{#each notes as note (note)}
			<p class="note">{note}</p>
		{/each}
	</div>
	<ul>
		{#each rows as row, at (at)}
			<li>
				<button
					type="button"
					class:current={at === current}
					aria-current={at === current}
					onclick={() => onselect(at)}
				>
					<span class="name">{row.name}</span>
					<span class="state mono" class:hit={row.flags > 0}>
						{row.flags > 0
							? `${row.flags.toLocaleString()} ${row.flags === 1 ? 'flag' : 'flags'}`
							: STATE[row.state]}
					</span>
					{#if row.detail}
						<span class="detail">{row.detail}</span>
					{/if}
				</button>
			</li>
		{/each}
	</ul>
</section>

<style>
	.head {
		padding: var(--s3) var(--s4);
		border-bottom: 1px solid var(--rule);
		background: var(--panel-deep);
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		gap: var(--s1) var(--s3);
	}

	h2 {
		margin: 0;
		color: var(--text);
	}

	.progress {
		margin: 0;
		font-size: var(--t-label);
		font-variant-numeric: tabular-nums;
		color: var(--muted);
	}

	.note {
		margin: 0;
		padding: var(--s2) var(--s4);
		border-bottom: 1px solid var(--rule);
		font-size: var(--t-label);
		line-height: 1.5;
		text-wrap: pretty;
	}

	/* Sixty-four files would push every tool out of sight beneath them. */
	ul {
		list-style: none;
		margin: 0;
		padding: 0;
		max-height: 40dvh;
		overflow-y: auto;
		border-bottom: 1px solid var(--rule);
	}

	li + li {
		border-top: 1px solid var(--rule);
	}

	button {
		width: 100%;
		display: grid;
		grid-template-columns: minmax(0, 1fr) auto;
		gap: 0 var(--s3);
		padding: var(--s2) var(--s4);
		background: none;
		border: 0;
		color: inherit;
		font: inherit;
		text-align: left;
		cursor: pointer;
		transition: background-color 120ms var(--ease);
	}

	button:hover {
		background: var(--panel-lift);
	}

	button:focus-visible {
		outline: 2px solid var(--text);
		outline-offset: -2px;
	}

	.current {
		background: var(--panel-lift);
		box-shadow: inset 3px 0 0 var(--ink);
	}

	.name {
		font-weight: 600;
		overflow-wrap: anywhere;
	}

	.state {
		font-size: var(--t-label);
		text-transform: uppercase;
		letter-spacing: 0.1em;
		color: var(--muted);
		align-self: center;
	}

	.state.hit {
		color: var(--signal);
	}

	.detail {
		grid-column: 1 / -1;
		font-size: var(--t-label);
		font-variant-numeric: tabular-nums;
		color: var(--muted);
		line-height: 1.5;
		overflow-wrap: anywhere;
	}
</style>
