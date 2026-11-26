<script>
  import '../app.css';
  import { toastState } from '$lib/toast.svelte.js';

  let { children } = $props();

  const toneClasses = {
    success: 'border-emerald-500/40 bg-emerald-950/90 text-emerald-100',
    warn: 'border-amber-500/40 bg-amber-950/90 text-amber-100',
    error: 'border-rose-500/40 bg-rose-950/90 text-rose-100',
    info: 'border-sky-500/40 bg-sky-950/90 text-sky-100'
  };
</script>

<div class="min-h-screen bg-slate-950 text-slate-100">
  {@render children()}

  <div class="fixed right-4 bottom-4 z-50 flex w-full max-w-sm flex-col gap-2">
    {#each toastState.items as toast (toast.id)}
      <div
        class={`rounded-xl border px-4 py-3 shadow-xl backdrop-blur-md transition ${toneClasses[toast.severity] || toneClasses.info}`}
        role="status"
      >
        <p class="text-sm font-semibold">{toast.title}</p>
        {#if toast.detail}
          <p class="mt-0.5 text-xs opacity-90">{toast.detail}</p>
        {/if}
      </div>
    {/each}
  </div>
</div>
