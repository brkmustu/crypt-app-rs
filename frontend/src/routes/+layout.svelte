<script>
  import '../app.css';
  import { dismissToast, toastState } from '$lib/toast.svelte.js';
  import Icon from '$lib/components/Icon.svelte';

  let { children } = $props();

  const dotClasses = {
    success: 'bg-emerald-400',
    warn: 'bg-amber-400',
    error: 'bg-rose-400',
    info: 'bg-zinc-300'
  };

  const borderClasses = {
    success: 'border-emerald-500/25',
    warn: 'border-amber-500/25',
    error: 'border-rose-500/30',
    info: 'border-white/[0.1]'
  };
</script>

<div class="vault-canvas min-h-screen text-zinc-100">
  {@render children()}

  <div class="pointer-events-none fixed right-4 bottom-4 z-50 flex w-full max-w-sm flex-col gap-2">
    {#each toastState.items as toast (toast.id)}
      <div
        class={`pointer-events-auto flex items-start gap-3 rounded-xl border bg-[#111114]/95 px-4 py-3 shadow-2xl shadow-black/60 backdrop-blur-xl transition ${borderClasses[toast.severity] || borderClasses.info}`}
        role="status"
      >
        <span class={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${dotClasses[toast.severity] || dotClasses.info}`}></span>
        <div class="min-w-0 flex-1">
          <p class="text-xs font-semibold text-zinc-100">{toast.title}</p>
          {#if toast.detail}
            <p class="mt-0.5 text-[11px] leading-relaxed text-zinc-400">{toast.detail}</p>
          {/if}
        </div>
        <button
          type="button"
          onclick={() => dismissToast(toast.id)}
          aria-label="Bildirimi kapat"
          class="cursor-pointer rounded-md p-0.5 text-zinc-500 transition hover:text-zinc-200"
        >
          <Icon name="x" size={14} />
        </button>
      </div>
    {/each}
  </div>
</div>
