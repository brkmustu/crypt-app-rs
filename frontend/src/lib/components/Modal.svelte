<script>
  import Icon from './Icon.svelte';

  let {
    open = false,
    title = '',
    subtitle = '',
    maxWidth = 'max-w-md',
    tone = 'default',
    onClose = () => {},
    children
  } = $props();

  function handleKeydown(event) {
    if (open && event.key === 'Escape') {
      onClose();
    }
  }
</script>

<svelte:window onkeydown={handleKeydown} />

{#if open}
  <div class="fixed inset-0 z-50 flex items-center justify-center p-4">
    <button
      type="button"
      aria-label="Kapat"
      tabindex="-1"
      onclick={onClose}
      class="fixed inset-0 bg-black/75 backdrop-blur-sm transition-opacity"
    ></button>

    <div
      role="dialog"
      aria-modal="true"
      class={`relative z-10 w-full ${maxWidth} rounded-2xl border bg-[#111114] p-6 shadow-2xl shadow-black/70 ${
        tone === 'warn' ? 'border-amber-500/35' : 'border-white/[0.1]'
      }`}
    >
      <div class="mb-5 flex items-start justify-between gap-4">
        <div>
          <h3 class={`text-base font-semibold tracking-tight ${tone === 'warn' ? 'text-amber-300' : 'text-zinc-100'}`}>
            {title}
          </h3>
          {#if subtitle}
            <p class="mt-1 text-xs leading-relaxed text-zinc-400">{subtitle}</p>
          {/if}
        </div>
        <button
          type="button"
          onclick={onClose}
          aria-label="Pencereyi kapat"
          class="cursor-pointer rounded-lg p-1.5 text-zinc-500 transition hover:bg-white/[0.06] hover:text-zinc-200"
        >
          <Icon name="x" size={16} />
        </button>
      </div>

      {@render children?.()}
    </div>
  </div>
{/if}
