<script>
  let { name, size = 16, class: className = '' } = $props();
</script>

<svg
  width={size}
  height={size}
  viewBox="0 0 24 24"
  fill="none"
  stroke="currentColor"
  stroke-width="1.5"
  stroke-linecap="round"
  stroke-linejoin="round"
  aria-hidden="true"
  class={`shrink-0 ${className}`}
>
  {#if name === 'shield'}
    <path d="M12 2.75 4.75 5.75v6.1c0 4.6 3.1 8.5 7.25 9.4 4.15-.9 7.25-4.8 7.25-9.4v-6.1L12 2.75Z" />
    <path d="m9.25 12.1 1.9 1.9 3.6-3.75" />
  {:else if name === 'lock'}
    <rect x="4.5" y="10.5" width="15" height="10" rx="2.5" />
    <path d="M8 10.5V7.75a4 4 0 1 1 8 0v2.75" />
    <circle cx="12" cy="15.5" r="1" fill="currentColor" stroke="none" />
  {:else if name === 'unlock'}
    <rect x="4.5" y="10.5" width="15" height="10" rx="2.5" />
    <path d="M8 10.5V7.75a4 4 0 0 1 7.7-1.5" />
  {:else if name === 'layers'}
    <path d="m12 3.5 8.5 4.5L12 12.5 3.5 8 12 3.5Z" />
    <path d="m3.5 12.25 8.5 4.5 8.5-4.5" />
    <path d="m3.5 16.5 8.5 4.5 8.5-4.5" />
  {:else if name === 'key'}
    <circle cx="8" cy="14" r="3.75" />
    <path d="m10.7 11.3 8.55-8.55M16.5 5.5l2.25 2.25M14 8l2 2" />
  {:else if name === 'file'}
    <path d="M14.25 3.5H7a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8.25L14.25 3.5Z" />
    <path d="M14 3.5V8.5h5" />
  {:else if name === 'note'}
    <rect x="4.5" y="3.5" width="15" height="17" rx="2.25" />
    <path d="M8.5 8.5h7M8.5 12h7M8.5 15.5h4.5" />
  {:else if name === 'send'}
    <path d="M20.5 3.5 10 14M20.5 3.5l-6.25 17-3.75-7-7-3.75 17-6.25Z" />
  {:else if name === 'inbox'}
    <path d="M4.5 13.5h4l1.5 2.25h4l1.5-2.25h4" />
    <path d="M5.75 5.25h12.5l1.5 8.25v4a2 2 0 0 1-2 2h-11.5a2 2 0 0 1-2-2v-4l1.5-8.25Z" />
  {:else if name === 'device'}
    <rect x="6.5" y="2.75" width="11" height="18.5" rx="2.25" />
    <path d="M10.5 18.25h3" />
  {:else if name === 'qr'}
    <rect x="3.75" y="3.75" width="6.25" height="6.25" rx="1" />
    <rect x="14" y="3.75" width="6.25" height="6.25" rx="1" />
    <rect x="3.75" y="14" width="6.25" height="6.25" rx="1" />
    <path d="M14.25 14.25h2v2h-2zM18.25 14.25h2v2h-2zM14.25 18.25h2v2h-2zM18.25 18.25h2v2h-2z" />
  {:else if name === 'plus'}
    <path d="M12 5v14M5 12h14" />
  {:else if name === 'trash'}
    <path d="M4.5 6.5h15M9.5 6.5V4.25h5V6.5M6.75 6.5l.75 13a1.5 1.5 0 0 0 1.5 1.5h6a1.5 1.5 0 0 0 1.5-1.5l.75-13" />
  {:else if name === 'download'}
    <path d="M12 4v11.5M7.5 11.25 12 15.75l4.5-4.5M4.5 19.5h15" />
  {:else if name === 'upload'}
    <path d="M12 15.5V4M7.5 8.25 12 3.75l4.5 4.5M4.5 19.5h15" />
  {:else if name === 'refresh'}
    <path d="M20 12a8 8 0 1 1-2.34-5.66L20 8.5M20 4v4.5h-4.5" />
  {:else if name === 'logout'}
    <path d="M14.5 4.5h3a2 2 0 0 1 2 2v11a2 2 0 0 1-2 2h-3M10 16.5l4.5-4.5L10 7.5M14.5 12H4.5" />
  {:else if name === 'eye'}
    <path d="M2.5 12s3.5-6.25 9.5-6.25S21.5 12 21.5 12s-3.5 6.25-9.5 6.25S2.5 12 2.5 12Z" />
    <circle cx="12" cy="12" r="2.75" />
  {:else if name === 'eye-off'}
    <path d="M3 3l18 18M10.58 10.58a2.75 2.75 0 0 0 3.84 3.84" />
    <path d="M9.4 5.95A9.6 9.6 0 0 1 12 5.75c6 0 9.5 6.25 9.5 6.25a16.8 16.8 0 0 1-3.15 4.02M6.2 7.52C3.82 9.28 2.5 12 2.5 12s3.5 6.25 9.5 6.25a9.9 9.9 0 0 0 4.04-.84" />
  {:else if name === 'copy'}
    <rect x="9" y="9" width="11" height="11" rx="2" />
    <path d="M5 15H4.75a1.75 1.75 0 0 1-1.75-1.75V4.75A1.75 1.75 0 0 1 4.75 3h8.5A1.75 1.75 0 0 1 15 4.75V5" />
  {:else if name === 'check'}
    <path d="m5 12.5 4.5 4.5L19 7.5" />
  {:else if name === 'chevron-right'}
    <path d="m9 6 6 6-6 6" />
  {:else if name === 'x'}
    <path d="M6 6l12 12M18 6 6 18" />
  {:else if name === 'server'}
    <rect x="4" y="4" width="16" height="6.5" rx="1.75" />
    <rect x="4" y="13.5" width="16" height="6.5" rx="1.75" />
    <circle cx="7.5" cy="7.25" r="0.85" fill="currentColor" stroke="none" />
    <circle cx="7.5" cy="16.75" r="0.85" fill="currentColor" stroke="none" />
  {:else if name === 'alert'}
    <path d="M12 3.75 21 19.5H3L12 3.75Z" />
    <path d="M12 9.75v4.25M12 16.75h.01" />
  {/if}
</svg>
