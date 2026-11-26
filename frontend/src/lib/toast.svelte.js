let nextId = 1;

export const toastState = $state({
  items: []
});

export function pushToast(severity, title, detail, durationMs = 3500) {
  const id = nextId++;
  toastState.items = [...toastState.items, { id, severity, title, detail }];
  setTimeout(() => {
    toastState.items = toastState.items.filter((t) => t.id !== id);
  }, durationMs);
}
