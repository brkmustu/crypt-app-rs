let nextId = 1;

export const toastState = $state({
  items: []
});

export function dismissToast(id) {
  toastState.items = toastState.items.filter((t) => t.id !== id);
}

export function pushToast(severity, title, detail, durationMs = 3800) {
  const id = nextId++;
  toastState.items = [...toastState.items, { id, severity, title, detail }];
  setTimeout(() => {
    dismissToast(id);
  }, durationMs);
}
