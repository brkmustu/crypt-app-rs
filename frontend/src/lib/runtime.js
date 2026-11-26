let cachedPlatformInfo = null;

export function isTauriRuntime() {
  return (
    typeof window !== 'undefined' &&
    Boolean(window.__TAURI_INTERNALS__) &&
    typeof window.__TAURI_INTERNALS__.invoke === 'function'
  );
}

export async function tauriInvoke(cmd, args = {}) {
  if (!isTauriRuntime()) {
    throw new Error('Tauri çalışma zamanı mevcut değil');
  }
  return window.__TAURI_INTERNALS__.invoke(cmd, args);
}

export async function tauriListen(eventName, callback) {
  if (!isTauriRuntime() || typeof window.__TAURI_INTERNALS__.transformCallback !== 'function') {
    return () => {};
  }

  const handler = window.__TAURI_INTERNALS__.transformCallback((event) => {
    if (callback) {
      callback(event?.payload, event);
    }
  });

  const eventId = await tauriInvoke('plugin:event|listen', {
    event: eventName,
    target: { kind: 'Any' },
    handler
  });

  return async () => {
    try {
      await tauriInvoke('plugin:event|unlisten', {
        event: eventName,
        eventId
      });
    } catch {
      // Ignore cleanup errors when window/webview is closing
    }
  };
}

export async function getPlatformInfo() {
  if (!isTauriRuntime()) {
    return {
      runtime: 'web',
      os: 'browser',
      platform: 'web',
      nativeCrypto: false,
      sqliteOffline: false
    };
  }
  if (!cachedPlatformInfo) {
    cachedPlatformInfo = await tauriInvoke('mobile_platform_info');
  }
  return cachedPlatformInfo;
}
