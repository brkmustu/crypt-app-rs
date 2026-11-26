import { getBearerToken } from './api.js';
import { getWsUrl } from './config.js';
import { isTauriRuntime, tauriInvoke, tauriListen } from './runtime.js';

export function createVaultSocket(onEvent, onStatusChange, onAuthFailure) {
  let ws = null;
  let unlistenNativeEvent = null;
  let unlistenNativeStatus = null;
  let intentionalClose = false;
  let openedOnce = false;
  let reconnectTimer = null;
  let attempt = 0;
  const maxAttempts = 5;

  const setStatus = (status) => {
    if (onStatusChange) {
      onStatusChange(status);
    }
  };

  const connectNativeTauri = async () => {
    const bearerToken = getBearerToken();
    if (!bearerToken) {
      setStatus('disconnected');
      return;
    }

    intentionalClose = false;
    setStatus('connecting');

    if (!unlistenNativeEvent) {
      unlistenNativeEvent = await tauriListen('vault-ws-event', (payload) => {
        if (payload && typeof payload.event === 'string' && onEvent) {
          onEvent(payload);
        }
      });
    }
    if (!unlistenNativeStatus) {
      unlistenNativeStatus = await tauriListen('vault-ws-status', (status) => {
        if (typeof status === 'string') {
          setStatus(status);
        }
      });
    }

    try {
      await tauriInvoke('mobile_ws_connect', {
        wsUrl: getWsUrl(),
        bearerToken
      });
    } catch {
      setStatus('error');
      if (!intentionalClose && onAuthFailure) {
        await onAuthFailure();
      }
    }
  };

  const connect = () => {
    if (isTauriRuntime() && getBearerToken()) {
      connectNativeTauri();
      return;
    }

    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
      return;
    }

    intentionalClose = false;
    openedOnce = false;
    setStatus('connecting');

    try {
      const socket = new WebSocket(getWsUrl());
      ws = socket;

      socket.onopen = () => {
        openedOnce = true;
        attempt = 0;
        setStatus('connected');
      };

      socket.onmessage = (event) => {
        try {
          const parsed = JSON.parse(event.data);
          if (parsed && typeof parsed.event === 'string' && onEvent) {
            onEvent(parsed);
          }
        } catch {
          // Ignore malformed or non-JSON frames
        }
      };

      socket.onerror = () => {
        setStatus('error');
      };

      socket.onclose = async (event) => {
        ws = null;
        if (
          intentionalClose ||
          event.code === 1008 ||
          event.code === 4001 ||
          event.code === 4003
        ) {
          setStatus('disconnected');
          return;
        }

        if (event.code === 1006 && !openedOnce && onAuthFailure) {
          const shouldStop = await onAuthFailure();
          if (shouldStop) {
            setStatus('disconnected');
            return;
          }
        }

        if (attempt < maxAttempts) {
          const delay = Math.min(1000 * 2 ** attempt, 15000);
          attempt += 1;
          setStatus('reconnecting');
          reconnectTimer = setTimeout(connect, delay);
        } else {
          setStatus('disconnected');
        }
      };
    } catch {
      setStatus('error');
    }
  };

  const disconnect = () => {
    intentionalClose = true;
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (isTauriRuntime()) {
      tauriInvoke('mobile_ws_disconnect').catch(() => {});
      if (unlistenNativeEvent) {
        unlistenNativeEvent();
        unlistenNativeEvent = null;
      }
      if (unlistenNativeStatus) {
        unlistenNativeStatus();
        unlistenNativeStatus = null;
      }
    }
    if (ws) {
      try {
        ws.close(1000, 'Client closed');
      } catch {
        // Ignore close errors on already-closing sockets
      }
      ws = null;
    }
    setStatus('disconnected');
  };

  return {
    connect,
    disconnect
  };
}
