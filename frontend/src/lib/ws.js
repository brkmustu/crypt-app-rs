import { getWsUrl } from './config.js';

export function createVaultSocket(onEvent, onStatusChange, onAuthFailure) {
  let ws = null;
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

  const connect = () => {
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
