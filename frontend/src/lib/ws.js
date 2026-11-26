import { getWsUrl } from './config.js';

export function createCryptSocket(onStatusChange) {
  let ws = null;
  let intentionalClose = false;
  let reconnectTimer = null;
  let attempt = 0;
  const maxAttempts = 5;
  const callbacks = new Map();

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
    setStatus('connecting');

    try {
      const socket = new WebSocket(getWsUrl());
      ws = socket;

      socket.onopen = () => {
        attempt = 0;
        setStatus('connected');
      };

      socket.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data);
          const pending = callbacks.get(msg.message_id);
          if (pending) {
            callbacks.delete(msg.message_id);
            pending(msg);
          }
        } catch {
          // Ignore non-JSON frames
        }
      };

      socket.onerror = () => {
        setStatus('error');
      };

      socket.onclose = (event) => {
        ws = null;
        if (intentionalClose || event.code === 1008 || event.code === 4001 || event.code === 4003) {
          setStatus('disconnected');
          return;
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

  const ensureConnected = async (timeoutMs = 5000) => {
    if (ws && ws.readyState === WebSocket.OPEN) {
      return;
    }
    connect();
    await new Promise((resolve, reject) => {
      const deadline = setTimeout(() => {
        clearInterval(poll);
        reject(new Error('WebSocket bağlantı zaman aşımı'));
      }, timeoutMs);

      const poll = setInterval(() => {
        if (ws && ws.readyState === WebSocket.OPEN) {
          clearInterval(poll);
          clearTimeout(deadline);
          resolve();
        }
      }, 100);
    });
  };

  const waitForMessage = (messageId, timeoutMs = 30000) => {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        callbacks.delete(messageId);
        reject(new Error('İşlem zaman aşımına uğradı'));
      }, timeoutMs);

      callbacks.set(messageId, (response) => {
        clearTimeout(timer);
        if (!response.success || response.error) {
          reject(new Error(response.error || 'İşlem başarısız'));
        } else {
          resolve(response.data ?? '');
        }
      });
    });
  };

  const disconnect = () => {
    intentionalClose = true;
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    for (const [, cb] of callbacks) {
      cb({ success: false, error: 'Bağlantı kapatıldı' });
    }
    callbacks.clear();
    if (ws) {
      ws.close();
      ws = null;
    }
    setStatus('disconnected');
  };

  return {
    connect,
    ensureConnected,
    waitForMessage,
    disconnect
  };
}
