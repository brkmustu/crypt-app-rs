import { env } from '$env/dynamic/public';
import { isTauriRuntime } from './runtime.js';

const SERVER_URL_STORAGE_KEY = 'crypt_app_server_url';

function normalizeValidRelayUrl(raw) {
  const trimmed = (raw || '').trim().replace(/\/+$/, '');
  if (!trimmed) return '';
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Geçersiz Relay sunucu adresi');
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1';
  if (parsed.username || parsed.password || parsed.hash) {
    throw new Error('Relay adresinde kimlik bilgisi veya parça (#) bulunamaz');
  }
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopback)) {
    throw new Error('Üretim Relay sunucusu HTTPS kullanmalıdır (yalnızca localhost için HTTP serbest)');
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, '');
}

export function getServerUrlOverride() {
  if (typeof window === 'undefined' || !isTauriRuntime()) {
    return '';
  }
  try {
    return normalizeValidRelayUrl(window.localStorage.getItem(SERVER_URL_STORAGE_KEY) || '');
  } catch {
    window.localStorage.removeItem(SERVER_URL_STORAGE_KEY);
    return '';
  }
}

export function setServerUrlOverride(url) {
  if (typeof window === 'undefined' || !isTauriRuntime()) {
    return;
  }
  const normalized = normalizeValidRelayUrl(url);
  if (normalized) {
    window.localStorage.setItem(SERVER_URL_STORAGE_KEY, normalized);
  } else {
    window.localStorage.removeItem(SERVER_URL_STORAGE_KEY);
  }
}

export function getApiBase() {
  const overrideUrl = getServerUrlOverride();
  if (overrideUrl) {
    return overrideUrl;
  }
  return (env.PUBLIC_API_BASE_URL || '').trim().replace(/\/+$/, '');
}

export function getWsUrl() {
  const apiBase = getApiBase();
  if (getServerUrlOverride() || apiBase) {
    return `${apiBase.replace(/^http:/i, 'ws:').replace(/^https:/i, 'wss:')}/ws/vault/`;
  }
  const configured = (env.PUBLIC_WS_URL || '').trim().replace(/\/+$/, '');
  if (configured) {
    return configured;
  }
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${protocol}//${window.location.host}/ws/vault/`;
}
