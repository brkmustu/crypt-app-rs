import { env } from '$env/dynamic/public';
import { isTauriRuntime } from './runtime.js';

const SERVER_URL_STORAGE_KEY = 'crypt_app_server_url';

export function getServerUrlOverride() {
  if (typeof window === 'undefined' || !isTauriRuntime()) {
    return '';
  }
  try {
    return (window.localStorage.getItem(SERVER_URL_STORAGE_KEY) || '').trim().replace(/\/+$/, '');
  } catch {
    return '';
  }
}

export function setServerUrlOverride(url) {
  if (typeof window === 'undefined' || !isTauriRuntime()) {
    return;
  }
  const normalized = (url || '').trim().replace(/\/+$/, '');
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
  const configured = (env.PUBLIC_WS_URL || '').trim().replace(/\/+$/, '');
  if (configured) {
    return configured;
  }
  const apiBase = getApiBase();
  if (apiBase) {
    return `${apiBase.replace(/^http:/i, 'ws:').replace(/^https:/i, 'wss:')}/ws/vault/`;
  }
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${protocol}//${window.location.host}/ws/vault/`;
}
