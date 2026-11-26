import { env } from '$env/dynamic/public';

export function getApiBase() {
  return (env.PUBLIC_API_BASE_URL || '').replace(/\/+$/, '');
}

export function getWsUrl() {
  const configured = (env.PUBLIC_WS_URL || '').trim().replace(/\/+$/, '');
  if (configured) {
    return configured;
  }
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${protocol}//${window.location.host}/ws/vault/`;
}
