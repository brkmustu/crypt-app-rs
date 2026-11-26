import { getApiBase } from './config.js';

async function parseError(response, fallback) {
  try {
    const body = await response.json();
    return body?.error || fallback;
  } catch {
    return fallback;
  }
}

export async function login(username, password) {
  const response = await fetch(`${getApiBase()}/api/auth/login`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password })
  });

  if (!response.ok) {
    throw new Error(await parseError(response, 'Giriş başarısız'));
  }

  return response.json();
}

export async function logout() {
  const response = await fetch(`${getApiBase()}/api/auth/logout`, {
    method: 'POST',
    credentials: 'include'
  });

  if (!response.ok && response.status !== 401) {
    throw new Error(await parseError(response, 'Çıkış yapılamadı'));
  }
}

export async function fetchMe() {
  const response = await fetch(`${getApiBase()}/api/auth/me`, {
    method: 'GET',
    credentials: 'include'
  });

  if (response.status === 401) {
    return null;
  }

  if (!response.ok) {
    throw new Error(await parseError(response, 'Oturum bilgisi alınamadı'));
  }

  return response.json();
}

export async function encryptMessage(plaintext, context) {
  const payload = context?.trim() ? { plaintext, context: context.trim() } : { plaintext };
  const response = await fetch(`${getApiBase()}/api/crypt/encrypt`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });

  if (!response.ok) {
    throw new Error(await parseError(response, 'Şifreleme isteği reddedildi'));
  }

  return response.json();
}

export async function decryptEnvelope(envelope, context) {
  const payload = context?.trim() ? { envelope, context: context.trim() } : { envelope };
  const response = await fetch(`${getApiBase()}/api/crypt/decrypt`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });

  if (!response.ok) {
    throw new Error(await parseError(response, 'Şifre çözme isteği reddedildi'));
  }

  return response.json();
}
