const STORAGE_KEY = "korisec_api_key";

export function getApiKey() {
  return localStorage.getItem(STORAGE_KEY);
}

async function parseBody(res) {
  const text = await res.text();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return { detail: text };
  }
}

function errorMessage(body, fallback) {
  if (!body) return fallback;
  if (typeof body.detail === "string") return body.detail;
  if (body.detail && typeof body.detail.message === "string") return body.detail.message;
  return fallback;
}

export async function api(path, { method = "GET", body, retry = true } = {}) {
  const token = getApiKey();
  if (!token) {
    const err = new Error("Not authenticated");
    err.status = 401;
    throw err;
  }

  const headers = { Authorization: `Bearer ${token}` };
  if (body !== undefined) headers["Content-Type"] = "application/json";

  let res = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });

  const data = await parseBody(res);
  if (!res.ok) {
    const err = new Error(errorMessage(data, `Request failed (${res.status})`));
    err.status = res.status;
    err.body = data;
    throw err;
  }
  return data;
}

export function esc(text) {
  return String(text ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

export function fmtDate(value) {
  if (!value) return "—";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? String(value) : d.toLocaleString();
}
