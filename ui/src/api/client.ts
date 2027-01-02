export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

let csrf = "";

export function setCsrf(value: string) {
  csrf = value || "";
}

export async function request<T = unknown>(path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const url = new URL(path, location.origin);
  if (url.origin !== location.origin) {
    throw new ApiError("cross_origin_blocked", 0);
  }
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    if (csrf) headers["X-Jarvis-CSRF"] = csrf;
  }
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 20000);
  const onAbort = () => controller.abort();
  signal?.addEventListener("abort", onAbort);
  try {
    const response = await fetch(url.toString(), {
      method: body === undefined ? "GET" : "POST",
      credentials: "same-origin",
      redirect: "error",
      cache: "no-store",
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal,
    });
    if (response.status === 401) {
      throw new ApiError("unauthenticated", 401);
    }
    const text = await response.text();
    let payload: unknown = {};
    try {
      payload = text ? JSON.parse(text) : {};
    } catch {
      payload = { raw: text };
    }
    if (!response.ok) {
      const err = payload as { error?: string };
      throw new ApiError(err.error || "request_failed", response.status);
    }
    return payload as T;
  } finally {
    window.clearTimeout(timeout);
    signal?.removeEventListener("abort", onAbort);
  }
}

export type SessionState = {
  authenticated: boolean;
  csrf?: string;
  username?: string;
  role?: string;
  sso?: boolean;
  identity_provider?: string;
  error?: string;
};

export async function ensureSession(): Promise<SessionState> {
  const response = await fetch("/auth/session", {
    credentials: "same-origin",
    cache: "no-store",
    headers: { Accept: "application/json" },
  });
  const text = await response.text();
  let session: SessionState = { authenticated: false };
  try {
    session = text ? JSON.parse(text) as SessionState : { authenticated: false };
  } catch {
    session = { authenticated: false, error: "unauthenticated" };
  }
  if (session.csrf) setCsrf(session.csrf);
  if (!response.ok && session.authenticated) session = { ...session, authenticated: false };
  return session;
}

export async function loginWithPassword(username: string, password: string): Promise<SessionState> {
  const response = await fetch("/auth/login", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: { Accept: "application/json", "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  const text = await response.text();
  let payload: SessionState & { error?: string } = { authenticated: false };
  try {
    payload = text ? JSON.parse(text) as SessionState : { authenticated: false };
  } catch {
    payload = { authenticated: false, error: "login_failed" };
  }
  if (!response.ok) {
    throw new ApiError(payload.error || "login_failed", response.status);
  }
  if (payload.csrf) setCsrf(payload.csrf);
  return ensureSession();
}
