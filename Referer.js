const ALLOWED_ORIGIN_RE = /^https:\/\/([a-z0-9-]+\.)?onrender\.com$|^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i;
const BLOCKED_HOST_RE = /^(localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|169\.254\.\d+\.\d+|0\.0\.0\.0|\[::1\]|.*\.local|.*\.internal)$/i;

function resolveAllowedOrigin(request) {
  const origin = (request.headers.get("Origin") || "").trim();
  if (!origin || origin === "null") {
    // Allow direct media/TV browser requests that omit Origin, while still blocking explicit third-party sites
    const ref = (request.headers.get("Referer") || "").trim();
    if (!ref) return "*";
    try {
      const refOrigin = new URL(ref).origin;
      return ALLOWED_ORIGIN_RE.test(refOrigin) ? refOrigin : null;
    } catch {
      return "*";
    }
  }
  return ALLOWED_ORIGIN_RE.test(origin) ? origin : null;
}

function isSafeHttpUrl(raw) {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    if (!parsed.hostname || BLOCKED_HOST_RE.test(parsed.hostname)) return null;
    return parsed;
  } catch {
    return null;
  }
}

function buildCorsHeaders(allowedOrigin) {
  return {
    "Access-Control-Allow-Origin": allowedOrigin || "*",
    "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
    "Access-Control-Allow-Headers": "Range, Accept, Content-Type, Authorization",
    "Access-Control-Expose-Headers": "Content-Length, Content-Range, Accept-Ranges",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };
}

export default {
  async fetch(request) {
    const allowedOrigin = resolveAllowedOrigin(request);
    const cors = buildCorsHeaders(allowedOrigin);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: allowedOrigin ? 204 : 403, headers: cors });
    }
    if (!allowedOrigin) {
      return new Response("Forbidden origin", { status: 403, headers: cors });
    }
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method not allowed", { status: 405, headers: cors });
    }

    try {
      const u = new URL(request.url);
      const targetUrl = isSafeHttpUrl(u.searchParams.get("url"));
      const refererRaw = u.searchParams.get("referer") || "";
      if (!targetUrl) {
        return new Response("Invalid or blocked url", { status: 400, headers: cors });
      }

      const headers = new Headers();
      headers.set("User-Agent", request.headers.get("User-Agent") || "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36");
      const safeReferer = refererRaw ? isSafeHttpUrl(refererRaw) : null;
      if (safeReferer) {
        headers.set("Referer", safeReferer.href);
        headers.set("Origin", safeReferer.origin);
      }
      const range = request.headers.get("Range");
      if (range) headers.set("Range", range);

      const res = await fetch(targetUrl.href, {
        method: request.method,
        headers,
        redirect: "follow"
      });

      const outHeaders = new Headers(res.headers);
      Object.entries(cors).forEach(([k, v]) => outHeaders.set(k, v));
      outHeaders.delete("Content-Security-Policy");
      outHeaders.delete("X-Frame-Options");

      const ct = (res.headers.get("content-type") || "").toLowerCase();
      const lowerPath = targetUrl.pathname.toLowerCase();
      const isPlaylist = lowerPath.endsWith(".m3u8") || ct.includes("mpegurl");

      if (isPlaylist && res.ok) {
        const base = new URL(res.url || targetUrl.href);
        const text = await res.text();
        const wrapProxy = (rawUri) => {
          const abs = new URL(rawUri.trim(), base).href;
          return `${u.origin}/?url=${encodeURIComponent(abs)}&referer=${encodeURIComponent(safeReferer ? safeReferer.href : "")}`;
        };
        const rewritten = text
          .replace(/\r\n/g, "\n")
          .split("\n")
          .map((line) => {
            const trimmed = line.trim();
            if (!trimmed) return "";
            if (trimmed.startsWith("#")) {
              return trimmed.replace(/URI="([^"]+)"/gi, (_, uri) => `URI="${wrapProxy(uri)}"`);
            }
            return wrapProxy(trimmed);
          })
          .join("\n");

        outHeaders.delete("Content-Length");
        outHeaders.delete("Content-Encoding");
        outHeaders.set("Content-Type", "application/vnd.apple.mpegurl; charset=utf-8");
        outHeaders.set("Cache-Control", "public, max-age=10");
        return new Response(rewritten, { status: res.status, headers: outHeaders });
      }

      if (res.ok && /\.(ts|m4s|mp4|aac|vtt|key)$/i.test(lowerPath)) {
        outHeaders.set("Cache-Control", "public, max-age=3600");
      }

      return new Response(res.body, { status: res.status, headers: outHeaders });
    } catch (err) {
      return new Response(`Proxy upstream error: ${err?.message || "fetch failed"}`, {
        status: 502,
        headers: { ...cors, "Content-Type": "text/plain; charset=utf-8" }
      });
    }
  }
};
