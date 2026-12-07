const BLOCKED_HOST_RE = /^(localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|169\.254\.\d+\.\d+|0\.0\.0\.0|\[::1\]|.*\.local|.*\.internal)$/i;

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

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
          "Access-Control-Allow-Headers": "Range, Accept, Content-Type",
          "Access-Control-Max-Age": "86400"
        }
      });
    }

    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method not allowed", { status: 405 });
    }

    const u = new URL(request.url);
    const targetRaw = u.searchParams.get("url");
    const refererRaw = u.searchParams.get("referer") || "";
    const targetUrl = isSafeHttpUrl(targetRaw);
    if (!targetUrl) {
      return new Response("Invalid or blocked url", { status: 400 });
    }

    const headers = new Headers();
    const safeReferer = refererRaw ? isSafeHttpUrl(refererRaw) : null;
    if (safeReferer) {
      headers.set("Referer", safeReferer.href);
      headers.set("Origin", safeReferer.origin);
    }
    const range = request.headers.get("Range");
    if (range) headers.set("Range", range);
    const accept = request.headers.get("Accept");
    if (accept) headers.set("Accept", accept);

    const res = await fetch(targetUrl.href, {
      method: request.method,
      headers,
      redirect: "follow"
    });

    const outHeaders = new Headers(res.headers);
    outHeaders.set("Access-Control-Allow-Origin", "*");
    outHeaders.set("Access-Control-Expose-Headers", "Content-Length, Content-Range, Accept-Ranges");
    outHeaders.delete("Content-Security-Policy");
    outHeaders.delete("X-Frame-Options");

    const ct = (res.headers.get("content-type") || "").toLowerCase();
    const isPlaylist = targetUrl.pathname.toLowerCase().endsWith(".m3u8") || ct.includes("mpegurl");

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
      return new Response(rewritten, { status: res.status, headers: outHeaders });
    }

    return new Response(res.body, { status: res.status, headers: outHeaders });
  }
};
