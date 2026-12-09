const ALLOWED_ORIGIN_RE = /^https:\/\/([a-z0-9-]+\.)?onrender\.com$|^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i;
const BLOCKED_HOST_RE = /^(localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|169\.254\.\d+\.\d+|0\.0\.0\.0|\[::1\]|.*\.local|.*\.internal)$/i;

const DEFAULT_HOST_REFERERS = [
  { match: /(^|\.)animegg\.org$/i, referer: "https://www.animegg.org/" },
  { match: /(^|\.)krussdomi\.com$/i, referer: "https://krussdomi.com/" },
  { match: /(^|\.)anime-dunya\.com$/i, referer: "https://anime-dunya.com/" },
  { match: /(^|\.)ninstream\.com$/i, referer: "https://ninstream.com/" },
  { match: /(^|\.)megacloud\.(blog|tv)$/i, referer: "https://megacloud.blog/" },
  { match: /(^|\.)rapid-cloud\.co$/i, referer: "https://rapid-cloud.co/" },
  { match: /(^|\.)kwik\.(si|cx)$/i, referer: "https://kwik.si/" }
];

function inferRefererForHost(hostname) {
  for (const entry of DEFAULT_HOST_REFERERS) {
    if (entry.match.test(hostname)) return entry.referer;
  }
  return "";
}

function resolveAllowedOrigin(request) {
  const origin = (request.headers.get("Origin") || "").trim();
  if (!origin || origin === "null") {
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
    "Access-Control-Expose-Headers": "Content-Length, Content-Range, Accept-Ranges, Content-Type",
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
      const rawTarget = u.searchParams.get("url");

      // Health-check endpoint for VexinStream Status page
      if (!rawTarget) {
        return new Response(
          JSON.stringify({ ok: true, service: "VexinStream Referer Proxy", version: "1.1.7" }),
          { status: 200, headers: { ...cors, "Content-Type": "application/json; charset=utf-8" } }
        );
      }

      const targetUrl = isSafeHttpUrl(rawTarget);
      if (!targetUrl) {
        return new Response("Invalid or blocked url", { status: 400, headers: cors });
      }

      const lowerPath = targetUrl.pathname.toLowerCase();
      const isMp4 = /\.mp4$/i.test(lowerPath);
      const refererRaw = u.searchParams.get("referer") || inferRefererForHost(targetUrl.hostname);
      const authRaw = u.searchParams.get("auth") || request.headers.get("Authorization") || "";

      const headers = new Headers();
      headers.set(
        "User-Agent",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
      );
      headers.set("Accept", "*/*");
      headers.set("Accept-Language", "en-US,en;q=0.9");
      headers.set("Accept-Encoding", "identity");

      const safeReferer = refererRaw ? isSafeHttpUrl(refererRaw) : null;
      if (safeReferer) {
        headers.set("Referer", safeReferer.href);
        // Omit Origin on MP4 downloads (AnimeGG rejects Origin headers with 403)
        if (!isMp4) {
          headers.set("Origin", safeReferer.origin);
        }
      }

      if (authRaw) {
        headers.set("Authorization", authRaw);
      }

      const range = request.headers.get("Range");
      if (range) {
        headers.set("Range", range);
      }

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
      const isPlaylist = lowerPath.endsWith(".m3u8") || ct.includes("mpegurl");

      if (isPlaylist && res.ok) {
        const base = new URL(res.url || targetUrl.href);
        const text = await res.text();
        const workerBase = `${u.origin}${u.pathname}`;
        const wrapProxy = (rawUri) => {
          const abs = new URL(rawUri.trim(), base).href;
          const next = new URL(workerBase);
          next.searchParams.set("url", abs);
          if (safeReferer) next.searchParams.set("referer", safeReferer.href);
          if (authRaw) next.searchParams.set("auth", authRaw);
          return next.toString();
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
        outHeaders.set("Cache-Control", "no-store");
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

      export default {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: corsHeaders("*")
      });
    }

    const reqUrl = new URL(request.url);
    const target = reqUrl.searchParams.get("url");
    const referer = reqUrl.searchParams.get("referer") || "";

    if (!target || !/^https?:\/\//i.test(target)) {
      return new Response(JSON.stringify({ ok: true, service: "vexin-hls-referer-proxy" }), {
        status: 200,
        headers: { ...corsHeaders("*"), "Content-Type": "application/json" }
      });
    }

    let targetUrl;
    try {
      targetUrl = new URL(target);
    } catch {
      return new Response("Invalid target URL", { status: 400, headers: corsHeaders("*") });
    }

    const upstreamHeaders = new Headers();
    upstreamHeaders.set("User-Agent", request.headers.get("User-Agent") || "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36");
    upstreamHeaders.set("Accept", "*/*");
    if (referer) {
      upstreamHeaders.set("Referer", referer);
      try {
        upstreamHeaders.set("Origin", new URL(referer).origin);
      } catch {}
    }
    const range = request.headers.get("Range");
    if (range) upstreamHeaders.set("Range", range);

    let upstreamRes;
    try {
      upstreamRes = await fetch(targetUrl.toString(), {
        method: request.method === "HEAD" ? "HEAD" : "GET",
        headers: upstreamHeaders,
        redirect: "follow"
      });
    } catch (err) {
      return new Response(`Upstream fetch error: ${err.message}`, {
        status: 502,
        headers: corsHeaders("*")
      });
    }

    const contentType = (upstreamRes.headers.get("Content-Type") || "").toLowerCase();
    const isPlaylist =
      contentType.includes("mpegurl") ||
      contentType.includes("x-mpegurl") ||
      /\.m3u8(\?|$)/i.test(targetUrl.pathname);

    // Rewrite every URI inside .m3u8 playlists (child manifests, AES keys, segments) back through this worker
    if (isPlaylist && upstreamRes.ok) {
      const text = await upstreamRes.text();
      const workerOrigin = reqUrl.origin;
      const proxyLine = (rawRef) => {
        const resolved = new URL(rawRef.trim(), targetUrl).toString();
        return `${workerOrigin}/?url=${encodeURIComponent(resolved)}&referer=${encodeURIComponent(referer)}`;
      };

      const rewritten = text
        .split(/\r?\n/)
        .map((line) => {
          const trimmed = line.trim();
          if (!trimmed) return line;
          if (trimmed.startsWith("#")) {
            return line.replace(/URI="([^"]+)"/g, (_, uri) => `URI="${proxyLine(uri)}"`);
          }
          return proxyLine(trimmed);
        })
        .join("\n");

      return new Response(rewritten, {
        status: 200,
        headers: {
          ...corsHeaders("*"),
          "Content-Type": "application/vnd.apple.mpegurl",
          "Cache-Control": "no-store"
        }
      });
    }

    // Unwrap fake .png / .webp image-disguised MPEG-TS segments used by Reanime / FlixCloud HD-2
    const looksLikeImageSegment =
      /\.(png|webp|jpg|jpeg|gif)(\?|$)/i.test(targetUrl.pathname) ||
      contentType.startsWith("image/");

    if (looksLikeImageSegment && upstreamRes.ok) {
      const buf = new Uint8Array(await upstreamRes.arrayBuffer());
      // Locate MPEG-TS sync byte (0x47) within the first 256 bytes after PNG/WEBP header
      let tsOffset = 0;
      for (let i = 0; i < Math.min(buf.length - 188, 256); i++) {
        if (buf[i] === 0x47 && buf[i + 188] === 0x47) {
          tsOffset = i;
          break;
        }
      }
      const cleanTs = tsOffset > 0 ? buf.subarray(tsOffset) : buf;
      return new Response(cleanTs, {
        status: 200,
        headers: {
          ...corsHeaders("*"),
          "Content-Type": "video/mp2t",
          "Cache-Control": "public, max-age=300"
        }
      });
    }

    const outHeaders = new Headers(upstreamRes.headers);
    for (const [k, v] of Object.entries(corsHeaders("*"))) outHeaders.set(k, v);
    outHeaders.delete("Content-Security-Policy");
    outHeaders.delete("X-Frame-Options");

    return new Response(upstreamRes.body, {
      status: upstreamRes.status,
      headers: outHeaders
    });
  }
};

function corsHeaders(origin) {
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
    "Access-Control-Allow-Headers": "Range, Content-Type, Accept",
    "Access-Control-Expose-Headers": "Content-Length, Content-Range, Content-Type"
  };
    }
  }
};
