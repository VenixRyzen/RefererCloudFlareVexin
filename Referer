export default {
  async fetch(request) {
    const u = new URL(request.url);
    const target = u.searchParams.get("url");
    const referer = u.searchParams.get("referer") || "";
    if (!target) return new Response("Missing url", { status: 400 });

    const headers = new Headers();
    if (referer) {
      headers.set("Referer", referer);
      try { headers.set("Origin", new URL(referer).origin); } catch {}
    }

    const res = await fetch(target, { headers });
    const outHeaders = new Headers(res.headers);
    outHeaders.set("Access-Control-Allow-Origin", "*");
    outHeaders.delete("Content-Security-Policy");

    const ct = res.headers.get("content-type") || "";
    if (target.includes(".m3u8") || ct.includes("mpegurl")) {
      const base = new URL(target);
      const text = await res.text();
      const rewritten = text.replace(/^(?!#)(.+)$/gm, (line) => {
        const abs = new URL(line.trim(), base).href;
        return `${u.origin}/?url=${encodeURIComponent(abs)}&referer=${encodeURIComponent(referer)}`;
      });
      return new Response(rewritten, { status: res.status, headers: outHeaders });
    }
    return new Response(res.body, { status: res.status, headers: outHeaders });
  }
};
