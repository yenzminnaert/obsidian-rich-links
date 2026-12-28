import {
  Editor,
  MarkdownView,
  Notice,
  Plugin,
  requestUrl,
  RequestUrlResponse,
} from "obsidian";

interface ObsidianRichLinksPluginSettings {}

const DEFAULT_SETTINGS: ObsidianRichLinksPluginSettings = {};

const FETCH_HEADERS = {
  "User-Agent":
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
  Accept:
    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
  "Accept-Language": "en-US,en;q=0.9",
};

/** Obsidian often strips external `<img src="https://…">`; embed fetched bytes instead. */
const MAX_EMBED_IMAGE_BYTES = 2_000_000;

const IMAGE_ACCEPT = "image/avif,image/webp,image/apng,image/jpeg,image/png,image/gif,image/*;q=0.8,*/*;q=0.5";

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function decodeHtmlEntities(raw: string): string {
  if (typeof document === "undefined") {
    return raw
      .replace(/&nbsp;/g, " ")
      .replace(/&amp;/g, "&")
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .replace(/&quot;/g, '"')
      .replace(/&#(\d+);/g, (_, n) =>
        String.fromCodePoint(Number.parseInt(n, 10))
      )
      .replace(/&#x([0-9a-f]+);/gi, (_, h) =>
        String.fromCodePoint(Number.parseInt(h, 16))
      );
  }
  const textarea = document.createElement("textarea");
  textarea.innerHTML = raw;
  return textarea.value;
}

function normalizeUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const withScheme = /^https?:\/\//i.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;
  try {
    const u = new URL(withScheme);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    return u.href;
  } catch {
    return null;
  }
}

function getMetaContent(
  html: string,
  attr: "property" | "name",
  key: string
): string | undefined {
  const esc = key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const patterns = [
    new RegExp(
      `<meta[^>]+${attr}\\s*=\\s*["']${esc}["'][^>]+content\\s*=\\s*["']([^"']*)["']`,
      "i"
    ),
    new RegExp(
      `<meta[^>]+content\\s*=\\s*["']([^"']*)["'][^>]+${attr}\\s*=\\s*["']${esc}["']`,
      "i"
    ),
  ];
  for (const re of patterns) {
    const m = html.match(re);
    if (m?.[1]) return decodeHtmlEntities(m[1]);
  }
  return undefined;
}

function extractLinkPreview(html: string, pageUrl: string): {
  title: string;
  description: string;
  image: string;
} {
  const title =
    getMetaContent(html, "property", "og:title") ||
    getMetaContent(html, "name", "twitter:title") ||
    (html.match(/<title[^>]*>([^<]*)<\/title>/i)?.[1]
      ? decodeHtmlEntities(
          html.match(/<title[^>]*>([^<]*)<\/title>/i)![1].trim()
        )
      : "") ||
    pageUrl;

  const description =
    getMetaContent(html, "property", "og:description") ||
    getMetaContent(html, "name", "twitter:description") ||
    getMetaContent(html, "name", "description") ||
    "";

  let image =
    getMetaContent(html, "property", "og:image") ||
    getMetaContent(html, "property", "og:image:secure_url") ||
    getMetaContent(html, "property", "og:image:url") ||
    getMetaContent(html, "name", "twitter:image") ||
    getMetaContent(html, "name", "twitter:image:src") ||
    "";

  if (!image) {
    const linkPatterns = [
      /<link[^>]+rel=["']image_src["'][^>]+href=["']([^"']+)["']/i,
      /<link[^>]+href=["']([^"']+)["'][^>]+rel=["']image_src["']/i,
    ];
    for (const re of linkPatterns) {
      const m = html.match(re);
      if (m?.[1]) {
        image = decodeHtmlEntities(m[1]);
        break;
      }
    }
  }

  image = image.replace(/\s+/g, " ").trim();

  if (image) {
    try {
      image = new URL(image.trim(), pageUrl).href;
    } catch {
      /* keep as-is */
    }
  }

  return {
    title: title.replace(/\s{3,}/g, " ").trim(),
    description: description.replace(/\s{3,}/g, " ").trim(),
    image,
  };
}

function previewFromResponse(
  res: RequestUrlResponse,
  pageUrl: string
): { title: string; description: string; image: string } {
  const html = res.text ?? "";
  if (!html) {
    return { title: pageUrl, description: "", image: "" };
  }
  return extractLinkPreview(html, pageUrl);
}

function arrayBufferToBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

function sniffImageMime(buf: ArrayBuffer): string | undefined {
  const u = new Uint8Array(buf.slice(0, 32));
  if (u.length < 12) return undefined;
  if (u[0] === 0xff && u[1] === 0xd8 && u[2] === 0xff) return "image/jpeg";
  if (u[0] === 0x89 && u[1] === 0x50 && u[2] === 0x4e && u[3] === 0x47)
    return "image/png";
  if (u[0] === 0x47 && u[1] === 0x49 && u[2] === 0x46) return "image/gif";
  if (
    u[0] === 0x52 &&
    u[1] === 0x49 &&
    u[2] === 0x46 &&
    u[8] === 0x57 &&
    u[9] === 0x45 &&
    u[10] === 0x42 &&
    u[11] === 0x50
  )
    return "image/webp";

  const head = new TextDecoder("utf-8", { fatal: false }).decode(u);
  if (/^\s*<svg[\s>]/i.test(head)) return "image/svg+xml";

  return undefined;
}

function normalizeMimeType(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const part = raw.split(";")[0].trim().toLowerCase();
  return part.startsWith("image/") ? part : undefined;
}

async function resolveImageForNote(
  imageUrl: string,
  pageUrl: string
): Promise<{
  block: string;
}> {
  if (!imageUrl) {
    return { block: `<div class="rich-link-image rich-link-image--empty" aria-hidden="true"></div>` };
  }

  try {
    const imgRes = await requestUrl({
      url: imageUrl,
      method: "GET",
      headers: {
        ...FETCH_HEADERS,
        Accept: IMAGE_ACCEPT,
        Referer: pageUrl,
      },
      throw: false,
    });

    if (imgRes.status < 400 && imgRes.arrayBuffer?.byteLength) {
      const size = imgRes.arrayBuffer.byteLength;
      if (size <= MAX_EMBED_IMAGE_BYTES) {
        const headerMime = normalizeMimeType(
          imgRes.headers["content-type"] ?? imgRes.headers["Content-Type"]
        );
        const mime =
          headerMime ??
          sniffImageMime(imgRes.arrayBuffer) ??
          "image/jpeg";
        if (mime.startsWith("image/")) {
          const base64 = arrayBufferToBase64(imgRes.arrayBuffer);
          const dataUri = `data:${mime};base64,${base64}`;
          return {
            block: `<img class="rich-link-image" src="${escapeHtml(dataUri)}" alt="" decoding="async" />`,
          };
        }
      }
    }
  } catch {
    /* empty */
  }

  return {
    block: `<div class="rich-link-image rich-link-image--empty" aria-hidden="true" title="Preview image could not be fetched"></div>`,
  };
}

export default class ObsidianRichLinksPlugin extends Plugin {
  settings: ObsidianRichLinksPluginSettings;

  async onload() {
    await this.loadSettings();

    this.addRibbonIcon("link", "Link Preview Cards", () => {
      const activeView = this.app.workspace.getActiveViewOfType(MarkdownView);
      if (activeView) {
        void this.urlToIframe(activeView.editor);
      }
    });

    this.addCommand({
      id: "create-rich-links",
      name: "Create link preview card",
      editorCallback: (editor: Editor) => {
        void this.urlToIframe(editor);
      },
    });
  }

  onunload() {}

  async urlToIframe(editor: Editor): Promise<void> {
    const selectedText = editor.somethingSelected()
      ? editor.getSelection().trim()
      : "";

    const url = normalizeUrl(selectedText);
    if (!url) {
      new Notice("Select a URL (http/https) to convert to a rich link.");
      return;
    }

    try {
      const res = await requestUrl({
        url,
        headers: FETCH_HEADERS,
        throw: false,
      });

      if (res.status >= 400) {
        new Notice(
          `Could not fetch page (${res.status}). The site may block previews.`
        );
        return;
      }

      const { title, description, image } = previewFromResponse(res, url);
      const { block: imageBlock } = await resolveImageForNote(image, url);

      editor.replaceSelection(`
<div class="rich-link-card-container"><a class="rich-link-card" href="${escapeHtml(url)}" target="_blank" rel="noopener">
<div class="rich-link-image-container">

${imageBlock}
</div>
<div class="rich-link-card-text">
<h1 class="rich-link-card-title">${escapeHtml(title)}</h1>
<p class="rich-link-card-description">
${escapeHtml(description)}
</p>
<p class="rich-link-href">
${escapeHtml(url)}
</p>
</div>
</a></div>

`);
      new Notice("Rich link created.");
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      new Notice(`Rich link failed: ${msg}`);
    }
  }

  async loadSettings() {
    this.settings = Object.assign({}, DEFAULT_SETTINGS, await this.loadData());
  }

  async saveSettings() {
    await this.saveData(this.settings);
  }
}
