/**
 * Client-side URL syntax checks and structural dissection for display.
 * Mirrors standard http/https surface rules without exposing server internals.
 */
import { PHISHORA_CONFIG } from "./config.js";

const BLOCKED_SCHEMES = ["javascript:", "data:", "vbscript:", "file:", "chrome:", "about:"];

export function validateUrlInput(rawValue) {
  const trimmed = (rawValue || "").trim();
  if (!trimmed) {
    return { ok: false, error: "Please enter a website URL before scanning." };
  }
  if (trimmed.length > PHISHORA_CONFIG.MAX_URL_LENGTH) {
    return { ok: false, error: `URL exceeds the ${PHISHORA_CONFIG.MAX_URL_LENGTH}-character limit.` };
  }
  if (/\s/.test(trimmed)) {
    return { ok: false, error: "URLs cannot contain spaces or line breaks." };
  }

  const lower = trimmed.toLowerCase();
  if (BLOCKED_SCHEMES.some((prefix) => lower.startsWith(prefix))) {
    return { ok: false, error: "Only web http:// and https:// URLs can be analyzed." };
  }

  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed;
  try {
    parsed = new URL(withScheme);
  } catch {
    return { ok: false, error: "Enter a valid website address (for example, https://example.com/login)." };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, error: `Unsupported URL scheme (${parsed.protocol.replace(":", "")}). Use http:// or https://.` };
  }

  if (!parsed.hostname || (!parsed.hostname.includes(".") && !/^\d{1,3}(\.\d{1,3}){3}$/.test(parsed.hostname))) {
    return { ok: false, error: "Enter a complete domain name or IPv4 host (for example, example.com)." };
  }

  return { ok: true, normalizedUrl: parsed.href, parsed };
}

export function dissectUrl(urlString) {
  try {
    const parsed = new URL(urlString);
    const host = parsed.hostname;
    const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":");
    const parts = [{ kind: "scheme", text: `${parsed.protocol}//` }];

    if (isIp) {
      parts.push({ kind: "domain", text: host });
    } else {
      const labels = host.split(".");
      if (labels.length > 2) {
        parts.push({ kind: "subdomain", text: `${labels.slice(0, -2).join(".")}.` });
        parts.push({ kind: "domain", text: labels.slice(-2).join(".") });
      } else {
        parts.push({ kind: "domain", text: host });
      }
    }

    if (parsed.port) {
      parts.push({ kind: "port", text: `:${parsed.port}` });
    }
    parts.push({ kind: "path", text: parsed.pathname || "/" });
    if (parsed.search) {
      parts.push({ kind: "query", text: parsed.search });
    }
    return { parts, host };
  } catch {
    return { parts: [{ kind: "other", text: urlString }], host: urlString };
  }
}
