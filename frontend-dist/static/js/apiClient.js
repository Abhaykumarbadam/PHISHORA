/**
 * Flask Backend API Client (/api/analyze).
 * Handles JSON payload submission, timeouts, explicit AbortController cancellation,
 * malformed JSON, network failures, HTTP error codes, and zero automatic retries.
 */
import { PHISHORA_CONFIG, getAnalyzeEndpoint } from "./config.js";

function sanitizeBackendError(rawError, fallback) {
  if (typeof rawError !== "string" || !rawError.trim()) return fallback;
  return rawError.trim().slice(0, 280);
}

export async function analyzeUrlLive(
  url,
  deep = "auto",
  externalSignal = null,
  timeoutMs = PHISHORA_CONFIG.REQUEST_TIMEOUT_MS
) {
  const effectiveTimeout = Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : PHISHORA_CONFIG.REQUEST_TIMEOUT_MS;
  const controller = new AbortController();
  let abortReason = null;

  const onExternalAbort = () => {
    abortReason = "user";
    controller.abort("user");
  };

  if (externalSignal) {
    if (externalSignal.aborted) {
      return {
        ok: false,
        errorKind: "cancelled",
        errorTitle: "Scan Cancelled",
        errorMessage: "The scan was cancelled before sending the request.",
      };
    }
    externalSignal.addEventListener("abort", onExternalAbort, { once: true });
  }

  const timerId = window.setTimeout(() => {
    abortReason = "timeout";
    controller.abort("timeout");
  }, effectiveTimeout);

  let resp;
  try {
    resp = await fetch(getAnalyzeEndpoint(), {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ url, deep }),
      signal: controller.signal,
    });
  } catch {
    if (abortReason === "user" || externalSignal?.aborted) {
      return {
        ok: false,
        errorKind: "cancelled",
        errorTitle: "Scan Cancelled",
        errorMessage: "The scan was cancelled before the server finished analyzing.",
      };
    }
    if (abortReason === "timeout") {
      const durText = effectiveTimeout >= 1000 ? `${Math.round(effectiveTimeout / 1000)} seconds` : `${effectiveTimeout} ms`;
      return {
        ok: false,
        errorKind: "timeout",
        errorTitle: "Analysis Timed Out",
        errorMessage: `The Phishora backend did not complete within ${durText}. Slow external targets may cause delayed inspection.`,
      };
    }
    return {
      ok: false,
      errorKind: "network",
      errorTitle: "Network Connection Failed",
      errorMessage: "Unable to communicate with the Phishora AI server. Check your connection and try again.",
    };
  } finally {
    window.clearTimeout(timerId);
    if (externalSignal) {
      externalSignal.removeEventListener("abort", onExternalAbort);
    }
  }

  let rawText = "";
  try {
    rawText = await resp.text();
  } catch {
    return {
      ok: false,
      errorKind: "network",
      errorTitle: "Incomplete Server Response",
      errorMessage: `The connection closed while reading the response (HTTP ${resp.status}).`,
    };
  }

  let payload = null;
  try {
    payload = rawText ? JSON.parse(rawText) : null;
  } catch {
    return {
      ok: false,
      errorKind: "malformed",
      errorTitle: "Invalid Server Response",
      errorMessage: `The server returned malformed non-JSON data (HTTP ${resp.status}).`,
    };
  }

  if (!resp.ok || !payload || typeof payload !== "object" || payload.ok !== true) {
    if (resp.status === 429) {
      return {
        ok: false,
        errorKind: "rate_limit",
        errorTitle: "Rate Limit Reached",
        errorMessage: sanitizeBackendError(payload?.error, "Too many analysis requests from your network. Wait a minute and try again."),
      };
    }
    if (resp.status === 400) {
      return {
        ok: false,
        errorKind: "validation",
        errorTitle: "Unable to Inspect URL",
        errorMessage: sanitizeBackendError(payload?.error, "Submitted URL or parameters were rejected by server validation."),
      };
    }
    return {
      ok: false,
      errorKind: "api_error",
      errorTitle: `Analysis Failed (HTTP ${resp.status})`,
      errorMessage: sanitizeBackendError(payload?.error, "The backend analysis service encountered an unexpected error."),
    };
  }

  return { ok: true, data: payload };
}
