/**
 * Sensitive data & financial credential redaction helpers.
 * Applied before optional external AI transmission, opt-in scan history,
 * Family Guardian alerts, community report summaries, audit metadata, and default PDF exports.
 */

export function redactSensitiveData(rawText) {
  let text = String(rawText || '');

  // Mask JWTs & Bearer/Basic credentials
  text = text.replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_JWT]');
  text = text.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/-]{8,}=*\b/gi, '$1 [REDACTED_TOKEN]');

  // Mask UPI payment URIs including query params (pa, pn, am, tr, tn)
  text = text.replace(/\bupi:\/\/[^\s<>"']+/gi, '[REDACTED_UPI_URI]');

  // Mask HTTP/HTTPS URLs including sensitive query parameters and paths
  text = text.replace(/\bhttps?:\/\/[^\s<>"']+/gi, '[REDACTED_URL]');

  // Mask API key patterns (Google AIza..., bearer-like tokens)
  text = text.replace(/\bAIza[0-9A-Za-z\-_]{20,}\b/g, '[REDACTED_API_KEY]');
  text = text.replace(/\bsk-[0-9A-Za-z\-_]{16,}\b/g, '[REDACTED_API_KEY]');

  // Mask emails BEFORE bare UPI handles
  text = text.replace(/\b[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g, '[REDACTED_EMAIL]');

  // Mask UPI VPAs / handles (user@bank)
  text = text.replace(/\b[a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9]{2,32}\b/g, '[REDACTED_UPI]');

  // Mask 16-digit card numbers (with spaces or hyphens)
  text = text.replace(/\b(?:\d{4}[-\s]?){3}\d{4}\b/g, '[REDACTED_CARD]');

  // Mask 12-digit numbers (Aadhaar / UTR / long IDs)
  text = text.replace(/\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/g, '[REDACTED_12D]');

  // Mask Indian IFSC & PAN identifiers
  text = text.replace(/\b[A-Z]{4}0[A-Z0-9]{6}\b/g, '[REDACTED_IFSC]');
  text = text.replace(/\b[A-Z]{5}\d{4}[A-Z]\b/g, '[REDACTED_PAN]');

  // Mask Indian mobile numbers
  text = text.replace(/(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b/g, '[REDACTED_PHONE]');

  // Mask OTP / PIN / MPIN / CVV / passwords / secrets if user pasted them
  text = text.replace(
    /\b((?:otp|pin|mpin|upi[\s_-]?pin|cvv|pass(?:word)?|secret|token)\s*(?:is|:|=)?\s*)[A-Za-z0-9._-]{3,32}\b/gi,
    '$1[REDACTED_SECRET]'
  );

  // Mask account numbers (9-18 digits)
  text = text.replace(/\b\d{9,18}\b/g, '[REDACTED_NUM]');

  return text;
}
