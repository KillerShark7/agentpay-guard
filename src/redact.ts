/**
 * Small helpers so secrets (connection strings, passwords, bearer tokens)
 * never appear in logs or error responses.
 */

/** Replaces every occurrence of each secret in `text` with "[redacted]". */
export function redactSecrets(text: string, secrets: ReadonlyArray<string | undefined>): string {
  let out = text;
  for (const secret of secrets) {
    if (secret !== undefined && secret.length > 0) {
      out = out.split(secret).join("[redacted]");
    }
  }
  return out;
}

/**
 * Parts of a connection string that must never be logged: the whole URL and
 * its password (both percent-encoded and decoded forms).
 */
export function connectionSecrets(connectionString: string): string[] {
  const secrets: string[] = [connectionString];
  try {
    const url = new URL(connectionString);
    if (url.password.length > 0) {
      secrets.push(url.password);
      try {
        const decoded = decodeURIComponent(url.password);
        if (decoded.length > 0) secrets.push(decoded);
      } catch {
        // Keep the encoded form only.
      }
    }
  } catch {
    // Not URL-shaped; the raw string is still redacted.
  }
  return secrets;
}
