// Signs a GitHub App JWT with the private key and exchanges it for a
// repository- and permission-scoped installation token (valid 1 hour).
//
// GitHub hands out PKCS#1 keys ("BEGIN RSA PRIVATE KEY"); WebCrypto only imports
// PKCS#8, so PKCS#1 is wrapped on the fly. Either form can be stored as is.

export type Access = "read" | "write";

const API = "https://api.github.com";
const UA = "aswincloud-pr-sentinel";

const b64url = (bytes: Uint8Array): string =>
  btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const b64urlJson = (o: unknown) => b64url(new TextEncoder().encode(JSON.stringify(o)));

function derLen(n: number): Uint8Array {
  if (n < 0x80) return Uint8Array.of(n);
  const out: number[] = [];
  for (let v = n; v > 0; v >>= 8) out.unshift(v & 0xff);
  return Uint8Array.of(0x80 | out.length, ...out);
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

/** Wrap a PKCS#1 RSAPrivateKey (DER) in a PKCS#8 PrivateKeyInfo (DER). */
export function pkcs1ToPkcs8(pkcs1: Uint8Array): Uint8Array {
  // version INTEGER 0, AlgorithmIdentifier { rsaEncryption, NULL }
  const head = Uint8Array.of(0x02, 0x01, 0x00, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00);
  const octet = concat(Uint8Array.of(0x04), derLen(pkcs1.length), pkcs1);
  const body = concat(head, octet);
  return concat(Uint8Array.of(0x30), derLen(body.length), body);
}

const pemBody = (pem: string, label: string) =>
  Uint8Array.from(atob(pem.replace(new RegExp(`-----(BEGIN|END) ${label}-----`, "g"), "").replace(/\s+/g, "")), (c) => c.charCodeAt(0));

export async function importPkcs8(pem: string): Promise<CryptoKey> {
  const der = pem.includes("BEGIN RSA PRIVATE KEY")
    ? pkcs1ToPkcs8(pemBody(pem, "RSA PRIVATE KEY"))
    : pemBody(pem, "PRIVATE KEY");
  return crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
}

export async function appJwt(appId: string, key: CryptoKey, now = Math.floor(Date.now() / 1000)): Promise<string> {
  // iat backdated 60 s for clock drift; GitHub caps exp at 10 minutes.
  const unsigned = `${b64urlJson({ alg: "RS256", typ: "JWT" })}.${b64urlJson({ iat: now - 60, exp: now + 540, iss: appId })}`;
  const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(unsigned)));
  return `${unsigned}.${b64url(sig)}`;
}

export interface MintedToken {
  token: string;
  expires_at: string;
  permissions: Record<string, string>;
  repositories: string[];
}

export async function mintInstallationToken(
  jwt: string,
  installationId: string,
  repositories: string[],
  permissions: Record<string, Access>,
  fetchImpl: typeof fetch = fetch,
): Promise<MintedToken> {
  const res = await fetchImpl(`${API}/app/installations/${installationId}/access_tokens`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${jwt}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": UA,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ repositories, permissions }),
  });
  if (!res.ok) {
    // Never echo GitHub's body to the caller verbatim; log a short form.
    throw new Error(`GitHub token mint failed: ${res.status}`);
  }
  const b = (await res.json()) as {
    token: string;
    expires_at: string;
    permissions: Record<string, string>;
    repositories?: { name: string }[];
  };
  return {
    token: b.token,
    expires_at: b.expires_at,
    permissions: b.permissions,
    repositories: (b.repositories ?? []).map((r) => r.name),
  };
}
