// SPDX-License-Identifier: Apache-2.0
// TypeScript declarations for pubsign v1.1.0

export interface PubsignCheckResult {
  ok: boolean;
  domain: string;
  dnssecAd?: boolean;
  error?: string;
  detail?: string;
}

export interface CheckLiveDomainOptions {
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

export function checkLiveDomain(domain: string, options?: CheckLiveDomainOptions): Promise<PubsignCheckResult>;
export function parsePubsignTxt(txt: string): { ok: boolean; parts?: Record<string, string>; error?: string; bytes?: number };

export interface PubsignSignerOptions {
  privateKey?: string | Uint8Array;
  privateKeyPem?: string;
  keyId?: string;
  authority?: string;
  trustForwardedHost?: boolean;
  ttlSeconds?: number;
  label?: string;
  failOpen?: boolean;
  maxSignBytes?: number;
  signAuthenticated?: boolean;
  includeQuery?: boolean;
  onError?: (err: unknown, request: Request) => void;
}

export interface SignedPayloadHeaders {
  contentDigest: string;
  signatureInput: string;
  signature: string;
  headers: {
    "content-digest": string;
    "signature-input": string;
    signature: string;
  };
}

export interface PubsignSigner {
  signPayload(params: { authority: string; path: string; query?: string; body: string | Uint8Array; now?: number }): Promise<SignedPayloadHeaders>;
  signResponse(request: Request, response: Response): Promise<Response>;
  withNextHandler<T extends (request: Request, context?: unknown) => Promise<Response> | Response>(handler: T): (request: Request, context?: unknown) => Promise<Response>;
  withWorkerFetch<E = unknown, C = unknown>(handler: (request: Request, env: E, ctx: C) => Promise<Response> | Response): (request: Request, env: E, ctx: C) => Promise<Response>;
}

export function normalizePrivateKeyPkcs8(rawKey: string | Uint8Array): Uint8Array;
export function createPubsignSigner(options?: PubsignSignerOptions): PubsignSigner;

export interface WithPubSignOptions {
  checkBeforeRead?: boolean;
  verifyBeforeRead?: boolean;
  failClosed?: boolean;
  reportOnly?: boolean;
  checkEndpoint?: string;
  onReport?: (verdict: PubsignCheckResult, url: string) => void;
}

export function withPubSign(baseFetch?: typeof fetch, options?: WithPubSignOptions): typeof fetch;
export function sanitizeUntrustedText(text: string): string;
