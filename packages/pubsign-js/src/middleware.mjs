import crypto from "node:crypto";

export function createPubsignSigner(options) {
  if (!options || !options.privateKeyPem || !options.keyId) {
    throw new Error("createPubsignSigner requires privateKeyPem and keyId.");
  }

  const privateKey = crypto.createPrivateKey(options.privateKeyPem);
  const keyId = String(options.keyId);
  const ttlSeconds = typeof options.ttlSeconds === "number" ? options.ttlSeconds : 300;
  const label = options.label || "sig1";
  const fixedAuthority = typeof options.authority === "string" && options.authority.trim() ? options.authority.trim() : null;

  function signPayload(params) {
    const authority = params.authority;
    const path = params.path;
    const bodyBuf = Buffer.isBuffer(params.body)
      ? params.body
      : params.body instanceof Uint8Array
        ? Buffer.from(params.body)
        : Buffer.from(String(params.body), "utf8");

    const created =
      typeof params.now === "number" ? params.now : Math.floor(Date.now() / 1000);
    const expires = created + ttlSeconds;

    const hashB64 = crypto.createHash("sha256").update(bodyBuf).digest("base64");
    const contentDigest = `sha-256=:${hashB64}:`;
    const sigParams = `("content-digest" "@authority" "@path");created=${created};expires=${expires};keyid="${keyId}";alg="ed25519"`;
    const signatureBase = [
      `"content-digest": ${contentDigest}`,
      `"@authority": ${authority}`,
      `"@path": ${path}`,
      `"@signature-params": ${sigParams}`,
    ].join("\n");

    const sigBytes = crypto.sign(null, Buffer.from(signatureBase, "utf8"), privateKey);
    const signatureInput = `${label}=${sigParams}`;
    const signature = `${label}=:${sigBytes.toString("base64")}:`;

    return {
      contentDigest,
      signatureInput,
      signature,
      headers: {
        "content-digest": contentDigest,
        "signature-input": signatureInput,
        signature,
      },
    };
  }

  async function signResponse(request, response) {
    const url = new URL(request.url);
    const forwardedHost = request.headers && typeof request.headers.get === "function"
      ? (request.headers.get("x-forwarded-host") || "").split(",")[0].trim()
      : "";
    const authority = fixedAuthority || forwardedHost || url.host;
    const bodyBytes = new Uint8Array(await response.arrayBuffer());
    const signed = signPayload({
      authority,
      path: url.pathname,
      body: bodyBytes,
    });

    const outHeaders = new Headers(response.headers);
    outHeaders.delete("content-encoding");
    outHeaders.set("content-length", String(bodyBytes.byteLength));
    outHeaders.set("content-digest", signed.contentDigest);
    outHeaders.set("signature-input", signed.signatureInput);
    outHeaders.set("signature", signed.signature);
    if (!outHeaders.has("cache-control")) {
      outHeaders.set("cache-control", "no-store, no-transform");
    }

    return new Response(bodyBytes, {
      status: response.status,
      statusText: response.statusText,
      headers: outHeaders,
    });
  }

  function withNextHandler(handler) {
    return async function pubsignNextRouteHandler(request, context) {
      const response = await handler(request, context);
      return signResponse(request, response);
    };
  }

  function withWorkerFetch(handler) {
    return async function pubsignWorkerFetch(request, env, ctx) {
      const response = await handler(request, env, ctx);
      return signResponse(request, response);
    };
  }

  return {
    signPayload,
    signResponse,
    withNextHandler,
    withWorkerFetch,
  };
}
