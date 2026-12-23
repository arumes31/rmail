(() => {
  "use strict";

  // WebAuthn helpers shared by the web client and the admin center. The server
  // sends base64url JSON options; these convert them for navigator.credentials
  // and convert the resulting credential back to JSON for the server.
  const fromB64url = (text) => {
    const plain = atob(text.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(text.length / 4) * 4, "="));
    return Uint8Array.from(plain, (c) => c.charCodeAt(0)).buffer;
  };
  const toB64url = (buffer) => {
    let plain = "";
    for (const byte of new Uint8Array(buffer)) plain += String.fromCharCode(byte);
    return btoa(plain).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };

  async function createPasskey(options) {
    if (!window.PublicKeyCredential) throw new Error("This browser does not support passkeys.");
    const publicKey = options.publicKey;
    publicKey.challenge = fromB64url(publicKey.challenge);
    publicKey.user.id = fromB64url(publicKey.user.id);
    for (const item of publicKey.excludeCredentials || []) item.id = fromB64url(item.id);
    const credential = await navigator.credentials.create({ publicKey });
    if (!credential) throw Object.assign(new Error("No passkey returned."), { name: "NotAllowedError" });
    return {
      id: credential.id,
      rawId: toB64url(credential.rawId),
      type: credential.type,
      response: {
        attestationObject: toB64url(credential.response.attestationObject),
        clientDataJSON: toB64url(credential.response.clientDataJSON),
      },
      extensions: {},
    };
  }

  async function getPasskey(options) {
    if (!window.PublicKeyCredential) throw new Error("This browser does not support passkeys.");
    const publicKey = options.publicKey;
    publicKey.challenge = fromB64url(publicKey.challenge);
    for (const item of publicKey.allowCredentials || []) item.id = fromB64url(item.id);
    const credential = await navigator.credentials.get({ publicKey });
    if (!credential) throw Object.assign(new Error("No passkey returned."), { name: "NotAllowedError" });
    const response = credential.response;
    return {
      id: credential.id,
      rawId: toB64url(credential.rawId),
      type: credential.type,
      response: {
        authenticatorData: toB64url(response.authenticatorData),
        clientDataJSON: toB64url(response.clientDataJSON),
        signature: toB64url(response.signature),
        userHandle: response.userHandle ? toB64url(response.userHandle) : null,
      },
      extensions: {},
    };
  }

  // `host` names the server in the SecurityError hint ("the server", "the mail server").
  function passkeyError(error, host) {
    if (!window.PublicKeyCredential) return "This browser does not support passkeys.";
    if (error && error.name === "NotAllowedError") return "The passkey prompt was cancelled or timed out.";
    if (error && error.name === "InvalidStateError") return "This passkey is already registered.";
    if (error && error.name === "SecurityError") return `Passkeys need this page to be opened under ${host}'s host name over HTTPS.`;
    return (error && error.message) || "The passkey could not be used.";
  }

  window.rmailPasskeys = Object.freeze({ createPasskey, getPasskey, passkeyError });
})();
