const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const domain = encoder.encode("NEXUS-WINTEST-APPROVAL-v1\n");
const requestKeys = ["agent", "approval_channel", "args", "args_digest", "created_at", "expires_at",
    "host_id", "nonce", "note", "operation", "request_id", "revision", "run_id", "script_sha256",
    "test_id", "version"];
const enrollmentKeys = ["alg", "credential_id", "enrolled_at", "origin", "rp_id", "version", "x", "y"];
const revision = "b46e00d5aa649ed15a9af155173b16c66b3a242b";
const scriptHash = "b8582081d634d0afde291701afe41426ae604b389f0e3399fc2fe5e716f8a92c";

function requireValue(ok, message) {
    if (!ok) throw new Error(message);
}

function exactKeys(value, keys) {
    return value && typeof value === "object" && !Array.isArray(value) &&
        Object.keys(value).sort().join(",") === keys.join(",");
}

function fullMatch(pattern, value) {
    return typeof value === "string" && pattern.exec(value)?.[0] === value;
}

function base64url(bytes) {
    return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64url(value, maxLength) {
    requireValue(fullMatch(/^[A-Za-z0-9_-]+/, value) && value.length <= maxLength, "Invalid base64url.");
    const bytes = Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
    requireValue(base64url(bytes) === value, "Noncanonical base64url.");
    return bytes;
}

function hex(bytes) {
    return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
}

async function digest(bytes) {
    return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

function checkOrigin(origin) {
    const url = new URL(origin);
    requireValue(url.protocol === "https:" && url.origin === origin && url.hostname.includes(".") &&
        fullMatch(/^[a-z0-9.-]{1,200}/, url.hostname), "An HTTPS approval origin is required.");
    return url.hostname;
}

function validTime(request, now) {
    return Number.isSafeInteger(request.created_at) && Number.isSafeInteger(request.expires_at) &&
        0 <= request.created_at && request.created_at <= now && now < request.expires_at &&
        0 < request.expires_at - request.created_at && request.expires_at - request.created_at <= 43200;
}

export async function inspectRequest(raw, now = Math.floor(Date.now() / 1000)) {
    requireValue(raw.length > 0 && raw.length <= 4096 && raw.every(byte => byte >= 0x20 && byte <= 0x7e),
        "Use the exact canonical request file (printable ASCII, at most 4096 bytes).");
    const text = decoder.decode(raw);
    const request = JSON.parse(text);
    requireValue(exactKeys(request, requestKeys) && exactKeys(request.args, ["Message", "Mode"]),
        "Unrecognized request fields.");
    const ordered = Object.fromEntries(requestKeys.map(key => [key, request[key]]));
    ordered.args = { Message: request.args.Message, Mode: request.args.Mode };
    requireValue(JSON.stringify(ordered) === text, "Request bytes are not canonical.");
    requireValue(request.version === 1 && request.operation === "windows_test" &&
        request.approval_channel === "webauthn_v1" && request.test_id === "disposable-echo" &&
        ["codex", "claude"].includes(request.agent) && request.args.Mode === "pass" && request.revision === revision &&
        request.script_sha256 === scriptHash && request.args.Message === "Standalone approval proof",
        "This page approves only the pinned standalone disposable pass test.");
    requireValue(fullMatch(/^WT-SA-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}/, request.request_id) &&
        fullMatch(/^WTR-[0-9a-f]{24}/, request.run_id) && fullMatch(/^[0-9a-f]{32}/, request.nonce) &&
        fullMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/, request.host_id) &&
        fullMatch(/^[ -~]{0,200}/, request.note) && validTime(request, now), "Invalid request identity, note, or time.");
    requireValue(hex(await digest(encoder.encode(JSON.stringify(ordered.args)))) === request.args_digest,
        "Argument digest does not match.");
    const scoped = new Uint8Array(domain.length + raw.length);
    scoped.set(domain);
    scoped.set(raw, domain.length);
    return { request, requestSha256: hex(await digest(raw)), challenge: await digest(scoped) };
}

async function checkResponse(clientDataJSON, authenticatorData, origin, rpId, type, challenge, attested) {
    const clientBytes = new Uint8Array(clientDataJSON);
    const auth = new Uint8Array(authenticatorData);
    requireValue(clientBytes.length > 0 && clientBytes.length <= 3072 && auth.length >= 37 && auth.length <= 6144,
        "Unexpected WebAuthn response size.");
    const client = JSON.parse(decoder.decode(clientBytes));
    const rpHash = await digest(encoder.encode(rpId));
    requireValue(client.type === type && client.origin === origin &&
        (client.crossOrigin === undefined || client.crossOrigin === false) &&
        client.challenge === base64url(challenge) && rpHash.every((byte, i) => auth[i] === byte) &&
        (auth[32] & 0x05) === 0x05 && Boolean(auth[32] & 0x40) === attested,
        "WebAuthn origin, challenge, or user verification check failed.");
    return { clientBytes, auth };
}

function rawIdOf(credential) {
    requireValue(credential?.type === "public-key", "A public-key credential is required.");
    const id = new Uint8Array(credential.rawId);
    requireValue(id.length >= 16 && id.length <= 1023, "Unexpected credential identity size.");
    return id;
}

export async function enroll(origin, credentials) {
    const rpId = checkOrigin(origin);
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const credential = await credentials.create({ publicKey: {
        rp: { id: rpId, name: "NEXUS Windows Test" },
        user: {
            id: crypto.getRandomValues(new Uint8Array(32)),
            name: "nexus-windows-test-owner", displayName: "NEXUS Windows test owner",
        },
        challenge,
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { userVerification: "required" },
        attestation: "none",
        timeout: 60000,
    } });
    const id = rawIdOf(credential);
    const response = credential.response;
    requireValue(response.getPublicKeyAlgorithm?.() === -7, "The authenticator must support ES256.");
    const publicKey = response.getPublicKey?.();
    requireValue(publicKey && typeof response.getAuthenticatorData === "function",
        "The browser must expose the credential public key and authenticator data.");
    const { auth } = await checkResponse(response.clientDataJSON, response.getAuthenticatorData(),
        origin, rpId, "webauthn.create", challenge, true);
    requireValue(auth.length >= 55 + id.length && auth[53] * 256 + auth[54] === id.length &&
        id.every((byte, i) => auth[55 + i] === byte), "Attested credential identity mismatch.");
    const key = await crypto.subtle.importKey("spki", publicKey, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
    const jwk = await crypto.subtle.exportKey("jwk", key);
    return { version: 1, credential_id: base64url(id), alg: -7,
        x: hex(fromBase64url(jwk.x, 43)), y: hex(fromBase64url(jwk.y, 43)),
        rp_id: rpId, origin, enrolled_at: new Date().toISOString() };
}

export async function signRequest(raw, displayedHash, enrollment, origin, credentials) {
    const rpId = checkOrigin(origin);
    requireValue(exactKeys(enrollment, enrollmentKeys) && enrollment.version === 1 && enrollment.alg === -7 &&
        enrollment.origin === origin && enrollment.rp_id === rpId &&
        fullMatch(/^[0-9a-f]{64}/, enrollment.x) && fullMatch(/^[0-9a-f]{64}/, enrollment.y),
        "The enrollment must match this HTTPS approval origin.");
    const allowedId = fromBase64url(enrollment.credential_id, 1364);
    requireValue(allowedId.length >= 16 && allowedId.length <= 1023, "Invalid enrolled credential ID.");
    const { request, requestSha256, challenge } = await inspectRequest(raw);
    requireValue(requestSha256 === displayedHash, "The request changed after preview.");
    const credential = await credentials.get({ publicKey: {
        challenge, rpId, allowCredentials: [{ type: "public-key", id: allowedId }],
        userVerification: "required", timeout: 60000,
    } });
    requireValue(base64url(rawIdOf(credential)) === enrollment.credential_id, "Unexpected credential.");
    const response = credential.response;
    const { clientBytes, auth } = await checkResponse(response.clientDataJSON, response.authenticatorData,
        origin, rpId, "webauthn.get", challenge, false);
    const signature = new Uint8Array(response.signature);
    requireValue(signature.length >= 8 && signature.length <= 72, "Unexpected assertion signature size.");
    requireValue(validTime(request, Math.floor(Date.now() / 1000)), "The request expired during approval.");
    return { version: 1, request_id: request.request_id, request_sha256: requestSha256,
        credential_id: enrollment.credential_id, authenticator_data: base64url(auth),
        client_data_json: base64url(clientBytes), signature: base64url(signature) };
}
