import { enroll, inspectRequest, signRequest } from "./approval.mjs";

const elements = Object.fromEntries(["status", "enroll", "enrollment-output", "download-enrollment", "request",
    "enrollment", "inspect", "preview", "sign", "assertion-output"].map(id => [id, document.getElementById(id)]));
const supported = window.top === window && window.isSecureContext && location.protocol === "https:" &&
    typeof navigator.credentials?.create === "function" && typeof navigator.credentials?.get === "function";
let preview = null;
let working = false;

function updateControls() {
    for (const id of ["enroll", "request", "enrollment", "inspect"]) {
        elements[id].disabled = !supported || working;
    }
    elements.sign.disabled = !supported || working || !preview;
    elements["download-enrollment"].disabled = !supported || working || !elements["enrollment-output"].value;
}

function resetApproval() {
    preview = null;
    elements.preview.textContent = "";
    elements["assertion-output"].value = "";
    updateControls();
}

async function readFile(input, limit) {
    const file = input.files[0];
    if (!file || file.size > limit) throw new Error("Choose a JSON file within the size limit.");
    return new Uint8Array(await file.arrayBuffer());
}

async function perform(action) {
    if (!supported || working) return;
    working = true;
    elements.status.textContent = "";
    updateControls();
    try {
        await action();
    } catch (error) {
        elements.status.textContent = error instanceof Error ? error.message : "Approval operation failed.";
    } finally {
        working = false;
        updateControls();
    }
}

elements.enroll.addEventListener("click", () => perform(async () => {
    elements["enrollment-output"].value = "";
    const record = await enroll(location.origin, navigator.credentials);
    elements["enrollment-output"].value = JSON.stringify(record, null, 2);
    elements.status.textContent = "Public enrollment record ready. Save it for your Windows setup.";
}));

elements["download-enrollment"].addEventListener("click", () => {
    const data = new Blob([elements["enrollment-output"].value], { type: "application/json" });
    const url = URL.createObjectURL(data);
    const file = document.createElement("a");
    file.href = url;
    file.download = "nexus-standalone-passkey.json";
    file.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
});

for (const id of ["request", "enrollment"]) elements[id].addEventListener("change", resetApproval);
elements.inspect.addEventListener("click", () => perform(async () => {
    resetApproval();
    const raw = await readFile(elements.request, 4096);
    const checked = await inspectRequest(raw);
    const enrollmentBytes = await readFile(elements.enrollment, 4096);
    const enrollment = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(enrollmentBytes));
    preview = { raw, requestSha256: checked.requestSha256, enrollment };
    elements.preview.textContent = JSON.stringify(checked.request, null, 2) +
        "\n\nRequest SHA-256: " + checked.requestSha256 +
        "\nExpires: " + new Date(checked.request.expires_at * 1000).toISOString();
}));

elements.sign.addEventListener("click", () => perform(async () => {
    const current = preview;
    resetApproval();
    const assertion = await signRequest(current.raw, current.requestSha256, current.enrollment,
        location.origin, navigator.credentials);
    elements["assertion-output"].value = JSON.stringify(assertion);
    elements.status.textContent = "Signed assertion ready. Pass this JSON to the relay.";
}));

if (!supported) elements.status.textContent = "Open this page directly on the approved HTTPS origin in a WebAuthn browser.";
updateControls();
