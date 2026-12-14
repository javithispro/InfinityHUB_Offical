
const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" }
  });

async function hash(value) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)]
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

export async function onRequestPost({ request, env }) {
  try {
    // Require same-origin requests.
    const origin = request.headers.get("Origin");
    if (origin && origin !== new URL(request.url).origin) {
      return json({ message: "Request not allowed." }, 403);
    }

    if (!env.PASTEBLOX_TOKEN ||
        !env.PASTEBLOX_SCRIPT_SLUG ||
        !env.RESET_KV) {
      return json({ message: "Server configuration is incomplete." }, 500);
    }

    if (!/^[a-z0-9]{10}$/i.test(env.PASTEBLOX_SCRIPT_SLUG)) {
      return json({ message: "Invalid server configuration." }, 500);
    }

    const body = await request.json();
    const key = typeof body.key === "string" ? body.key.trim() : "";

    if (key.length < 4 || key.length > 128) {
      return json({ message: "Please enter a valid key." }, 400);
    }

    const slug = env.PASTEBLOX_SCRIPT_SLUG;
    const keyHash = await hash(key.toUpperCase());

    // Limit requests from each IP address.
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const ipHash = await hash(ip);
    const ipLimitName = `ip:${ipHash}`;
    const attempts = Number(await env.RESET_KV.get(ipLimitName) || "0");

    if (attempts >= 8) {
      return json({
        message: "Too many attempts. Please try again in an hour."
      }, 429);
    }

    await env.RESET_KV.put(ipLimitName, String(attempts + 1), {
      expirationTtl: 3600
    });

    // Enforce a 24-hour cooldown for each key.
    const cooldownName = `cooldown:${slug}:${keyHash}`;
    const cooldown = await env.RESET_KV.get(cooldownName);

    if (cooldown) {
      return json({
        message: "This key has already been reset recently. Please wait 24 hours between resets."
      }, 429);
    }

    const headers = {
      "x-api-key": env.PASTEBLOX_TOKEN,
      "Content-Type": "application/json"
    };

    const base = "https://pasteblox.com/api/v1/scripts/"
      + slug + "/keys/" + encodeURIComponent(key);

    // Verify that the key belongs to this script.
    const lookup = await fetch(base, { headers });
    const lookupData = await lookup.json();

    if (!lookup.ok) {
      return json({
        message: lookup.status === 404
          ? "Key not found. Check that you entered it correctly."
          : "Unable to verify your key right now. Please try again later."
      }, lookup.status === 404 ? 404 : 502);
    }

    const keyInfo = lookupData.key;

    if (!keyInfo || keyInfo.status !== "active") {
      return json({
        message: "This key is not active and cannot be reset."
      }, 409);
    }

    if (!keyInfo.device) {
      return json({
        message: "This key does not currently have a registered device."
      }, 409);
    }

    // Reset the device binding through Pasteblox.
    const reset = await fetch(base, {
      method: "PATCH",
      headers,
      body: JSON.stringify({ op: "reset_device" })
    });

    const resetData = await reset.json();

    if (!reset.ok) {
      return json({
        message: "Pasteblox could not reset this key. Please try again later."
      }, 502);
    }

    // Start the cooldown only after a successful reset.
    await env.RESET_KV.put(cooldownName, "1", {
      expirationTtl: 86400
    });

    return json({
      success: true,
      message: "HWID reset successfully! You can now execute InfinityHUB on your new device."
    });

  } catch (error) {
    return json({
      message: "A server error occurred. Please try again later."
    }, 500);
  }
}
