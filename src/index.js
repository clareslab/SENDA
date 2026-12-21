const encoder = new TextEncoder();

function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

async function hmacSha256Raw(keyBytes, data) {
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(data));
  return new Uint8Array(sig);
}

async function verifyTelegramInitData(initData, botToken, maxAgeSeconds = 86400) {
  if (!initData || !botToken) return null;

  const params = new URLSearchParams(initData);
  const hash = params.get("hash");
  if (!hash) return null;

  const authDate = Number(params.get("auth_date") || "0");
  const nowSec = Math.floor(Date.now() / 1000);
  if (!authDate || nowSec - authDate > maxAgeSeconds) return null;

  const pairs = [];
  for (const [key, value] of params.entries()) {
    if (key !== "hash") pairs.push(`${key}=${value}`);
  }
  pairs.sort();
  const dataCheckString = pairs.join("\n");

  const secretKey = await hmacSha256Raw(encoder.encode("WebAppData"), botToken);
  const computedSig = await hmacSha256Raw(secretKey, dataCheckString);
  const providedSig = hexToBytes(hash);

  if (!timingSafeEqual(computedSig, providedSig)) return null;

  const userRaw = params.get("user");
  if (!userRaw) return null;

  try {
    const user = JSON.parse(userRaw);
    if (!user?.id) return null;
    return { userId: String(user.id), user };
  } catch {
    return null;
  }
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function reminderResponse(morningEnabled, eveningEnabled, updatedAt = null) {
  const morning = Boolean(morningEnabled);
  const evening = Boolean(eveningEnabled);
  const reminderTime =
    morning && !evening ? "08:30" : evening && !morning ? "20:30" : null;

  return {
    morning_enabled: morning,
    evening_enabled: evening,
    enabled: morning || evening,
    reminder_time: reminderTime,
    updated_at: updatedAt,
  };
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      return jsonResponse({
        ok: true,
        version: "2026-12-21-auth-check",
        telegramTokenConfigured: Boolean(env.TELEGRAM_BOT_TOKEN),
      });
    }

    if (url.pathname === "/api/reminder") {
      const initData = request.headers.get("X-Telegram-Init-Data") || "";
      const auth = await verifyTelegramInitData(initData, env.TELEGRAM_BOT_TOKEN);

      if (!auth) {
        return jsonResponse({ error: "initData inválido ou expirado" }, 401);
      }

      if (request.method === "GET") {
        const row = await env.DB.prepare(
          "SELECT morning_enabled, evening_enabled, updated_at FROM reminders WHERE telegram_user_id = ?"
        )
          .bind(auth.userId)
          .first();

        return jsonResponse(
          reminderResponse(
            row?.morning_enabled ?? 0,
            row?.evening_enabled ?? 0,
            row?.updated_at ?? null
          )
        );
      }

      if (request.method === "POST") {
        let body;
        try {
          body = await request.json();
        } catch {
          return jsonResponse({ error: "JSON inválido" }, 400);
        }

        let morningEnabled;
        let eveningEnabled;

        // Compatibilidade temporária com clientes da versão anterior.
        if (
          body &&
          (body.reminder_time === "08:30" || body.reminder_time === "20:30") &&
          body.morning_enabled === undefined &&
          body.evening_enabled === undefined
        ) {
          morningEnabled = body.reminder_time === "08:30";
          eveningEnabled = body.reminder_time === "20:30";
        } else {
          if (
            !body ||
            typeof body.morning_enabled !== "boolean" ||
            typeof body.evening_enabled !== "boolean"
          ) {
            return jsonResponse(
              {
                error:
                  "Informe morning_enabled e evening_enabled como valores booleanos.",
              },
              400
            );
          }

          morningEnabled = body.morning_enabled;
          eveningEnabled = body.evening_enabled;
        }

        const now = Math.floor(Date.now() / 1000);
        // A coluna antiga continua preenchida para compatibilidade com versões anteriores.
        const legacyReminderTime =
          morningEnabled && !eveningEnabled ? "08:30" : "20:30";

        await env.DB.prepare(
          `INSERT INTO reminders (
             telegram_user_id,
             reminder_time,
             morning_enabled,
             evening_enabled,
             updated_at
           )
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(telegram_user_id) DO UPDATE SET
             reminder_time = excluded.reminder_time,
             morning_enabled = excluded.morning_enabled,
             evening_enabled = excluded.evening_enabled,
             updated_at = excluded.updated_at`
        )
          .bind(
            auth.userId,
            legacyReminderTime,
            morningEnabled ? 1 : 0,
            eveningEnabled ? 1 : 0,
            now
          )
          .run();

        return jsonResponse(
          reminderResponse(morningEnabled, eveningEnabled, now)
        );
      }

      if (request.method === "DELETE") {
        await env.DB.prepare(
          "DELETE FROM reminders WHERE telegram_user_id = ?"
        )
          .bind(auth.userId)
          .run();

        return jsonResponse(reminderResponse(false, false));
      }

      return jsonResponse({ error: "Método não permitido" }, 405);
    }

    return env.ASSETS.fetch(request);
  },

  async scheduled(event, env, ctx) {
    // Implementado na Etapa 4
  },
};
