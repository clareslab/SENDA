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

function secretMatches(provided, expected) {
  if (!provided || !expected) return false;
  return timingSafeEqual(encoder.encode(provided), encoder.encode(expected));
}

async function sendTelegramMessage(botToken, chatId, message) {
  const response = await fetch(
    `https://api.telegram.org/bot${botToken}/sendMessage`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chat_id: chatId, text: message }),
    }
  );
  const data = await response.json().catch(() => ({}));
  return { response, data };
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
        version: "2026-12-21-notification-command",
        telegramTokenConfigured: Boolean(env.TELEGRAM_BOT_TOKEN),
      });
    }

    if (url.pathname === "/api/telegram/configure-webhook") {
      if (request.method !== "POST") {
        return jsonResponse({ error: "Método não permitido" }, 405);
      }

      const authorization = request.headers.get("Authorization") || "";
      const providedSecret = authorization.startsWith("Bearer ")
        ? authorization.slice(7)
        : "";

      if (!secretMatches(providedSecret, env.TELEGRAM_WEBHOOK_SECRET)) {
        return jsonResponse({ error: "Não autorizado" }, 401);
      }

      if (!env.TELEGRAM_BOT_TOKEN) {
        return jsonResponse({ error: "TELEGRAM_BOT_TOKEN não configurado" }, 503);
      }

      const webhookUrl = "https://senda.fvclares.workers.dev/api/telegram/webhook";
      // A configuração do webhook usa o método setWebhook da Bot API.
      const setupResponse = await fetch(
        `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/setWebhook`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            url: webhookUrl,
            secret_token: env.TELEGRAM_WEBHOOK_SECRET,
            allowed_updates: ["message"],
          }),
        }
      );
      const setupData = await setupResponse.json().catch(() => ({}));

      if (!setupResponse.ok || !setupData.ok) {
        console.error("Falha ao configurar webhook do SENDA:", setupData.description);
        return jsonResponse(
          { error: setupData.description || "Não foi possível configurar o webhook." },
          502
        );
      }

      return jsonResponse({ ok: true, webhookConfigured: true });
    }

    if (url.pathname === "/api/telegram/webhook") {
      if (request.method !== "POST") {
        return jsonResponse({ error: "Método não permitido" }, 405);
      }

      const receivedSecret =
        request.headers.get("X-Telegram-Bot-Api-Secret-Token") || "";
      if (!secretMatches(receivedSecret, env.TELEGRAM_WEBHOOK_SECRET)) {
        return jsonResponse({ error: "Webhook não autorizado" }, 401);
      }

      let update;
      try {
        update = await request.json();
      } catch {
        return jsonResponse({ ok: true });
      }

      const message = update?.message;
      const senderId = String(message?.from?.id || "");
      const chatId = String(message?.chat?.id || "");
      const isPrivateChat = message?.chat?.type === "private";
      const command = String(message?.text || "").trim();

      if (
        !env.TELEGRAM_BOT_TOKEN ||
        !env.TELEGRAM_ADMIN_USER_ID ||
        senderId !== String(env.TELEGRAM_ADMIN_USER_ID) ||
        chatId !== String(env.TELEGRAM_ADMIN_USER_ID) ||
        !isPrivateChat ||
        !/^\/notificacao(?:@\w+)?(?:\s|$)/i.test(command)
      ) {
        return jsonResponse({ ok: true });
      }

      try {
        const { response, data } = await sendTelegramMessage(
          env.TELEGRAM_BOT_TOKEN,
          chatId,
          "Teste de notificação do SENDA: integração com o Telegram ativa. Os envios automáticos estão prontos para operar conforme os horários configurados."
        );

        if (!response.ok || !data.ok) {
          console.error("Falha ao responder ao comando /notificacao:", data.description);
        }
      } catch (error) {
        console.error("Erro ao responder ao comando /notificacao:", error?.message || String(error));
      }

      return jsonResponse({ ok: true });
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
    const morningCron = "30 11 * * *";
    const eveningCron = "30 23 * * *";

    let preferenceColumn;
    let message;

    if (event.cron === morningCron) {
      preferenceColumn = "morning_enabled";
      message =
        "Bom dia! Está na hora de acompanhar seus hábitos. Abra o SENDA e registre seu progresso.";
    } else if (event.cron === eveningCron) {
      preferenceColumn = "evening_enabled";
      message =
        "Boa noite! Reserve um momento para registrar seus hábitos no SENDA e acompanhar seu dia.";
    } else {
      console.warn("Cron do SENDA não reconhecido:", event.cron);
      return;
    }

    if (!env.TELEGRAM_BOT_TOKEN) {
      console.error("TELEGRAM_BOT_TOKEN não configurado.");
      return;
    }

    const query = `SELECT telegram_user_id FROM reminders WHERE ${preferenceColumn} = 1`;
    const result = await env.DB.prepare(query).all();
    const recipients = result.results || [];

    console.log(`SENDA: ${recipients.length} destinatário(s) para ${preferenceColumn}.`);

    for (const recipient of recipients) {
      const chatId = recipient.telegram_user_id;
      if (!chatId) continue;

      try {
        const response = await fetch(
          `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              chat_id: chatId,
              text: message,
            }),
          }
        );

        const data = await response.json().catch(() => ({}));

        if (!response.ok || !data.ok) {
          console.error("Falha ao enviar lembrete do SENDA:", {
            chatId,
            status: response.status,
            description: data.description || "Erro não especificado pelo Telegram.",
          });
        }
      } catch (error) {
        console.error("Erro de comunicação ao enviar lembrete do SENDA:", {
          chatId,
          message: error?.message || String(error),
        });
      }
    }
  },
};
