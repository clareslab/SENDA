export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      return new Response(JSON.stringify({ ok: true }), {
        headers: { "Content-Type": "application/json" },
      });
    }

    // Serve os arquivos estáticos (index.html) sem alterar a lógica dos hábitos
    return env.ASSETS.fetch(request);
  },

  async scheduled(event, env, ctx) {
    // Lógica de disparo nos horários 08:30 e 20:30 BRT (Etapa 4)
  },
};
