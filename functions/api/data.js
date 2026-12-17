export async function onRequestGet(context) {
  try {
    const data = await context.env.CALENDRIER_KV.get("calendrier_2027");
    return new Response(data || "[]", {
      headers: { "Content-Type": "application/json; charset=utf-8" },
    });
  } catch (err) {
    return new Response(JSON.stringify({ error: "Erreur lecture KV" }), {
      status: 500,
      headers: { "Content-Type": "application/json" },
    });
  }
}

export async function onRequestPost(context) {
  try {
    const body = await context.request.text();
    JSON.parse(body);
    await context.env.CALENDRIER_KV.put("calendrier_2027", body);
    return new Response(JSON.stringify({ ok: true }), {
      headers: { "Content-Type": "application/json" },
    });
  } catch (err) {
    return new Response(JSON.stringify({ error: "JSON invalide ou erreur sauvegarde" }), {
      status: 400,
      headers: { "Content-Type": "application/json" },
    });
  }
}