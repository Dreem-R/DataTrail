// Tells the field agent on WhatsApp that a new KYC is waiting
Deno.serve(async (req) => {
  const { userId, pan } = await req.json();
  console.log(`new kyc from ${userId}: ${pan}`);
  await fetch("https://graph.facebook.com/v20.0/000000000000/messages", {
    method: "POST",
    headers: { Authorization: `Bearer ${Deno.env.get("WHATSAPP_TOKEN")}` },
    body: JSON.stringify({ type: "text", text: { body: `New KYC. PAN ${pan}` } }),
  });
  return new Response("ok");
});
