export async function sendSms(to: string, text: string) {
  await fetch("http://api.fastsms.example/v1/send", {
    method: "POST",
    body: JSON.stringify({ to, text }),
  });
}
