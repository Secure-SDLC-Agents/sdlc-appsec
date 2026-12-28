/** The mail service sends its own fixed text and puts the token into the link. */
export async function sendResetMail(personId: string, token: string) {
  const answer = await fetch("https://mail.internal.example/reset", {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${process.env.MAIL_KEY}` },
    body: JSON.stringify({ personId, token }),
    signal: AbortSignal.timeout(3000),
  });
  if (!answer.ok) throw new Error("mail service failed");
}
