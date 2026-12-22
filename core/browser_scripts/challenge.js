(async () => {
  try {
    const r = await fetch(@@ENDPOINT@@, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json+protobuf',
        'X-Goog-Api-Key': @@API_KEY@@,
        'X-User-Agent': 'grpc-web-javascript/0.1'
      },
      body: @@REQUEST_BODY@@
    });
    return { status: r.status, text: await r.text() };
  } catch (why) {
    return { status: -1, text: String(why).slice(0, 160) };
  }
})()
