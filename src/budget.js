// Reads how many model tokens the proxy has counted (the proxy's /_budget endpoint, with the scan token).
export function makeBudgetReader(port, token) {
  return { async read() {
    const r = await fetch(`http://127.0.0.1:${port}/_budget`, { headers: { authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(5000) });
    if (!r.ok) throw new Error(`budget ${r.status}`);
    return r.json();
  } };
}
