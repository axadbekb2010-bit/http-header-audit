/** Audit response headers for common browser security configuration gaps. */
export const run = ({ headers }) => {
  if (!headers || Array.isArray(headers) || typeof headers !== "object")
    throw Error("headers required");
  const h = {};
  for (const [k, v] of Object.entries(headers)) {
    if (typeof v !== "string") throw Error("Header values must be strings");
    h[k.toLowerCase()] = v;
  }
  const findings = [];
  const add = (header, issue) => findings.push({ header, issue });
  if (!h["content-security-policy"]) add("content-security-policy", "missing");
  else if (!/(?:^|;)\s*default-src\s+\S+/i.test(h["content-security-policy"]))
    add("content-security-policy", "default-src missing");
  if (!/^nosniff$/i.test(h["x-content-type-options"] || ""))
    add("x-content-type-options", "expected nosniff");
  if (!h["referrer-policy"]) add("referrer-policy", "missing");
  const sts = /(?:^|;)\s*max-age=(\d+)(?:;|$)/i.exec(
    h["strict-transport-security"] || "",
  );
  if (!sts || Number(sts[1]) === 0)
    add("strict-transport-security", "positive max-age missing");
  if (!h["permissions-policy"]) add("permissions-policy", "missing");
  return { checked: 5, findings };
};
