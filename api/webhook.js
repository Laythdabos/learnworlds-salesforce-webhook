// api/webhook.js
// Vercel Serverless Function: LearnWorlds webhook → Salesforce Lead
// Node 18+ — uses native fetch and crypto; no external dependencies.

import crypto from "crypto";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Read the raw request body as a Buffer.
 * We disable Vercel's built-in body parser (see config export below) so we
 * always have the raw bytes needed for HMAC signature verification.
 */
async function getRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

/**
 * Verify the LearnWorlds HMAC-SHA256 webhook signature.
 *
 * LearnWorlds sends the signature in the `x-learnworlds-signature` header
 * as a hex-encoded HMAC-SHA256 digest of the raw request body, keyed with
 * your webhook secret.
 *
 * @param {Buffer} rawBody  - raw request body bytes
 * @param {string} header   - value of x-learnworlds-signature header
 * @param {string} secret   - LEARNWORLDS_WEBHOOK_SIGNATURE env var
 * @returns {boolean}
 */
function verifySignature(rawBody, header, secret) {
  if (!header) return false;
  const expected = crypto
    .createHmac("sha256", secret)
    .update(rawBody)
    .digest("hex");
  // timingSafeEqual prevents timing-based side-channel attacks
  try {
    return crypto.timingSafeEqual(
      Buffer.from(expected, "hex"),
      Buffer.from(header, "hex")
    );
  } catch {
    // Buffers of different lengths will throw — treat as invalid
    return false;
  }
}

/**
 * Obtain a Salesforce access token via the OAuth2 Username-Password flow.
 * Returns { accessToken, instanceUrl }.
 */
async function getSalesforceToken() {
  const params = new URLSearchParams({
    grant_type: "password",
    client_id: process.env.SF_CLIENT_ID,
    client_secret: process.env.SF_CLIENT_SECRET,
    username: process.env.SF_USERNAME,
    // If your org requires a security token, append it directly to SF_PASSWORD
    // e.g. SF_PASSWORD="myPassword" + SF_SECURITY_TOKEN="myToken" combined as one value
    password: process.env.SF_PASSWORD,
  });

  const loginUrl = process.env.SF_LOGIN_URL || "https://login.salesforce.com";
  const tokenUrl = `${loginUrl}/services/oauth2/token`;

  const response = await fetch(tokenUrl, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: params.toString(),
  });

  if (!response.ok) {
    const err = await response.text();
    throw new Error(`Salesforce auth failed (${response.status}): ${err}`);
  }

  const data = await response.json();
  return {
    accessToken: data.access_token,
    instanceUrl: data.instance_url,
  };
}

/**
 * Map a LearnWorlds webhook payload to a Salesforce Lead object.
 *
 * LearnWorlds nests user data under `data.user` for most events (e.g.
 * user_signed_up, user_enrolled). Adjust the field paths here if your
 * specific event schema differs.
 *
 * Salesforce strictly requires LastName and Company — we fall back to safe
 * placeholder strings when the source payload omits them.
 */
function mapToSalesforceLead(payload) {
  // Support both top-level and nested user objects
  const user = payload?.data?.user ?? payload?.user ?? payload ?? {};

  const firstName = user.firstName ?? user.first_name ?? "";
  const lastName  = user.lastName  ?? user.last_name  ?? user.username ?? "";
  const email     = user.email     ?? "";
  const company   =
    user.company ?? user.school ?? user.organization ?? "";

  return {
    FirstName:  firstName,
    // Salesforce rejects a blank LastName — fall back to "Unknown"
    LastName:   lastName  || "Unknown",
    Email:      email,
    // Salesforce rejects a blank Company — fall back to a descriptive string
    Company:    company   || "LearnWorlds Registration",
    LeadSource: "Web",
  };
}

/**
 * Create a Lead record in Salesforce via the REST API.
 * Returns the parsed Salesforce response body: { id, success, errors }.
 */
async function createSalesforceLead(accessToken, instanceUrl, leadData) {
  const url = `${instanceUrl}/services/data/v60.0/sobjects/Lead/`;

  const response = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(leadData),
  });

  const body = await response.json();

  if (!response.ok) {
    // Salesforce returns an array of error objects on failure
    const message = Array.isArray(body)
      ? body.map((e) => e.message).join("; ")
      : JSON.stringify(body);
    throw new Error(
      `Salesforce Lead creation failed (${response.status}): ${message}`
    );
  }

  return body;
}

// ---------------------------------------------------------------------------
// Main handler
// ---------------------------------------------------------------------------

export default async function handler(req, res) {
  // Only accept POST requests
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  // 1. Read raw body (body parser is disabled via the config export below) --
  let rawBody;
  try {
    rawBody = await getRawBody(req);
  } catch (err) {
    console.error("Failed to read request body:", err);
    return res.status(400).json({ error: "Could not read request body" });
  }

  // 2. Verify LearnWorlds webhook signature ---------------------------------
  const signatureHeader =
    req.headers["x-learnworlds-signature"] ??
    req.headers["x-learnworlds-webhook-signature"] ??
    "";

  const secret = process.env.LEARNWORLDS_WEBHOOK_SIGNATURE;
  if (!secret) {
    console.error("LEARNWORLDS_WEBHOOK_SIGNATURE env var is not set");
    return res.status(500).json({ error: "Server misconfiguration" });
  }

  if (!verifySignature(rawBody, signatureHeader, secret)) {
    console.warn("Webhook signature verification failed");
    return res.status(401).json({ error: "Invalid signature" });
  }

  // 3. Parse JSON payload ---------------------------------------------------
  let payload;
  try {
    payload = JSON.parse(rawBody.toString("utf8"));
  } catch {
    return res.status(400).json({ error: "Invalid JSON payload" });
  }

  // 4. Map payload to Salesforce Lead fields --------------------------------
  const leadData = mapToSalesforceLead(payload);

  // Email is the most critical field; reject early if absent
  if (!leadData.Email) {
    console.warn("Webhook payload missing email — Lead not created", payload);
    return res
      .status(422)
      .json({ error: "Payload missing required email field" });
  }

  // 5. Authenticate with Salesforce -----------------------------------------
  let accessToken, instanceUrl;
  try {
    ({ accessToken, instanceUrl } = await getSalesforceToken());
  } catch (err) {
    console.error("Salesforce authentication error:", err.message);
    return res
      .status(502)
      .json({ error: "Salesforce authentication failed" });
  }

  // 6. Create Lead in Salesforce --------------------------------------------
  let sfResult;
  try {
    sfResult = await createSalesforceLead(accessToken, instanceUrl, leadData);
  } catch (err) {
    console.error("Salesforce Lead creation error:", err.message);
    return res
      .status(502)
      .json({ error: "Failed to create Salesforce Lead" });
  }

  console.log(
    `Salesforce Lead created: id=${sfResult.id} email=${leadData.Email}`
  );

  return res.status(200).json({
    success: true,
    salesforceLeadId: sfResult.id,
  });
}

// ---------------------------------------------------------------------------
// Vercel config: disable the automatic body parser so we can read raw bytes
// for HMAC signature verification.
// ---------------------------------------------------------------------------
export const config = {
  api: {
    bodyParser: false,
  },
};
