import crypto from "node:crypto";
import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { DynamoDBDocumentClient, PutCommand, GetCommand } from "@aws-sdk/lib-dynamodb";

const ddb = DynamoDBDocumentClient.from(new DynamoDBClient({}));
const TABLE_NAME = "CodeAlpha_SecureUsers";

const AES_KEY = crypto
  .createHash("sha256")
  .update(process.env.MASTER_SECRET || "CodeAlphaSecretKey2026")
  .digest();
const VALID_CAPABILITY_CODE = process.env.CAPABILITY_CODE || "CAP-ALPHA-9921";

function detectSQLInjection(input) {
  const patterns = [
    /(\b(select|union|insert|update|delete|drop|alter|exec|or|and)\b\s*['"\d=])/i,
    /('|--|;|\/\*|\*\/|xp_)/i,
    /(\b1\s*=\s*1\b|\btrue\b)/i
  ];
  return patterns.some((rx) => rx.test(String(input || "")));
}

function encryptAES256(plainText) {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv("aes-256-cbc", AES_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(plainText, "utf8"), cipher.final()]);
  return iv.toString("hex") + ":" + encrypted.toString("hex");
}

export const handler = async (event) => {
  const body = event.body ? JSON.parse(event.body) : event;
  const { action = "register", username = "", secret_data = "", capability_code = "" } = body;

  if (capability_code !== VALID_CAPABILITY_CODE) {
    return {
      statusCode: 401,
      body: JSON.stringify({
        layer: "Layer-1 Capability Gate",
        status: "BLOCKED",
        reason: "Invalid or missing capability code."
      })
    };
  }

  if (detectSQLInjection(username) || detectSQLInjection(secret_data)) {
    return {
      statusCode: 403,
      body: JSON.stringify({
        layer: "Layer-1 SQLi Detector",
        status: "DATA_LEAK_PREVENTED",
        alert: "SQL Injection payload detected and blocked!",
        blocked_input: username
      })
    };
  }

  if (action === "register") {
    const encryptedSecret = encryptAES256(secret_data);
    await ddb.send(
      new PutCommand({
        TableName: TABLE_NAME,
        Item: {
          username: username.trim().toLowerCase(),
          encrypted_secret_aes256: encryptedSecret,
          security_protocol: "Double-Layer (Capability+SQLiFilter + AES-256)"
        }
      })
    );
    return {
      statusCode: 200,
      body: JSON.stringify({
        status: "STORED_SECURELY",
        username: username.trim().toLowerCase(),
        stored_ciphertext: encryptedSecret
      })
    };
  }

  const res = await ddb.send(
    new GetCommand({
      TableName: TABLE_NAME,
      Key: { username: username.trim().toLowerCase() }
    })
  );

  return {
    statusCode: 200,
    body: JSON.stringify({
      status: res.Item ? "VERIFIED_RECORD" : "NOT_FOUND",
      record: res.Item || null
    })
  };
};