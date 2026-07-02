const fs = require("fs");
const crypto = require("crypto");
require("dotenv").config();

const { ProvisioningDeviceClient } = require("azure-iot-provisioning-device");
const { Http } = require("azure-iot-provisioning-device-http");
const { X509Security } = require("azure-iot-security-x509");

function extractCN(subject) {
  const cnLine = subject
    .split(/\n|,\s*/)
    .find((line) => line.trim().startsWith("CN="));

  return cnLine ? cnLine.trim().replace("CN=", "") : null;
}

const dpsEndpoint = process.env.DPS_ENDPOINT.trim();
const dpsIdScope = process.env.DPS_ID_SCOPE.trim();
const registrationId = process.env.DEVICE_ID.trim();
const certPath = process.env.CERT_PATH.trim();
const keyPath = process.env.KEY_PATH.trim();

const cert = fs.readFileSync(certPath, "utf8");
const key = fs.readFileSync(keyPath, "utf8");

const x509 = new crypto.X509Certificate(cert);
const certCN = extractCN(x509.subject);

const certPublicKey = x509.publicKey.export({
  type: "spki",
  format: "pem",
});

const keyPublicKey = crypto
  .createPublicKey(crypto.createPrivateKey(key))
  .export({
    type: "spki",
    format: "pem",
  });

console.log("\n================ DPS CONFIG ================");
console.log("DPS Endpoint    :", JSON.stringify(dpsEndpoint));
console.log("DPS ID Scope    :", JSON.stringify(dpsIdScope));
console.log("Registration ID :", JSON.stringify(registrationId));
console.log("Cert Path       :", certPath);
console.log("Key Path        :", keyPath);

console.log("\n================ CERT ================");
console.log("Subject:", x509.subject);
console.log("Issuer :", x509.issuer);
console.log("CN     :", certCN);
console.log("Is CA  :", x509.ca ? "YES" : "NO");
console.log("SHA1   :", x509.fingerprint);
console.log("SHA256 :", x509.fingerprint256);
console.log("CN == Registration ID:", certCN === registrationId ? "YES" : "NO");
console.log("Cert/key match:", certPublicKey === keyPublicKey ? "YES" : "NO");

const securityClient = new X509Security(registrationId, {
  cert,
  key,
});

const transport = new Http();

const provisioningClient = ProvisioningDeviceClient.create(
  dpsEndpoint,
  dpsIdScope,
  transport,
  securityClient
);

console.log("\nStarting DPS HTTP registration...");

provisioningClient.register((err, result) => {
  if (err) {
    console.error("\n❌ DPS registration failed");
    console.error("Message:", err.message);
    console.error("Code   :", err.code);
    console.error("Name   :", err.name);
    console.error(err);
    process.exit(1);
  }

  console.log("\n✅ DPS registration successful");
  console.log(JSON.stringify(result, null, 2));
});