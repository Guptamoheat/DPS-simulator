// minimal_dps_test_x509_correct.js

const fs = require("fs");
const crypto = require("crypto");
require("dotenv").config();

const { ProvisioningDeviceClient } = require("azure-iot-provisioning-device");
const { Mqtt } = require("azure-iot-provisioning-device-mqtt");
const { X509Security } = require("azure-iot-security-x509");

const DPS_ENDPOINT = process.env.DPS_ENDPOINT;
const DPS_ID_SCOPE = process.env.DPS_ID_SCOPE;
const REGISTRATION_ID = process.env.DEVICE_ID;

const CERT_PATH = process.env.CERT_PATH;
const KEY_PATH = process.env.KEY_PATH;

const cert = fs.readFileSync(CERT_PATH, "utf8");
const key = fs.readFileSync(KEY_PATH, "utf8");

const x509 = new crypto.X509Certificate(cert);

console.log("\n================ DPS TEST ================");
console.log("DPS Endpoint    :", DPS_ENDPOINT);
console.log("DPS ID Scope    :", DPS_ID_SCOPE);
console.log("Registration ID :", REGISTRATION_ID);
console.log("Cert Path       :", CERT_PATH);
console.log("Key Path        :", KEY_PATH);

console.log("\n================ CERT ================");
console.log("Subject:", x509.subject);
console.log("Issuer :", x509.issuer);
console.log("Is CA  :", x509.ca ? "YES" : "NO");
console.log("SHA1   :", x509.fingerprint);
console.log("SHA256 :", x509.fingerprint256);

const certCN = x509.subject
  .split(/\n|,\s*/)
  .find((x) => x.trim().startsWith("CN="))
  ?.trim()
  .replace("CN=", "");

console.log("CN     :", certCN);
console.log("CN == Registration ID:", certCN === REGISTRATION_ID ? "YES" : "NO");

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

console.log("Cert/key match:", certPublicKey === keyPublicKey ? "YES" : "NO");

const securityClient = new X509Security(REGISTRATION_ID, {
  cert,
  key,
});

const transport = new Mqtt();

const provisioningClient = ProvisioningDeviceClient.create(
  DPS_ENDPOINT,
  DPS_ID_SCOPE,
  transport,
  securityClient
);

provisioningClient.register((err, result) => {
  if (err) {
    console.error("\n❌ DPS registration failed");
    console.error("Message:", err.message);
    console.error("Code   :", err.code);
    console.error("Name   :", err.name);
    console.error(err);
    process.exit(1);
  }

  console.log("\n✅ DPS registration successful:");
  console.log(JSON.stringify(result, null, 2));
});