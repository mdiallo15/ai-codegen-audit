// Intentionally insecure fixture used by the test suite.
// DO NOT IMPORT THIS FILE FROM PRODUCTION CODE.
/* eslint-disable */
import jwt from "jsonwebtoken";
import bcrypt from "bcrypt";
import crypto from "node:crypto";
import { exec } from "node:child_process";

const userInput = "anything";

// JS001
eval(userInput);

// JS002
const f = new Function("return 1");

// JS003
document.body.innerHTML = userInput;
document.write(userInput);

// JS004
const node = <div dangerouslySetInnerHTML={{ __html: userInput }} />;

// JS005
exec(`ls ${userInput}`);

// JS006
const sessionToken = String(Math.random()).slice(2);

// JS007
const cipher = crypto.createCipher("aes-256-cbc", "key");

// JS008
jwt.sign({ sub: 1 }, "secret");
jwt.verify("token", "secret");

// JS009
db.query(`SELECT * FROM users WHERE id = ${userInput}`);

// JS010
const apiKey = "FAKE_DEMO_KEY_abcdef0123456789ABCDEF0123456789";

// JS011
const opts = { rejectUnauthorized: false };

// JS012
bcrypt.hash("pw", 4);
