// Clean fixture — should produce zero findings.
import jwt from "jsonwebtoken";
import bcrypt from "bcrypt";
import crypto from "node:crypto";
import { execFile } from "node:child_process";

const userInput = "anything";

// Safe parse instead of eval
const parsed = JSON.parse(userInput);

// Safe DOM
document.body.textContent = userInput;

// Safe exec — args array, no shell
execFile("ls", [userInput]);

// CSPRNG
const sessionToken = crypto.randomBytes(32).toString("hex");

// Modern AEAD
const iv = crypto.randomBytes(12);
const cipher = crypto.createCipheriv("aes-256-gcm", Buffer.alloc(32), iv);

// Pinned algorithm
jwt.sign({ sub: 1 }, "secret", { algorithm: "HS256" });
jwt.verify("token", "secret", { algorithms: ["HS256"] });

// Parameterized query
db.query("SELECT * FROM users WHERE id = $1", [userInput]);

// Secret from env
const apiKey = process.env.STRIPE_SECRET_KEY;

// Strong cost
bcrypt.hash("pw", 12);
