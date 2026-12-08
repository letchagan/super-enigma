import express from "express";
import multer from "multer";
import fs from "fs";
import cors from "cors";
import dotenv from "dotenv";
import Groq from "groq-sdk";

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static("public"));

const groq = new Groq({ apiKey: process.env.GROQ_API_KEY });

// File upload setup
// Cap upload size so a single request cannot exhaust memory or disk
// (the whole file is read into memory below).
const upload = multer({ dest: "uploads/", limits: { fileSize: 2 * 1024 * 1024, files: 1 } });

// 🚀 MCP CYBER FLOW
const singleUpload = (req, res, next) =>
  upload.single("file")(req, res, (err) => {
    if (err) {
      const tooLarge = err.code === "LIMIT_FILE_SIZE";
      return res.status(tooLarge ? 413 : 400).json({ error: tooLarge ? "File too large (max 2 MB)." : "Invalid upload." });
    }
    next();
  });

app.post("/analyze", singleUpload, async (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({ error: "No file uploaded." });
    }
    const logData = fs.readFileSync(req.file.path, "utf-8");

    // 🔍 BASIC RULE-BASED DETECTION
    let alerts = [];

    if (logData.includes("Failed password")) {
      alerts.push("Multiple failed login attempts detected");
    }
    if (logData.includes("Invalid user")) {
      alerts.push("Suspicious username attempts detected");
    }
    if (logData.match(/(\d+\.\d+\.\d+\.\d+)/g)) {
      alerts.push("Multiple IP addresses found — possible scanning activity");
    }

    // 🧠 AI ANALYSIS via Groq
    const aiResponse = await groq.chat.completions.create({
      model: "llama-3.1-8b-instant",
      messages: [
        {
          role: "system",
          content:
            "You are a senior cybersecurity analyst. Analyze security logs, detect threats, reference MITRE ATT&CK techniques where applicable, assign a risk level, and give clear mitigation steps.",
        },
        {
          role: "user",
          content: `Analyze the following security logs and provide:
            1. THREAT SUMMARY: What types of threats or anomalies are present?
            2. ATTACK VECTORS: Specific techniques used (MITRE ATT&CK references if applicable).
            3. AFFECTED SYSTEMS: What services, ports, or systems appear targeted?
            4. RECOMMENDED ACTIONS: Immediate steps the security team should take.
            5. RISK RATING: Overall severity (Critical/High/Medium/Low) with justification.

Security Logs:
${logData.slice(0, 4000)}

Pre-detected Alerts:
${alerts.join("\n") || "None"}`,
        },
      ],
      temperature: 0.3,
      max_tokens: 1024,
    });

    fs.unlinkSync(req.file.path);

    res.json({
      alerts,
      analysis: aiResponse.choices[0].message.content,
    });
  } catch (err) {
    console.error("❌ /analyze error:", err);
    if (req.file?.path) {
      try { fs.unlinkSync(req.file.path); } catch (_) {}
    }
    if (err.status === 429) {
      return res.status(429).json({ error: "Rate limit reached. Please wait a moment and try again." });
    }
    // Do not echo internal error details to the client
    res.status(500).json({ error: "Analysis failed." });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`🚀 Cyber MCP running at http://localhost:${PORT}`);
});