const crypto = require("crypto");
const FormData = require("form-data");
const Mailgun = require("mailgun.js");
require("dotenv").config();

const mailgun = new Mailgun(FormData);
const mg = mailgun.client({
  username: "api",
  key: process.env.MAILGUN_API_KEY || process.env.NEXT_PUBLIC_MAILGUN,
  url: process.env.MAILGUN_URL || process.env.NEXT_PUBLIC_URL || "https://api.mailgun.net",
});

function generateOtp() {
  return crypto.randomInt(100000, 1000000).toString();
}

/**
 * Send OTP email via Mailgun
 * @param {string} email
 * @param {string} otp
 */
async function sendOtpEmail(email, otp) {
  // Fast path for automated stress testing / benchmarking to avoid external Mailgun rate limits
  if (process.env.NODE_ENV === "test") {
    return true;
  }

  const domain = process.env.MAILGUN_DOMAIN || process.env.NEXT_PUBLIC_SANDBOX;

  const data = {
    from: `Hostel Management <mailgun@${domain}>`,
    to: [email],
    subject: "Your Hostel Verification OTP",
    text: `Your OTP for hostel verification is: ${otp}. It is valid for 5 minutes.`,
    html: `<h3>Hostel Verification</h3><p>Your OTP for hostel verification is: <strong>${otp}</strong>.</p><p>It is valid for 5 minutes.</p>`,
  };

  try {
    const msg = await mg.messages.create(domain, data);
    return msg;
  } catch (err) {
    console.error("Mailgun Error:", err.message);
    if (process.env.NODE_ENV !== "production") {
      console.log("====================================================");
      console.log(`[DEV MODE] OTP for ${email}: ${otp}`);
      console.log("====================================================");
    }
    throw err;
  }
}

module.exports = {
  generateOtp,
  sendOtpEmail,
};
