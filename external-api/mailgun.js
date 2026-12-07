const formData = require('form-data');
const Mailgun = require('mailgun.js');
require('dotenv').config();

// Create a Mailgun client
const mailgun = new Mailgun(formData);
const mg = mailgun.client({
  username: 'api',
  key: process.env.MAILGUN_API_KEY || process.env.NEXT_PUBLIC_MAILGUN,
  url: process.env.MAILGUN_URL || process.env.NEXT_PUBLIC_URL || 'https://api.mailgun.net'
});

const DOMAIN = process.env.MAILGUN_DOMAIN || process.env.NEXT_PUBLIC_SANDBOX;

module.exports = { mg, DOMAIN };
