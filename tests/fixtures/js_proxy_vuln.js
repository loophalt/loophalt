const express = require('express');
const app = express();

// Trusting every client lets anyone spoof X-Forwarded-For.
app.set('trust proxy', true);
app.enable('trust proxy');

module.exports = app;
