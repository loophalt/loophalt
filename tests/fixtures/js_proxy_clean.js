const express = require('express');
const app = express();

// Safe forms: a hop count, loopback, a specific subnet, an IP list.
app.set('trust proxy', 1);
app.set('trust proxy', '127.0.0.1');
app.set('trust proxy', 'loopback');
app.set('trust proxy', ['127.0.0.1', '10.0.0.1']);
app.set('trust proxy', false);

// app.set('trust proxy', true);
// app.enable('trust proxy');
const note = "app.set('trust proxy', true)";
const doc = 'app.enable("trust proxy")';

module.exports = app;
