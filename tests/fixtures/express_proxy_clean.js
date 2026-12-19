const express = require('express');
const app = express();

// SAFE: Trust specific proxies only
app.set('trust proxy', '127.0.0.1');
// Or use array of trusted IPs
app.set('trust proxy', ['127.0.0.1', '10.0.0.1']);

app.listen(3000);
