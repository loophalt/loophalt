const express = require('express');
const app = express();

// VULNERABLE: Trust proxy without validation
app.set('trust proxy', true);

app.listen(3000);
