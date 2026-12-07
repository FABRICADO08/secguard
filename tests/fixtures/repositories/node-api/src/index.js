const express = require("express");
const _ = require("lodash");

const app = express();
app.get("/health", (_request, response) => response.json({ status: _.isString("ready") ? "ready" : "unknown" }));
module.exports = app;
