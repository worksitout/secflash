// Sample for own-js-cookie-key (session cookies): the secret that signs them is a short
// text written in the code.
const express = require('express')
const session = require('express-session')
const cookieParser = require('cookie-parser')

const app = express()
const COOKIE_SECRET = 'hunter2'

app.use(session({
  secret: 'keyboard cat', // expect: own-js-cookie-key
  resave: false,
  saveUninitialized: false
}))

app.use(cookieParser(COOKIE_SECRET)) // expect: own-js-cookie-key

module.exports = app
