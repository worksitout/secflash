// Careful version: the signing secret comes from the environment.
const express = require('express')
const session = require('express-session')
const cookieParser = require('cookie-parser')

const app = express()

app.use(session({
  secret: process.env.SESSION_SECRET,
  name: 'sid',
  resave: false,
  saveUninitialized: false
}))

app.use(cookieParser(process.env.COOKIE_SECRET))
app.use(cookieParser())

module.exports = app
