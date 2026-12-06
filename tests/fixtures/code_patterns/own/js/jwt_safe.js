// Careful version: the signature is checked with a key from the environment.
const express = require('express')
const jwt = require('jsonwebtoken')

const app = express()
const SECRET = process.env.JWT_SECRET

app.post('/token', (req, res) => {
  res.json({ token: jwt.sign({ sub: req.body.user }, SECRET, { algorithm: 'HS256' }) })
})

app.get('/me', (req, res) => {
  const token = req.headers.authorization.split(' ')[1]
  const header = jwt.decode(token, { complete: true })
  const claims = jwt.verify(token, SECRET, { algorithms: ['HS256'] })
  res.json({ kid: header.header.kid, claims })
})
