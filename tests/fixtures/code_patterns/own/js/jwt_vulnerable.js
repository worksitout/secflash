// Sample for the own-js-jwt rules: "none" allowed and a short secret written in the code.
const express = require('express')
const jwt = require('jsonwebtoken')

const app = express()
const SECRET = 'secret'

app.post('/token', (req, res) => {
  res.json({ token: jwt.sign({ sub: req.body.user }, SECRET) }) // expect: own-js-jwt-secret
})

app.get('/me', (req, res) => {
  const token = req.headers.authorization.split(' ')[1]
  const claims = jwt.verify(token, 'hunter2', { // expect: own-js-jwt-secret
    algorithms: ['HS256', 'none'], // expect: own-js-jwt-none
  })
  res.json(claims)
})
