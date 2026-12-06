// Sample for own-js-jwt-header: express-jwt told the key but not the algorithm, so it believes
// the one the token names.
const fs = require('fs')
const express = require('express')
const expressJwt = require('express-jwt')

const app = express()
const publicKey = fs.readFileSync('keys/jwt.pub', 'utf8')

app.use('/account', expressJwt({ secret: publicKey })) // expect: own-js-jwt-header

app.get('/account', (req, res) => {
  res.json({ id: req.user.id })
})
