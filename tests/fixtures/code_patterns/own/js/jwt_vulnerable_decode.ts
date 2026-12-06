// Sample for own-js-jwt-noverify: the token is read and trusted, its signature never checked.
import express from 'express'
import jwt from 'jsonwebtoken'

const app = express()

app.get('/admin', (req, res) => {
  const token = req.cookies.session
  const claims = jwt.decode(token) as { admin?: boolean } // expect: own-js-jwt-noverify
  if (!claims?.admin) return res.status(403).end()
  res.json({ ok: true })
})
