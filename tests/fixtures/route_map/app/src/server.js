// Fixture: a small Express API for the route coverage tests. Never run.
const express = require('express')
const passport = require('passport')
const app = express()

app.get('/health', (req, res) => res.json({ ok: true }))

app.get('/v1/products', (req, res) => {
  const { q, category } = req.query
  res.json({ q, category })
})

app.get('/v1/products/:id', (req, res) => {
  res.json({ id: req.params.id })
})

app.post('/v1/cart/items', (req, res) => {
  const { productId, quantity } = req.body
  res.json({ productId, quantity })
})

app.delete('/v1/cart/items/:itemId', (req, res) => {
  res.json({ removed: req.params.itemId })
})

app.get('/v1/orders/:orderId', (req, res) => {
  res.json({ id: req.params.orderId })
})

app.post('/v1/orders/:orderId/refund', (req, res) => {
  const reason = req.body.reason
  res.json({ id: req.params.orderId, reason })
})

app.get('/v1/admin/users', passport.authenticate('jwt', { session: false }), (req, res) => {
  res.json([])
})

app.post('/internal/jobs/reindex', (req, res) => {
  const index = req.body.index
  res.json({ index })
})

app.post('/v1/webhooks/stripe', (req, res) => {
  const signature = req.headers['stripe-signature']
  res.json({ signature })
})

app.listen(3000)
