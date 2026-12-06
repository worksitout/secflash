// Careful version: each value is made text first, or its type is checked.
const express = require('express')
const mongoose = require('mongoose')

const User = mongoose.model('User')
const app = express()

app.post('/login', async (req, res) => {
  const email = String(req.body.email)
  const user = await User.findOne({ email, active: true })
  res.json({ ok: Boolean(user) })
})

app.post('/search', async (req, res) => {
  if (typeof req.body.name !== 'string') return res.status(400).end()
  res.json(await User.find({ name: req.body.name }))
})

app.get('/users/:id', async (req, res) => {
  // A part of the address is always text.
  res.json(await User.findOne({ _id: req.params.id }))
})

app.get('/names', (req, res) => {
  const names = ['ann', 'bob']
  res.json(names.find((n) => n === req.query.name))
})
