// Careful version: the fields a visitor may set are picked by name.
const express = require('express')
const { User } = require('./models')

const app = express()

app.post('/users', async (req, res) => {
  const { name, email } = req.body
  res.json(await User.create({ name, email }))
})

app.put('/users/:id', async (req, res) => {
  const user = await User.findById(req.params.id)
  user.name = String(req.body.name)
  await user.save()
  res.json(user)
})

app.post('/echo', (req, res) => {
  res.json(Object.assign({}, req.body))
})

// Handed on to a service of the app with the request: that layer picks the fields.
app.put('/groups/:slug', async (req, res) => {
  res.json(await api.groups.update(req, { ...req.body, slug: req.params.slug }))
})
