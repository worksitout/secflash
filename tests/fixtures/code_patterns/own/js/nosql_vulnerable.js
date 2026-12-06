// Sample for own-js-nosql: values from the request go into a MongoDB query as they came.
const express = require('express')
const mongoose = require('mongoose')

const User = mongoose.model('User')
const app = express()

app.post('/login', async (req, res) => {
  const user = await User.findOne({ // expect: own-js-nosql
    email: req.body.email,
    password: req.body.password,
  })
  res.json({ ok: Boolean(user) })
})

app.post('/search', async (req, res) => {
  const { name, city } = req.body
  res.json(await User.find({ name, city })) // expect: own-js-nosql
})

app.get('/list', async (req, res) => {
  res.json(await User.find(req.query)) // expect: own-js-nosql
})

app.get('/older', async (req, res) => {
  res.json(await User.find({ $where: 'this.age > ' + req.query.age })) // expect: own-js-nosql
})

app.get('/orders/:id', async (req, res) => {
  const id = req.params.id
  res.json(await User.find({ $where: `this.orderId === '${id}'` })) // expect: own-js-nosql
})

app.get('/reviews/:id', async (req, res) => {
  const id = utils.trunc(req.params.id, 40)
  res.json(await User.find({ $where: 'this.product == ' + id })) // expect: own-js-nosql
})
