// Sample for own-js-massassign: the whole request body is written to a record.
const express = require('express')
const { User, Order } = require('./models')

const app = express()

app.post('/users', async (req, res) => {
  res.json(await User.create(req.body)) // expect: own-js-massassign
})

app.put('/users/:id', async (req, res) => {
  const user = await User.findById(req.params.id)
  Object.assign(user, req.body) // expect: own-js-massassign
  await user.save()
  res.json(user)
})

app.put('/orders/:id', async (req, res) => {
  const changes = req.body
  res.json(await Order.findByIdAndUpdate(req.params.id, changes)) // expect: own-js-massassign
})

app.post('/orders', async (req, res) => {
  const order = new Order({ ...req.body }) // expect: own-js-massassign
  res.json(await order.save())
})
