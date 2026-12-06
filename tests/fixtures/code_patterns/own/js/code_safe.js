// Careful version: the code is the app's own; the visitor's text is only data for it.
const express = require('express')
const vm = require('vm')
const mathjs = require('mathjs')

const app = express()
const FORMULAS = { yearly: 'amount * 12', weekly: 'amount / 4' }

app.post('/savings', (req, res) => {
  res.json({ rate: Number(req.body.rate) })
})

app.post('/calc', (req, res) => {
  const formula = FORMULAS[req.body.kind] || FORMULAS.yearly
  res.json({ result: mathjs.evaluate(formula, { amount: parseFloat(req.body.amount) }) })
})

app.post('/script', (req, res) => {
  const sandbox = { input: req.body.input }
  res.json({ out: vm.runInNewContext('input.length', sandbox, { timeout: 100 }) })
})

app.post('/sum', (req, res) => {
  const sum = req.body.sum === 'a * b' ? req.body.sum : 'a + b'
  res.json({ total: eval(sum) })
})

app.get('/evaluation', (req, res) => {
  res.json({ evaluation: req.query.evaluation })
})
