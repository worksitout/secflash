// Sample for own-js-code: text from the request is run as code or worked out as a formula.
const express = require('express')
const vm = require('vm')
const mathjs = require('mathjs')

const app = express()

app.post('/savings', (req, res) => {
  const rate = eval(req.body.rate) // expect: own-js-code
  res.json({ rate })
})

app.post('/calc', (req, res) => {
  const formula = req.body.formula
  res.json({ result: mathjs.eval(formula) }) // expect: own-js-code
})

app.post('/rule', (req, res) => {
  const check = new Function('order', req.body.rule) // expect: own-js-code
  res.json({ ok: check({}) })
})

app.post('/sum', (req, res) => {
  const sum =
    typeof req.body.sum === 'string' && req.body.sum.trim().length > 0
      ? req.body.sum
      : 'a + b'
  res.json({ total: eval(sum) }) // expect: own-js-code
})

app.post('/script', (req, res) => {
  const script = String(req.query.script)
  res.json({ out: vm.runInNewContext(script, {}, { timeout: 100 }) }) // expect: own-js-code
})
