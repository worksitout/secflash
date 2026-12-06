// Careful version: the page gets the values it needs by name, never the whole request.
const express = require('express')

const app = express()
app.set('view engine', 'hbs')

app.post('/goodbye', (req, res) => {
  res.render('goodbye', {
    email: req.body.email,
    title: 'Sorry to see you go'
  })
})

app.get('/search', (req, res) => {
  const { q, page } = req.query
  res.render('search', { q, page: Number(page) || 1, filters: { ...defaults } })
})

app.get('/echo', (req, res) => {
  res.json({ ...req.body })
})
