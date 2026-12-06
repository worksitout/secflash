// Sample for own-js-redirect (Express): the visitor picks where the redirect goes.
const express = require('express')

const app = express()

app.get('/out', (req, res) => {
  res.redirect(req.query.url) // expect: own-js-redirect
})

app.post('/login', (req, res) => {
  const next = req.body.next || '/'
  res.redirect(302, next) // expect: own-js-redirect
})

app.get('/site', (req, res) => {
  res.redirect(config.siteUrl + req.query.path) // expect: own-js-redirect
})

app.get('/to', (req, res) => {
  res.redirect(`${req.query.site}/welcome`) // expect: own-js-redirect
})

app.get('/leave/:site', (req, res) => {
  res.redirect('http://' + req.params.site) // expect: own-js-redirect
})
