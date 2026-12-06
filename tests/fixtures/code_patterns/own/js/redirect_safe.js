// Careful version: the app's own paths, or an address checked against a list.
const express = require('express')

const app = express()
const ALLOWED = ['https://shop.example.com', 'https://help.example.com']

app.get('/orders', (req, res) => {
  res.redirect('/orders/' + req.query.id)
})

app.get('/user', (req, res) => {
  res.redirect(`/users/${req.params.name}`)
})

app.get('/out', (req, res) => {
  const target = req.query.url
  if (!ALLOWED.includes(target)) return res.status(400).end()
  res.redirect(target)
})

app.get('/home', (req, res) => {
  res.redirect(301, '/')
})

app.get('/notes/:id/open', (req, res) => {
  const id = req.params.id
  res.redirect(config.siteUrl + '/notes/' + id)
})

app.get('/groups/:slug', (req, res) => {
  const slug = req.params.slug.toLowerCase()
  res.redirect(`${settings.get('base_path')}/groups/${slug}`)
})
