// Careful version: the template is the app's own text; the visitor's text is a value in it.
const express = require('express')
const pug = require('pug')
const ejs = require('ejs')
const Handlebars = require('handlebars')

const app = express()
const card = Handlebars.compile('<h1>{{title}}</h1>')

app.post('/preview', (req, res) => {
  res.send(pug.render('p= text', { text: req.body.layout }))
})

app.get('/card', (req, res) => {
  res.send(card({ title: req.query.title }))
})

app.get('/note', (req, res) => {
  res.send(ejs.render('<p><%= note %></p>', { note: req.query.note }))
})
