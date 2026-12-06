// Sample for own-js-template: the visitor's text is compiled as the template itself.
const express = require('express')
const pug = require('pug')
const ejs = require('ejs')
const Handlebars = require('handlebars')
const doT = require('dot')

const app = express()

app.post('/preview', (req, res) => {
  const html = pug.render(req.body.layout) // expect: own-js-template
  res.send(html)
})

app.get('/card', (req, res) => {
  const source = '<h1>' + req.query.title + '</h1>'
  const draw = Handlebars.compile(source) // expect: own-js-template
  res.send(draw({}))
})

app.get('/note', (req, res) => {
  res.send(ejs.render(`<p>${req.query.note}</p>`)) // expect: own-js-template
})

app.post('/mail', (req, res) => {
  const { subject } = req.body
  res.send(doT.template(subject)({})) // expect: own-js-template
})
