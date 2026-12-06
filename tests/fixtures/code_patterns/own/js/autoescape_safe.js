// Careful version: escaping left on (the default), or said out loud.
const express = require('express')
const swig = require('swig')
const nunjucks = require('nunjucks')
const Handlebars = require('handlebars')

const app = express()

swig.setDefaults({
  // autoescape: false would print values as HTML
  autoescape: true,
  cache: false
})

nunjucks.configure('views', { autoescape: true, express: app })

const card = Handlebars.compile('<p>{{name}}</p>', { noEscape: false })
const note = 'set autoescape: false only for plain-text mail'

module.exports = { app, card, note }
