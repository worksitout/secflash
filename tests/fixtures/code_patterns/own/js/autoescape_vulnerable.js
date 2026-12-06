// Sample for own-js-autoescape: the template engine is told not to escape what it prints.
const express = require('express')
const swig = require('swig')
const nunjucks = require('nunjucks')
const Handlebars = require('handlebars')

const app = express()

swig.setDefaults({
  autoescape: false // expect: own-js-autoescape
})

nunjucks.configure('views', { autoescape: false, express: app }) // expect: own-js-autoescape

const card = Handlebars.compile('<p>{{name}}</p>', { noEscape: true }) // expect: own-js-autoescape

module.exports = { app, card }
