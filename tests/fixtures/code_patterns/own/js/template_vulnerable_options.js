// Sample for own-js-template-options: everything the visitor sent becomes the options of the
// template engine, so they can name the layout file or change the engine's settings.
const express = require('express')

const app = express()
app.set('view engine', 'hbs')

app.post('/goodbye', (req, res) => {
  res.render('goodbye', { // expect: own-js-template-options
    ...req.body,
    title: 'Sorry to see you go'
  })
})

app.get('/search', (req, res) => {
  res.render('search', req.query) // expect: own-js-template-options
})
