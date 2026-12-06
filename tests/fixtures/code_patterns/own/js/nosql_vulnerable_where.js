// Sample for own-js-nosql-where: a $where text is JavaScript the database runs. The value
// joined into it was handed to this function; the request is read by the caller.
function ShelfDAO (db) {
  const shelves = db.collection('shelves')

  this.fuller = (ownerId, minimum, done) => {
    const owner = parseInt(ownerId, 10)
    const criteria = () => {
      if (minimum) {
        return {
          $where: `this.ownerId == ${owner} && this.books > '${minimum}'` // expect: own-js-nosql-where
        }
      }
      return { ownerId: owner }
    }
    shelves.find(criteria()).toArray(done)
  }

  this.named = function (title, done) {
    shelves.find({ '$where': "this.title == '" + title + "'" }).toArray(done) // expect: own-js-nosql-where
  }
}

module.exports = { ShelfDAO }
