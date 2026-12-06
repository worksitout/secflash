// Careful version: only numbers and the app's own text go into $where, or no $where at all.
function ShelfDAO (db) {
  const shelves = db.collection('shelves')

  this.fuller = (ownerId, minimum, done) => {
    const owner = parseInt(ownerId, 10)
    const least = Number(minimum)
    shelves.find({ $where: `this.ownerId == ${owner} && this.books > ${least}` }).toArray(done)
  }

  this.large = (done) => {
    const limit = 100
    shelves.find({ $where: 'this.books > ' + limit }).toArray(done)
  }

  this.named = (title, done) => {
    shelves.find({ title: String(title) }).toArray(done)
  }
}

module.exports = { ShelfDAO }
