// Sample for sf-cs-sql, first half of a two-file case: the request is read here and handed
// on. The SQL is built in sql_vulnerable_split_service.cs, where the lines must be caught.
// Three ways to reach the other file: a static method, an object of a known class, and an
// object known only by its interface.
using Microsoft.AspNetCore.Mvc;

namespace Shop.Parcels
{
    public class ParcelsController : Controller
    {
        private readonly ParcelLookup _lookup;
        private readonly IParcelArchive _archive;

        public ParcelsController(ParcelLookup lookup, IParcelArchive archive)
        {
            _lookup = lookup;
            _archive = archive;
        }

        public IActionResult InCity()
        {
            var city = Request.Query["city"];
            return Ok(ParcelCounts.InCity(city));
        }

        public IActionResult OfOwner()
        {
            string owner = Request.Query["owner"];
            return Ok(_lookup.OfOwner(owner));
        }

        public IActionResult Archived()
        {
            string term = Request.Query["term"];
            return Ok(_archive.Matching(term));
        }
    }
}
