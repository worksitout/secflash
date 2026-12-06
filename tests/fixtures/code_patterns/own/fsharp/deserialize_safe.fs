// Careful sample for own-fs-deserialize: plain JSON into a known type.
module Store.Cart

open System.Text.Json

let fromJson (text: string) =
    JsonSerializer.Deserialize<Cart>(text)
