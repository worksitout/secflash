// Sample for own-fs-deserialize: must be caught on the marked lines. Loaders that build whatever
// type the data names.
module Store.Cart

open System.Runtime.Serialization.Formatters.Binary
open Newtonsoft.Json

let load (data: System.IO.Stream) =
    let formatter = BinaryFormatter() // expect: own-fs-deserialize
    formatter.Deserialize(data) :?> Cart

let fromJson (text: string) =
    let settings = JsonSerializerSettings(TypeNameHandling = TypeNameHandling.Auto) // expect: own-fs-deserialize
    JsonConvert.DeserializeObject<Cart>(text, settings)
