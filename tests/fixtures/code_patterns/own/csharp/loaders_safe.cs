// Careful version: JSON without type names, and type names only together with a binder
// that lists the types allowed.
using System.Text.Json;
using Newtonsoft.Json;

namespace Shop.Storage
{
    public class CarefulStore
    {
        // new BinaryFormatter().Deserialize(body) is what this class replaced.
        public T Read<T>(string json)
        {
            return JsonSerializer.Deserialize<T>(json);
        }

        public T ReadPlain<T>(string json)
        {
            var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
            return JsonConvert.DeserializeObject<T>(json, settings);
        }

        public T ReadListed<T>(string json)
        {
            var settings = new JsonSerializerSettings
            {
                TypeNameHandling = TypeNameHandling.Auto,
                SerializationBinder = new KnownTypesBinder()
            };
            return JsonConvert.DeserializeObject<T>(json, settings);
        }
    }
}
