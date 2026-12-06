// Sample for the loader rules: BinaryFormatter and Json.NET with type names switched on.
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using Newtonsoft.Json;

namespace Shop.Storage
{
    public class CartStore
    {
        public object Load(Stream body)
        {
            var formatter = new BinaryFormatter(); // expect: own-cs-deserialize
            return formatter.Deserialize(body);
        }

        public object LoadState(string text)
        {
            return new LosFormatter().Deserialize(text); // expect: own-cs-deserialize
        }

        public T Read<T>(string json)
        {
            var settings = new JsonSerializerSettings
            {
                TypeNameHandling = TypeNameHandling.All // expect: own-cs-typenames
            };
            return JsonConvert.DeserializeObject<T>(json, settings);
        }

        public T ReadAuto<T>(string json)
        {
            var settings = new JsonSerializerSettings();
            settings.TypeNameHandling = TypeNameHandling.Auto; // expect: own-cs-typenames
            return JsonConvert.DeserializeObject<T>(json, settings);
        }
    }
}
