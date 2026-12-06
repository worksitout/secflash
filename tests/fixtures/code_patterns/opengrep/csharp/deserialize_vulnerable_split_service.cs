// Sample for sf-cs-deserialize, second half of a two-file case: the type's name comes from
// deserialize_vulnerable_split_controller.cs, and the marked line must be caught.
using System;
using System.IO;
using System.Xml.Serialization;

namespace Shop.Exchange
{
    public static class Inbox
    {
        public static object Read(string kind, Stream data)
        {
            var serializer = new XmlSerializer(Type.GetType(kind)); // expect: sf-cs-deserialize
            return serializer.Deserialize(data);
        }
    }
}
