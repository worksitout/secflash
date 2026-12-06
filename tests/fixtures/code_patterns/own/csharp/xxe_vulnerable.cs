// Sample for the XML rule: a reader that parses the DTD, and a resolver that fetches.
using System.IO;
using System.Xml;

namespace Shop.Import
{
    public class FeedReader
    {
        public XmlReader Open(Stream body)
        {
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Parse // expect: own-cs-xxe
            };
            return XmlReader.Create(body, settings);
        }

        public XmlDocument Load(string text)
        {
            var doc = new XmlDocument();
            doc.XmlResolver = new XmlUrlResolver(); // expect: own-cs-xxe
            doc.LoadXml(text);
            return doc;
        }
    }
}
