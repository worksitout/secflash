// Careful version: DTDs refused, and where one must be parsed nothing outside is fetched.
using System.IO;
using System.Xml;

namespace Shop.Import
{
    public class CarefulReader
    {
        public XmlReader Open(Stream body)
        {
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };
            return XmlReader.Create(body, settings);
        }

        public XmlReader OpenWithDtd(Stream body)
        {
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Parse,
                XmlResolver = null
            };
            return XmlReader.Create(body, settings);
        }

        // doc.XmlResolver = new XmlUrlResolver(); would let a document fetch other files.
    }
}
