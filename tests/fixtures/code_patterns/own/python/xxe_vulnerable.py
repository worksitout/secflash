"""Sample for own-py-xxe: XML parsers told to load entities from outside the document."""
import xml.sax
from xml.sax import handler

from lxml import etree


def read_order(body):
    parser = etree.XMLParser(resolve_entities=True)  # expect: own-py-xxe
    return etree.fromstring(body, parser)


def read_feed(stream, content):
    reader = xml.sax.make_parser()
    reader.setFeature(handler.feature_external_ges, True)  # expect: own-py-xxe
    reader.setContentHandler(content)
    reader.parse(stream)
